package cache

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"chat-server/internal/domain"
)

const (
	defaultTicketTTL        = 30 * time.Second
	defaultTicketMaxEntries = 50_000
	ticketRawBytes          = 32
)

// TokenHashHex encodes a raw SHA-256 token hash to its canonical hex key for SessionCache.
func TokenHashHex(hash []byte) string {
	return hex.EncodeToString(hash)
}

// SessionCache is a concurrent-safe in-memory hot cache mapping tokenHashHex -> *domain.Session,
// with a secondary index by userID for O(k) eviction upon user ban.
type SessionCache struct {
	mu       sync.RWMutex
	sessions map[string]*domain.Session
	byUser   map[string]map[string]struct{}
}

// NewSessionCache creates an empty SessionCache.
func NewSessionCache() *SessionCache {
	return &SessionCache{
		sessions: make(map[string]*domain.Session),
		byUser:   make(map[string]map[string]struct{}),
	}
}

// Get returns a copy of the cached session for tokenHashHex, if present.
func (c *SessionCache) Get(tokenHashHex string) (*domain.Session, bool) {
	if tokenHashHex == "" {
		return nil, false
	}
	c.mu.RLock()
	sess, ok := c.sessions[tokenHashHex]
	if !ok {
		c.mu.RUnlock()
		return nil, false
	}
	cp := cloneSession(sess)
	c.mu.RUnlock()
	return cp, true
}

// Set inserts or replaces a session under tokenHashHex.
func (c *SessionCache) Set(tokenHashHex string, sess *domain.Session) {
	if sess == nil {
		return
	}
	if tokenHashHex == "" && len(sess.TokenHash) > 0 {
		tokenHashHex = TokenHashHex(sess.TokenHash)
	}
	if tokenHashHex == "" {
		return
	}

	cp := cloneSession(sess)

	c.mu.Lock()
	if prev, exists := c.sessions[tokenHashHex]; exists && prev.UserID != cp.UserID {
		c.removeFromUserIndexLocked(prev.UserID, tokenHashHex)
	}
	c.sessions[tokenHashHex] = cp
	if cp.UserID != "" {
		set, ok := c.byUser[cp.UserID]
		if !ok {
			set = make(map[string]struct{})
			c.byUser[cp.UserID] = set
		}
		set[tokenHashHex] = struct{}{}
	}
	c.mu.Unlock()
}

// DeleteByTokenHash removes a single session by its tokenHashHex key.
func (c *SessionCache) DeleteByTokenHash(tokenHashHex string) {
	if tokenHashHex == "" {
		return
	}
	c.mu.Lock()
	if sess, ok := c.sessions[tokenHashHex]; ok {
		delete(c.sessions, tokenHashHex)
		c.removeFromUserIndexLocked(sess.UserID, tokenHashHex)
	}
	c.mu.Unlock()
}

// DeleteByUserID immediately evicts all cached sessions belonging to userID.
func (c *SessionCache) DeleteByUserID(userID string) {
	if userID == "" {
		return
	}
	c.mu.Lock()
	if set, ok := c.byUser[userID]; ok {
		for tokenHashHex := range set {
			delete(c.sessions, tokenHashHex)
		}
		delete(c.byUser, userID)
	}
	c.mu.Unlock()
}

// Cleanup evicts all sessions whose ExpiresAtMs <= nowMs.
func (c *SessionCache) Cleanup(nowMs int64) {
	c.mu.Lock()
	for tokenHashHex, sess := range c.sessions {
		if sess.ExpiresAtMs <= nowMs {
			delete(c.sessions, tokenHashHex)
			c.removeFromUserIndexLocked(sess.UserID, tokenHashHex)
		}
	}
	c.mu.Unlock()
}

// Len returns the number of currently cached sessions.
func (c *SessionCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.sessions)
}

func (c *SessionCache) removeFromUserIndexLocked(userID, tokenHashHex string) {
	if userID == "" {
		return
	}
	if set, ok := c.byUser[userID]; ok {
		delete(set, tokenHashHex)
		if len(set) == 0 {
			delete(c.byUser, userID)
		}
	}
}

func cloneSession(s *domain.Session) *domain.Session {
	cp := *s
	if s.TokenHash != nil {
		cp.TokenHash = make([]byte, len(s.TokenHash))
		copy(cp.TokenHash, s.TokenHash)
	}
	return &cp
}

// BanEntry holds an active user ban reason and optional expiration timestamp (UTC ms).
// A nil UntilMs indicates a permanent ban.
type BanEntry struct {
	Reason  string
	UntilMs *int64
}

func cloneBanEntry(e BanEntry) BanEntry {
	cp := BanEntry{Reason: e.Reason}
	if e.UntilMs != nil {
		v := *e.UntilMs
		cp.UntilMs = &v
	}
	return cp
}

// BannedUserCache is a concurrent-safe in-memory cache of banned users.
type BannedUserCache struct {
	mu      sync.RWMutex
	entries map[string]BanEntry
}

// NewBannedUserCache creates an empty BannedUserCache.
func NewBannedUserCache() *BannedUserCache {
	return &BannedUserCache{
		entries: make(map[string]BanEntry),
	}
}

// Load replaces the entire banned user set with a deep copy of entries.
func (c *BannedUserCache) Load(entries map[string]BanEntry) {
	next := make(map[string]BanEntry, len(entries))
	for userID, entry := range entries {
		if userID == "" {
			continue
		}
		next[userID] = cloneBanEntry(entry)
	}
	c.mu.Lock()
	c.entries = next
	c.mu.Unlock()
}

// SetBanned adds or updates a ban entry for userID.
func (c *BannedUserCache) SetBanned(userID, reason string, untilMs *int64) {
	if userID == "" {
		return
	}
	entry := cloneBanEntry(BanEntry{Reason: reason, UntilMs: untilMs})
	c.mu.Lock()
	c.entries[userID] = entry
	c.mu.Unlock()
}

// Unban removes userID from the banned user cache.
func (c *BannedUserCache) Unban(userID string) {
	if userID == "" {
		return
	}
	c.mu.Lock()
	delete(c.entries, userID)
	c.mu.Unlock()
}

// IsBanned checks whether userID is banned at nowMs.
// If a timed ban exists and *UntilMs <= nowMs, it returns (false, entry, true) so the
// caller can perform lazy unban persistence and then call Unban(userID).
func (c *BannedUserCache) IsBanned(userID string, nowMs int64) (banned bool, entry BanEntry, expired bool) {
	if userID == "" {
		return false, BanEntry{}, false
	}
	c.mu.RLock()
	raw, ok := c.entries[userID]
	if !ok {
		c.mu.RUnlock()
		return false, BanEntry{}, false
	}
	cp := cloneBanEntry(raw)
	c.mu.RUnlock()

	if cp.UntilMs != nil && *cp.UntilMs <= nowMs {
		return false, cp, true
	}
	return true, cp, false
}

// Len returns the number of cached banned user entries.
func (c *BannedUserCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// BannedGroupCache is a concurrent-safe in-memory cache of banned groups (groupID -> reason).
type BannedGroupCache struct {
	mu      sync.RWMutex
	entries map[string]string
}

// NewBannedGroupCache creates an empty BannedGroupCache.
func NewBannedGroupCache() *BannedGroupCache {
	return &BannedGroupCache{
		entries: make(map[string]string),
	}
}

// Load replaces the entire banned group set with a copy of entries.
func (c *BannedGroupCache) Load(entries map[string]string) {
	next := make(map[string]string, len(entries))
	for groupID, reason := range entries {
		if groupID == "" {
			continue
		}
		next[groupID] = reason
	}
	c.mu.Lock()
	c.entries = next
	c.mu.Unlock()
}

// SetBanned marks groupID as banned with the provided reason.
func (c *BannedGroupCache) SetBanned(groupID, reason string) {
	if groupID == "" {
		return
	}
	c.mu.Lock()
	c.entries[groupID] = reason
	c.mu.Unlock()
}

// Unban removes groupID from the banned group cache.
func (c *BannedGroupCache) Unban(groupID string) {
	if groupID == "" {
		return
	}
	c.mu.Lock()
	delete(c.entries, groupID)
	c.mu.Unlock()
}

// IsBanned reports whether groupID is currently banned and its reason.
func (c *BannedGroupCache) IsBanned(groupID string) (bool, string) {
	if groupID == "" {
		return false, ""
	}
	c.mu.RLock()
	reason, ok := c.entries[groupID]
	c.mu.RUnlock()
	return ok, reason
}

// Len returns the number of cached banned groups.
func (c *BannedGroupCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

type ticketEntry struct {
	userID      string
	expiresAtMs int64
}

// TicketStore manages short-lived, one-time WebSocket handshake tickets with bounded capacity.
type TicketStore struct {
	mu         sync.Mutex
	clock      domain.Clock
	ttlMs      int64
	maxEntries int
	tickets    map[string]ticketEntry
}

// NewTicketStore creates a TicketStore with 30-second TTL and capacity protection (50,000 entries).
func NewTicketStore(clock domain.Clock) *TicketStore {
	return NewTicketStoreWithOptions(clock, defaultTicketTTL, defaultTicketMaxEntries)
}

// NewTicketStoreWithOptions creates a TicketStore with custom TTL and maximum entry count.
func NewTicketStoreWithOptions(clock domain.Clock, ttl time.Duration, maxEntries int) *TicketStore {
	if clock == nil {
		clock = domain.SystemClock{}
	}
	if ttl <= 0 {
		ttl = defaultTicketTTL
	}
	if maxEntries <= 0 {
		maxEntries = defaultTicketMaxEntries
	}
	return &TicketStore{
		clock:      clock,
		ttlMs:      ttl.Milliseconds(),
		maxEntries: maxEntries,
		tickets:    make(map[string]ticketEntry),
	}
}

// Issue creates a 32-byte cryptographically random one-time WebSocket ticket for userID.
func (s *TicketStore) Issue(userID string) (ticket string, expiresAtMs int64, err error) {
	if userID == "" {
		return "", 0, errors.New("userID must not be empty")
	}
	raw := make([]byte, ticketRawBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, fmt.Errorf("generate ws ticket: %w", err)
	}
	ticket = base64.RawURLEncoding.EncodeToString(raw)

	nowMs := s.clock.NowMs()
	expiresAtMs = nowMs + s.ttlMs

	s.mu.Lock()
	if len(s.tickets) >= s.maxEntries {
		s.evictLocked(nowMs)
	}
	s.tickets[ticket] = ticketEntry{
		userID:      userID,
		expiresAtMs: expiresAtMs,
	}
	s.mu.Unlock()

	return ticket, expiresAtMs, nil
}

// Consume atomically validates and deletes a one-time WebSocket ticket.
// Returns (userID, true) only if the ticket existed and has not expired.
func (s *TicketStore) Consume(ticket string) (userID string, ok bool) {
	if ticket == "" {
		return "", false
	}

	s.mu.Lock()
	entry, exists := s.tickets[ticket]
	if exists {
		delete(s.tickets, ticket)
	}
	s.mu.Unlock()

	if !exists {
		return "", false
	}
	if s.clock.NowMs() > entry.expiresAtMs {
		return "", false
	}
	return entry.userID, true
}

// Cleanup deletes all tickets whose expiresAtMs <= nowMs.
func (s *TicketStore) Cleanup(nowMs int64) {
	s.mu.Lock()
	for ticket, entry := range s.tickets {
		if entry.expiresAtMs <= nowMs {
			delete(s.tickets, ticket)
		}
	}
	s.mu.Unlock()
}

// Len returns the number of currently stored tickets.
func (s *TicketStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tickets)
}

func (s *TicketStore) evictLocked(nowMs int64) {
	for ticket, entry := range s.tickets {
		if entry.expiresAtMs <= nowMs {
			delete(s.tickets, ticket)
		}
	}
	for len(s.tickets) >= s.maxEntries {
		var oldestKey string
		var oldestExp int64
		first := true
		for ticket, entry := range s.tickets {
			if first || entry.expiresAtMs < oldestExp {
				oldestKey = ticket
				oldestExp = entry.expiresAtMs
				first = false
			}
		}
		if first {
			break
		}
		delete(s.tickets, oldestKey)
	}
}
