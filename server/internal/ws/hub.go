package ws

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/coder/websocket"

	"chat-server/internal/domain"
)

const (
	defaultSendQueueSize   = 128
	defaultReadTimeout     = 65 * time.Second
	defaultWriteTimeout    = 10 * time.Second
	forceWriteTimeout      = 2 * time.Second
	closeAllGraceTimeout   = 500 * time.Millisecond
	defaultMaxReadBytes    = 16 * 1024 // uplink frames are only ping / read.ack
	defaultCallbackTimeout = 5 * time.Second
)

// Client represents a single active WebSocket connection belonging to a user.
type Client struct {
	userID  string
	conn    *websocket.Conn
	sendCh  chan []byte
	forceCh chan []byte

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
}

// Hub manages all active in-process WebSocket connections, supporting multiple tabs/devices
// per user, non-blocking fan-out broadcasts, heartbeat handling, and instant force-disconnect.
type Hub struct {
	// OnReadAck is invoked when a client sends an uplink `read.ack` frame.
	// It is called outside any Hub lock so business logic can safely access SQLite.
	OnReadAck func(ctx context.Context, userID, conversationID string, lastReadSeq int64)

	mu          sync.RWMutex
	clock       domain.Clock
	readTimeout time.Duration
	users       map[string]map[*Client]struct{}
	connCount   int
	closed      bool
}

// NewHub creates a new WebSocket Hub. If clock is nil, domain.SystemClock is used.
func NewHub(clock domain.Clock) *Hub {
	if clock == nil {
		clock = domain.SystemClock{}
	}
	return &Hub{
		clock:       clock,
		readTimeout: defaultReadTimeout,
		users:       make(map[string]map[*Client]struct{}),
	}
}

// SetOnReadAck safely sets the read.ack callback.
func (h *Hub) SetOnReadAck(fn func(ctx context.Context, userID, conversationID string, lastReadSeq int64)) {
	h.mu.Lock()
	h.OnReadAck = fn
	h.mu.Unlock()
}

// SetReadTimeout overrides the per-connection read inactivity timeout (default 65s).
func (h *Hub) SetReadTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	h.mu.Lock()
	h.readTimeout = d
	h.mu.Unlock()
}

// ServeWS registers conn for userID and runs its read and write pumps until disconnected
// or ctx is canceled.
func (h *Hub) ServeWS(ctx context.Context, conn *websocket.Conn, userID string) {
	if conn == nil || userID == "" {
		if conn != nil {
			_ = conn.Close(websocket.StatusInternalError, "invalid connection")
		}
		return
	}

	conn.SetReadLimit(defaultMaxReadBytes)

	clientCtx, cancel := context.WithCancel(ctx)
	c := &Client{
		userID:  userID,
		conn:    conn,
		sendCh:  make(chan []byte, defaultSendQueueSize),
		forceCh: make(chan []byte, 1),
		ctx:     clientCtx,
		cancel:  cancel,
	}

	if !h.register(c) {
		cancel()
		_ = conn.Close(websocket.StatusGoingAway, "server shutting down")
		return
	}

	defer func() {
		h.unregister(c)
		cancel()
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.writePump(c)
	}()

	h.readPump(c)
	cancel()
	wg.Wait()
	_ = conn.CloseNow()
}

// SendToUser enqueues frame for all active connections of userID without blocking.
// Slow connections whose send buffer (128) is full are disconnected immediately.
func (h *Hub) SendToUser(userID string, frame domain.WSFrame) {
	if userID == "" {
		return
	}
	data, ok := h.marshalFrame(frame)
	if !ok {
		return
	}

	h.mu.RLock()
	set := h.users[userID]
	if len(set) == 0 {
		h.mu.RUnlock()
		return
	}
	targets := make([]*Client, 0, len(set))
	for c := range set {
		targets = append(targets, c)
	}
	h.mu.RUnlock()

	for _, c := range targets {
		if !c.enqueue(data) {
			h.evictSlowClient(c)
		}
	}
}

// SendToUsers broadcasts frame to all active connections across userIDs (deduplicated).
// The frame is marshaled once and dispatched without holding the Hub lock during writes.
func (h *Hub) SendToUsers(userIDs []string, frame domain.WSFrame) {
	if len(userIDs) == 0 {
		return
	}
	data, ok := h.marshalFrame(frame)
	if !ok {
		return
	}

	seen := make(map[string]struct{}, len(userIDs))
	var targets []*Client

	h.mu.RLock()
	for _, uid := range userIDs {
		if uid == "" {
			continue
		}
		if _, dup := seen[uid]; dup {
			continue
		}
		seen[uid] = struct{}{}
		for c := range h.users[uid] {
			targets = append(targets, c)
		}
	}
	h.mu.RUnlock()

	for _, c := range targets {
		if !c.enqueue(data) {
			h.evictSlowClient(c)
		}
	}
}

// DisconnectUser immediately removes userID from the Hub, pushes a `system.force_disconnect`
// frame to all of the user's active connections, and closes those connections.
func (h *Hub) DisconnectUser(userID, reason, detail string) {
	if userID == "" {
		return
	}
	forceFrame := domain.WSFrame{
		Type: "system.force_disconnect",
		Ts:   h.clock.NowMs(),
		Payload: map[string]any{
			"reason": reason,
			"detail": detail,
		},
	}
	data, ok := h.marshalFrame(forceFrame)
	if !ok {
		return
	}

	h.mu.Lock()
	set := h.users[userID]
	var targets []*Client
	if len(set) > 0 {
		targets = make([]*Client, 0, len(set))
		for c := range set {
			targets = append(targets, c)
		}
		delete(h.users, userID)
		h.connCount -= len(targets)
	}
	h.mu.Unlock()

	for _, c := range targets {
		c.triggerForceDisconnect(data)
	}
}

// OnlineCount returns the total number of active WebSocket connections across all users.
func (h *Hub) OnlineCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.connCount
}

// OnlineUserCount returns the number of distinct users with at least one active connection.
func (h *Hub) OnlineUserCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.users)
}

// IsUserOnline reports whether userID has at least one active WebSocket connection.
func (h *Hub) IsUserOnline(userID string) bool {
	if userID == "" {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.users[userID]) > 0
}

// CloseAll gracefully closes all active WebSocket connections and rejects new ServeWS calls.
func (h *Hub) CloseAll() {
	h.mu.Lock()
	h.closed = true
	var targets []*Client
	for _, set := range h.users {
		for c := range set {
			targets = append(targets, c)
		}
	}
	h.users = make(map[string]map[*Client]struct{})
	h.connCount = 0
	h.mu.Unlock()

	var wg sync.WaitGroup
	for _, c := range targets {
		wg.Add(1)
		go func(cl *Client) {
			defer wg.Done()
			cl.closeOnce.Do(func() {
				_ = cl.conn.Close(websocket.StatusGoingAway, "server shutting down")
				cl.cancel()
			})
		}(c)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(closeAllGraceTimeout):
		for _, c := range targets {
			c.cancel()
			_ = c.conn.CloseNow()
		}
		<-done
	}
}

func (h *Hub) register(c *Client) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	set, ok := h.users[c.userID]
	if !ok {
		set = make(map[*Client]struct{})
		h.users[c.userID] = set
	}
	set[c] = struct{}{}
	h.connCount++
	return true
}

func (h *Hub) unregister(c *Client) {
	h.mu.Lock()
	if set, ok := h.users[c.userID]; ok {
		if _, exists := set[c]; exists {
			delete(set, c)
			h.connCount--
			if len(set) == 0 {
				delete(h.users, c.userID)
			}
		}
	}
	h.mu.Unlock()
}

func (h *Hub) evictSlowClient(c *Client) {
	h.unregister(c)
	c.closeSlow()
}

func (h *Hub) getReadTimeout() time.Duration {
	h.mu.RLock()
	d := h.readTimeout
	h.mu.RUnlock()
	return d
}

func (h *Hub) getOnReadAck() func(ctx context.Context, userID, conversationID string, lastReadSeq int64) {
	h.mu.RLock()
	fn := h.OnReadAck
	h.mu.RUnlock()
	return fn
}

func (h *Hub) marshalFrame(frame domain.WSFrame) ([]byte, bool) {
	if frame.Ts == 0 {
		frame.Ts = h.clock.NowMs()
	}
	if frame.Payload == nil {
		frame.Payload = map[string]any{}
	}
	data, err := json.Marshal(frame)
	if err != nil {
		return nil, false
	}
	return data, true
}

type incomingFrame struct {
	Type    string          `json:"type"`
	Ts      int64           `json:"ts"`
	Payload json.RawMessage `json:"payload"`
}

type readAckPayload struct {
	ConversationID string `json:"conversation_id"`
	LastReadSeq    int64  `json:"last_read_seq"`
}

func (h *Hub) readPump(c *Client) {
	for {
		readCtx, readCancel := context.WithTimeout(c.ctx, h.getReadTimeout())
		msgType, data, err := c.conn.Read(readCtx)
		readCancel()
		if err != nil {
			return
		}
		if msgType != websocket.MessageText {
			continue
		}
		h.handleIncoming(c, data)
	}
}

func (h *Hub) handleIncoming(c *Client, data []byte) {
	var frame incomingFrame
	if err := json.Unmarshal(data, &frame); err != nil {
		return
	}

	switch frame.Type {
	case "ping":
		pongBytes, ok := h.marshalFrame(domain.WSFrame{
			Type:    "pong",
			Ts:      h.clock.NowMs(),
			Payload: map[string]any{},
		})
		if ok && !c.enqueue(pongBytes) {
			h.evictSlowClient(c)
		}
	case "read.ack":
		var ack readAckPayload
		if err := json.Unmarshal(frame.Payload, &ack); err != nil {
			return
		}
		if ack.ConversationID == "" || ack.LastReadSeq <= 0 {
			return
		}
		if cb := h.getOnReadAck(); cb != nil {
			cbCtx, cbCancel := context.WithTimeout(c.ctx, defaultCallbackTimeout)
			cb(cbCtx, c.userID, ack.ConversationID, ack.LastReadSeq)
			cbCancel()
		}
	}
}

func (h *Hub) writePump(c *Client) {
	for {
		// Highest priority: deliver force_disconnect before any buffered frames.
		select {
		case payload := <-c.forceCh:
			c.writeForceAndClose(payload)
			return
		default:
		}

		select {
		case payload := <-c.forceCh:
			c.writeForceAndClose(payload)
			return
		case payload := <-c.sendCh:
			wctx, wcancel := context.WithTimeout(c.ctx, defaultWriteTimeout)
			err := c.conn.Write(wctx, websocket.MessageText, payload)
			wcancel()
			if err != nil {
				c.cancel()
				return
			}
		case <-c.ctx.Done():
			// Final non-blocking check in case force_disconnect raced with cancel.
			select {
			case payload := <-c.forceCh:
				c.writeForceAndClose(payload)
			default:
			}
			return
		}
	}
}

func (c *Client) enqueue(data []byte) bool {
	select {
	case <-c.ctx.Done():
		return false
	default:
	}
	select {
	case c.sendCh <- data:
		return true
	default:
		return false
	}
}

func (c *Client) triggerForceDisconnect(data []byte) {
	select {
	case c.forceCh <- data:
	default:
	}
}

func (c *Client) writeForceAndClose(payload []byte) {
	c.closeOnce.Do(func() {
		wctx, wcancel := context.WithTimeout(context.Background(), forceWriteTimeout)
		_ = c.conn.Write(wctx, websocket.MessageText, payload)
		wcancel()
		_ = c.conn.Close(websocket.StatusPolicyViolation, "force_disconnect")
		c.cancel()
	})
}

func (c *Client) closeSlow() {
	c.closeOnce.Do(func() {
		c.cancel()
		_ = c.conn.CloseNow()
	})
}
