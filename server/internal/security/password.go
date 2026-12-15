package security

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	serverArgonTime    uint32 = 3
	serverArgonMemory  uint32 = 65536 // 64 MiB
	serverArgonThreads uint8  = 1
	serverArgonKeyLen  uint32 = 32
	serverSaltLen             = 16

	clientArgonTime    uint32 = 2
	clientArgonMemory  uint32 = 32768 // 32 MiB
	clientArgonThreads uint8  = 1
	clientArgonKeyLen  uint32 = 32

	tokenRawBytes      = 32
	fakeSaltLen        = 16
	x25519PubKeyLen    = 32
	authSaltDomain     = "chat-auth-v1:"
	fakeSaltDomain     = "fake-salt:"
	ikDHBindingDomain  = "chat-ik-dh-v1:"
	maxVerifyMemoryKiB = 512 * 1024 // 512 MiB sanity cap when parsing stored PHC hashes
)

// GenerateRandomBytes returns n cryptographically secure random bytes.
func GenerateRandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, errors.New("random byte length must be positive")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("crypto/rand read: %w", err)
	}
	return b, nil
}

// HashAuthVerifier hashes the client pre-derived auth_verifier with a random 16-byte salt
// using Argon2id (t=3, m=65536, p=1, keyLen=32) and returns a PHC-formatted string:
// $argon2id$v=19$m=65536,t=3,p=1$<salt_b64>$<hash_b64>
func HashAuthVerifier(verifier []byte) (string, error) {
	if len(verifier) == 0 {
		return "", errors.New("auth verifier must not be empty")
	}
	salt, err := GenerateRandomBytes(serverSaltLen)
	if err != nil {
		return "", err
	}
	derived := argon2.IDKey(verifier, salt, serverArgonTime, serverArgonMemory, serverArgonThreads, serverArgonKeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		serverArgonMemory,
		serverArgonTime,
		serverArgonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(derived),
	), nil
}

// VerifyAuthVerifier verifies a client auth_verifier against a PHC-formatted Argon2id hash
// using constant-time comparison.
func VerifyAuthVerifier(verifier []byte, encodedHash string) (bool, error) {
	if len(verifier) == 0 {
		return false, nil
	}
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("unsupported argon2id version")
	}

	var mem, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil {
		return false, errors.New("invalid argon2id parameters")
	}
	if mem == 0 || mem > maxVerifyMemoryKiB || timeCost == 0 || threads == 0 {
		return false, errors.New("argon2id parameters out of bounds")
	}

	salt, err := decodePHCBase64(parts[4])
	if err != nil || len(salt) == 0 {
		return false, errors.New("invalid argon2id salt encoding")
	}
	expectedHash, err := decodePHCBase64(parts[5])
	if err != nil || len(expectedHash) == 0 {
		return false, errors.New("invalid argon2id digest encoding")
	}

	computed := argon2.IDKey(verifier, salt, timeCost, mem, threads, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1, nil
}

func decodePHCBase64(s string) ([]byte, error) {
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// FakeAuthSalt derives a deterministic 16-byte fake auth_salt for non-existent usernames
// via HMAC-SHA256(pepper, "fake-salt:" + usernameLower)[:16] to prevent username enumeration.
func FakeAuthSalt(pepper []byte, usernameLower string) []byte {
	mac := hmac.New(sha256.New, pepper)
	mac.Write([]byte(fakeSaltDomain))
	mac.Write([]byte(strings.ToLower(usernameLower)))
	sum := mac.Sum(nil)
	out := make([]byte, fakeSaltLen)
	copy(out, sum[:fakeSaltLen])
	return out
}

// GenerateToken creates a 32-byte cryptographically random Base64URL token and its SHA-256 hash.
func GenerateToken() (raw string, hash []byte, err error) {
	buf, err := GenerateRandomBytes(tokenRawBytes)
	if err != nil {
		return "", nil, err
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	hash = HashToken(raw)
	return raw, hash, nil
}

// HashToken returns the 32-byte SHA-256 digest of a raw token string.
func HashToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// VerifyEd25519KeyBinding verifies the client's Ed25519 self-signature binding their
// X25519 identity DH public key to their userID and keyVersion.
// Signed message: UTF8("chat-ik-dh-v1:" + userID + ":" + strconv.Itoa(keyVersion) + ":") || dhPub.
func VerifyEd25519KeyBinding(userID string, keyVersion int, signPub, dhPub, sig []byte) bool {
	if userID == "" || keyVersion < 1 {
		return false
	}
	if len(signPub) != ed25519.PublicKeySize || len(dhPub) != x25519PubKeyLen || len(sig) != ed25519.SignatureSize {
		return false
	}
	prefix := ikDHBindingDomain + userID + ":" + strconv.Itoa(keyVersion) + ":"
	msg := make([]byte, len(prefix)+len(dhPub))
	copy(msg, prefix)
	copy(msg[len(prefix):], dhPub)
	return ed25519.Verify(ed25519.PublicKey(signPub), msg, sig)
}

// DeriveClientAuthVerifierForCLI computes the exact same client-side pre-derived auth_verifier
// specified in api-contract.md 2.1:
// Argon2id(password=UTF8(password), salt=UTF8("chat-auth-v1:") || authSalt, t=2, m=32768, p=1, keyLen=32).
// Intended for CLI commands such as init-admin and tests.
func DeriveClientAuthVerifierForCLI(password string, authSalt []byte) []byte {
	saltInput := make([]byte, len(authSaltDomain)+len(authSalt))
	copy(saltInput, authSaltDomain)
	copy(saltInput[len(authSaltDomain):], authSalt)
	return argon2.IDKey(
		[]byte(password),
		saltInput,
		clientArgonTime,
		clientArgonMemory,
		clientArgonThreads,
		clientArgonKeyLen,
	)
}
