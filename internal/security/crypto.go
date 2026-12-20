package security

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// RandomHex returns n random bytes encoded as lowercase hex (2*n chars).
func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// RandomPassword generates a URL- and shell-safe high-entropy password.
func RandomPassword(length int) (string, error) {
	const charset = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	if length < 12 {
		length = 16
	}
	var sb strings.Builder
	sb.Grow(length)
	max := big.NewInt(int64(len(charset)))
	for i := 0; i < length; i++ {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		sb.WriteByte(charset[idx.Int64()])
	}
	return sb.String(), nil
}

// RandomPort picks an unprivileged high TCP port in [min, max].
func RandomPort(min, max int) (int, error) {
	if max <= min {
		return min, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return 0, err
	}
	return min + int(n.Int64()), nil
}

// GenerateUUID generates a standards-compliant UUIDv4 string.
func GenerateUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// GenerateRealityKeyPair creates an X25519 key pair in exact Xray-core (`xray x25519`) clamped RawURLEncoding format.
func GenerateRealityKeyPair() (privateKey string, publicKey string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	// RFC 7748 clamping matching Xray-core `xray x25519`
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", "", err
	}
	privateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
	publicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	return privateKey, publicKey, nil
}

// GenerateSS2022Key creates a base64-encoded random key for Shadowsocks 2022 (16 bytes for AES-128, 32 bytes for AES-256).
func GenerateSS2022Key(bytesLen int) (string, error) {
	if bytesLen != 16 && bytesLen != 32 {
		bytesLen = 16
	}
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// HashPassword hashes a plaintext password with bcrypt.
func HashPassword(plain string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// VerifyPassword compares a bcrypt hash with a candidate password.
func VerifyPassword(hash, plain string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

// SignSession creates a tamper-proof HMAC-SHA256 session token valid for ttl.
func SignSession(secretHex, username string, ttl time.Duration) (string, error) {
	key, err := hex.DecodeString(secretHex)
	if err != nil || len(key) < 16 {
		return "", errors.New("invalid session secret")
	}
	exp := time.Now().Add(ttl).Unix()
	nonce, err := RandomHex(8)
	if err != nil {
		return "", err
	}
	payload := fmt.Sprintf("%s|%d|%s", username, exp, nonce)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload + "|" + sig)), nil
}

// VerifySession validates the signature and expiry of a session token and returns the username.
func VerifySession(secretHex, token string) (string, bool) {
	key, err := hex.DecodeString(secretHex)
	if err != nil || len(key) < 16 || token == "" {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 4 {
		return "", false
	}
	username, expStr, nonce, sigHex := parts[0], parts[1], parts[2], parts[3]
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false
	}
	payload := fmt.Sprintf("%s|%s|%s", username, expStr, nonce)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(expected), []byte(sigHex)) != 1 {
		return "", false
	}
	return username, true
}

// LoginLimiter protects the login endpoint against brute-force attacks per client IP.
type LoginLimiter struct {
	mu           sync.Mutex
	maxAttempts  int
	lockDuration time.Duration
	entries      map[string]*limitEntry
}

type limitEntry struct {
	failures    int
	lockedUntil time.Time
	lastSeen    time.Time
}

// NewLoginLimiter creates a per-IP brute-force limiter.
func NewLoginLimiter(maxAttempts int, lockDuration time.Duration) *LoginLimiter {
	return &LoginLimiter{
		maxAttempts:  maxAttempts,
		lockDuration: lockDuration,
		entries:      make(map[string]*limitEntry),
	}
}

// IsBlocked returns true and remaining lock duration if the IP is currently locked out.
func (l *LoginLimiter) IsBlocked(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[ip]
	if !ok {
		return false, 0
	}
	now := time.Now()
	if now.Before(e.lockedUntil) {
		return true, time.Until(e.lockedUntil)
	}
	return false, 0
}

// RecordFailure increments failure counter and locks out the IP once maxAttempts is reached.
func (l *LoginLimiter) RecordFailure(ip string) (locked bool, remainingAttempts int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	e, ok := l.entries[ip]
	if !ok || now.Sub(e.lastSeen) > l.lockDuration {
		e = &limitEntry{}
		l.entries[ip] = e
	}
	e.failures++
	e.lastSeen = now
	if e.failures >= l.maxAttempts {
		e.lockedUntil = now.Add(l.lockDuration)
		e.failures = 0
		return true, 0
	}
	return false, l.maxAttempts - e.failures
}

// Reset clears failure state for an IP after successful login.
func (l *LoginLimiter) Reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}
