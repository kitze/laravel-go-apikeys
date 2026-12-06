package apikeys

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	// rawSecretBytes yields 36 unpadded base64url characters (216 bits of CSPRNG entropy).
	rawSecretBytes = 27
	previewChars   = 6
	maxTokenLen    = 128
	maxOwnerIDLen  = 128
	maxKeyNameLen  = 120
)

// Error is a status-coded domain error compatible with go.laravel.com/web.Fail.
type Error struct {
	Code       string
	Message    string
	HTTPStatus int
}

func (e *Error) Error() string   { return e.Message }
func (e *Error) StatusCode() int { return e.HTTPStatus }

var (
	// ErrNotFound indicates the requested API key does not exist (or belongs to another owner).
	ErrNotFound = &Error{Code: "not_found", Message: "API key not found.", HTTPStatus: http.StatusNotFound}
	// ErrInvalidInput indicates invalid arguments were passed when issuing or configuring keys.
	ErrInvalidInput = &Error{Code: "invalid_input", Message: "Invalid API key input.", HTTPStatus: http.StatusUnprocessableEntity}
	// ErrMissingKey indicates no API key credential was supplied on the request.
	ErrMissingKey = &Error{Code: "missing_api_key", Message: "API key required.", HTTPStatus: http.StatusUnauthorized}
	// ErrInvalidKey indicates the supplied API key did not match any active key.
	ErrInvalidKey = &Error{Code: "invalid_api_key", Message: "Invalid API key.", HTTPStatus: http.StatusUnauthorized}
	// ErrExpiredKey indicates the supplied API key has expired.
	ErrExpiredKey = &Error{Code: "expired_api_key", Message: "API key has expired.", HTTPStatus: http.StatusUnauthorized}
	// ErrRevokedKey indicates the supplied API key has been disabled or revoked.
	ErrRevokedKey = &Error{Code: "revoked_api_key", Message: "API key has been revoked.", HTTPStatus: http.StatusUnauthorized}
	// ErrInsufficientScope indicates the authenticated API key lacks a required scope.
	ErrInsufficientScope = &Error{Code: "insufficient_scope", Message: "API key lacks required scope.", HTTPStatus: http.StatusForbidden}
	// ErrRateLimited indicates the API key exceeded its sliding-window rate limit.
	ErrRateLimited = &Error{Code: "rate_limit_exceeded", Message: "API key rate limit exceeded.", HTTPStatus: http.StatusTooManyRequests}
)

// Key represents a persisted API key record. KeyHash is omitted from JSON serialization.
type Key struct {
	ID              string         `json:"id"`
	OwnerID         string         `json:"owner_id"`
	Name            string         `json:"name"`
	Prefix          string         `json:"prefix"`
	KeyPrefix       string         `json:"key_prefix"`
	KeyHash         string         `json:"-"`
	Enabled         bool           `json:"enabled"`
	RevokedAt       *time.Time     `json:"revoked_at,omitempty"`
	Scopes          []string       `json:"scopes"`
	RateLimitMax    *int           `json:"rate_limit_max,omitempty"`
	RateLimitWindow *time.Duration `json:"rate_limit_window,omitempty"`
	RequestCount    int64          `json:"request_count"`
	LastUsedAt      *time.Time     `json:"last_used_at,omitempty"`
	ExpiresAt       *time.Time     `json:"expires_at,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

// Clone returns a deep copy of the Key so callers cannot mutate store state.
func (k *Key) Clone() *Key {
	if k == nil {
		return nil
	}
	cp := *k
	if k.Scopes != nil {
		cp.Scopes = slices.Clone(k.Scopes)
	}
	if k.RateLimitMax != nil {
		v := *k.RateLimitMax
		cp.RateLimitMax = &v
	}
	if k.RateLimitWindow != nil {
		v := *k.RateLimitWindow
		cp.RateLimitWindow = &v
	}
	if k.RevokedAt != nil {
		v := *k.RevokedAt
		cp.RevokedAt = &v
	}
	if k.LastUsedAt != nil {
		v := *k.LastUsedAt
		cp.LastUsedAt = &v
	}
	if k.ExpiresAt != nil {
		v := *k.ExpiresAt
		cp.ExpiresAt = &v
	}
	return &cp
}

// HasScope reports whether this key holds the requested scope (or wildcard "*").
// Empty required scopes and empty granted scopes fail closed (false).
func (k *Key) HasScope(scope string) bool {
	if k == nil || strings.TrimSpace(scope) == "" || len(k.Scopes) == 0 {
		return false
	}
	for _, granted := range k.Scopes {
		if granted == "*" || granted == scope {
			return true
		}
	}
	return false
}

// HasAllScopes reports whether this key satisfies every required scope.
func (k *Key) HasAllScopes(required ...string) bool {
	for _, scope := range required {
		if !k.HasScope(scope) {
			return false
		}
	}
	return true
}

// IsExpired reports whether the key has passed its expiration timestamp.
func (k *Key) IsExpired(now time.Time) bool {
	if k == nil || k.ExpiresAt == nil {
		return false
	}
	return !now.Before(*k.ExpiresAt)
}

// IsRevoked reports whether the key has been disabled or revoked.
func (k *Key) IsRevoked() bool {
	if k == nil {
		return true
	}
	return !k.Enabled || k.RevokedAt != nil
}

// IsActive reports whether the key is enabled, not revoked, and not expired at now.
func (k *Key) IsActive(now time.Time) bool {
	return !k.IsRevoked() && !k.IsExpired(now)
}

// GeneratedKey holds the output of Generate. Plaintext is shown once and redacted
// by String/GoString to prevent accidental leakage into logs.
type GeneratedKey struct {
	Plaintext string
	Prefix    string
	KeyPrefix string
	KeyHash   string
}

func (g GeneratedKey) String() string {
	return fmt.Sprintf("GeneratedKey{KeyPrefix:%q, Plaintext:[REDACTED]}", g.KeyPrefix)
}

func (g GeneratedKey) GoString() string {
	return g.String()
}

// IssueInput specifies parameters for creating a new API key.
type IssueInput struct {
	OwnerID         string
	Name            string
	Prefix          string
	Scopes          []string
	ExpiresAt       *time.Time
	RateLimitMax    *int
	RateLimitWindow *time.Duration
}

// IssuedKey pairs the persisted Key metadata with the one-time Plaintext secret.
// String/GoString intentionally redact Plaintext.
type IssuedKey struct {
	Key       *Key   `json:"record"`
	Plaintext string `json:"key"`
}

func (i IssuedKey) String() string {
	var id, kp string
	if i.Key != nil {
		id = i.Key.ID
		kp = i.Key.KeyPrefix
	}
	return fmt.Sprintf("IssuedKey{ID:%q, KeyPrefix:%q, Plaintext:[REDACTED]}", id, kp)
}

func (i IssuedKey) GoString() string {
	return i.String()
}

// HashKey computes the lowercase hex-encoded SHA-256 digest of a plaintext API key.
func HashKey(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// VerifyHash checks whether plaintext matches expectedHash in constant time.
func VerifyHash(plaintext, expectedHash string) bool {
	if plaintext == "" || len(expectedHash) != sha256.Size*2 {
		return false
	}
	actual := HashKey(plaintext)
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expectedHash)) == 1
}

// Generate creates a new CSPRNG-backed API key with the given prefix.
func Generate(prefix string) (*GeneratedKey, error) {
	if err := ValidatePrefix(prefix); err != nil {
		return nil, err
	}

	raw := make([]byte, rawSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("apikeys: generate random bytes: %w", err)
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	plaintext := prefix + secret
	preview := secret
	if len(preview) > previewChars {
		preview = preview[:previewChars]
	}

	return &GeneratedKey{
		Plaintext: plaintext,
		Prefix:    prefix,
		KeyPrefix: prefix + preview,
		KeyHash:   HashKey(plaintext),
	}, nil
}

// IsError reports whether err matches target via errors.Is.
func isNotFound(err error) bool {
	return errors.Is(err, ErrNotFound)
}
