// Package apikeys provides SHA-256 hashed API key issuance, constant-time
// verification, scope authorization, memory-bounded sliding-window rate
// limiting, and Laravel HTTP middleware.
package apikeys

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/config"
)

const (
	// MaxPrefixBytes is the maximum permitted byte length of an API key prefix.
	MaxPrefixBytes = 26

	// DefaultPrefix is the default prefix prepended to newly generated API keys.
	DefaultPrefix = "ak_"

	// DefaultHeader is the default HTTP header inspected for API keys.
	DefaultHeader = "x-api-key"

	// DefaultQueryParam is the default query parameter inspected when AllowQueryParam is true.
	DefaultQueryParam = "api_key"

	// DefaultRateLimitMax is the default maximum requests per window (0 disables throttling).
	DefaultRateLimitMax = 120

	// DefaultRateLimitWindow is the default sliding rate-limit window duration.
	DefaultRateLimitWindow = 60 * time.Second

	// DefaultMaxRateLimitEntries bounds the in-memory sliding-window rate limiter.
	DefaultMaxRateLimitEntries = 10_000
)

// Config holds settings for the apikeys package.
type Config struct {
	// Prefix is prepended to newly issued keys (1..=26 printable non-whitespace ASCII bytes).
	// Read from API_KEYS_PREFIX (default "ak_").
	Prefix string

	// AcceptedPrefixes lists additional legacy prefixes accepted during prefix rotation.
	// Read from API_KEYS_ACCEPTED_PREFIXES (comma-separated).
	AcceptedPrefixes []string

	// Header is the custom HTTP header checked in addition to Authorization: Bearer.
	// Read from API_KEYS_HEADER (default "x-api-key").
	Header string

	// AllowQueryParam enables API key extraction from the query string.
	// Disabled by default because query credentials leak into logs and browser history.
	// Read from API_KEYS_ALLOW_QUERY_PARAM (default false).
	AllowQueryParam bool

	// QueryParam is the query parameter name used when AllowQueryParam is true.
	// Read from API_KEYS_QUERY_PARAM (default "api_key").
	QueryParam string

	// DefaultRateLimitMax is the default per-key max requests per window (0 disables default throttling).
	// Read from API_KEYS_DEFAULT_RATE_LIMIT_MAX (default 120).
	DefaultRateLimitMax int

	// DefaultRateLimitWindow is the default sliding-window duration.
	// Read from API_KEYS_DEFAULT_RATE_LIMIT_WINDOW_SECS (default 60s).
	DefaultRateLimitWindow time.Duration

	// MaxRateLimitEntries bounds the number of keys tracked in memory by the sliding-window limiter.
	MaxRateLimitEntries int

	// Store persists API keys and daily usage metrics. Defaults to an in-memory store.
	Store Store

	// Now returns the current time. Defaults to time.Now().UTC().
	Now func() time.Time
}

// DefaultConfig returns a Config populated with safe defaults.
func DefaultConfig() Config {
	return Config{
		Prefix:                 DefaultPrefix,
		Header:                 DefaultHeader,
		AllowQueryParam:        false,
		QueryParam:             DefaultQueryParam,
		DefaultRateLimitMax:    DefaultRateLimitMax,
		DefaultRateLimitWindow: DefaultRateLimitWindow,
		MaxRateLimitEntries:    DefaultMaxRateLimitEntries,
	}
}

const maxWindowSeconds = int64(math.MaxInt64) / int64(time.Second)

func configFromEnv(env *config.Env) (Config, error) {
	cfg := DefaultConfig()
	if env == nil {
		return cfg, nil
	}

	cfg.Prefix = env.String("API_KEYS_PREFIX", DefaultPrefix)
	if raw := env.String("API_KEYS_ACCEPTED_PREFIXES", ""); raw != "" {
		for part := range strings.SplitSeq(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				cfg.AcceptedPrefixes = append(cfg.AcceptedPrefixes, trimmed)
			}
		}
	}
	cfg.Header = env.String("API_KEYS_HEADER", DefaultHeader)
	cfg.AllowQueryParam = env.Bool("API_KEYS_ALLOW_QUERY_PARAM", false)
	cfg.QueryParam = env.String("API_KEYS_QUERY_PARAM", DefaultQueryParam)
	cfg.DefaultRateLimitMax = env.Int("API_KEYS_DEFAULT_RATE_LIMIT_MAX", DefaultRateLimitMax)
	if raw, ok := env.Lookup("API_KEYS_DEFAULT_RATE_LIMIT_WINDOW_SECS"); ok {
		windowSecs, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("%w: rate limit window seconds must be an integer", ErrInvalidInput)
		}
		if windowSecs < 0 || windowSecs > maxWindowSeconds {
			return Config{}, fmt.Errorf("%w: rate limit window seconds out of range", ErrInvalidInput)
		}
		if windowSecs > 0 {
			cfg.DefaultRateLimitWindow = time.Duration(windowSecs) * time.Second
		}
	}
	return cfg, nil
}

// ValidatePrefix ensures prefix is 1..=26 printable non-whitespace ASCII bytes.
func ValidatePrefix(prefix string) error {
	if len(prefix) == 0 || len(prefix) > MaxPrefixBytes {
		return fmt.Errorf("%w: API key prefix must be 1..=%d ASCII bytes", ErrInvalidInput, MaxPrefixBytes)
	}
	for i := 0; i < len(prefix); i++ {
		b := prefix[i]
		if b <= 0x20 || b >= 0x7f {
			return fmt.Errorf("%w: API key prefix must be printable non-whitespace ASCII", ErrInvalidInput)
		}
	}
	return nil
}

// Validate checks configuration invariants.
func (c Config) Validate() error {
	if err := ValidatePrefix(c.Prefix); err != nil {
		return err
	}
	for _, p := range c.AcceptedPrefixes {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			if err := ValidatePrefix(trimmed); err != nil {
				return fmt.Errorf("accepted prefix %q: %w", trimmed, err)
			}
		}
	}
	if strings.TrimSpace(c.Header) == "" {
		return fmt.Errorf("%w: API key header must not be empty", ErrInvalidInput)
	}
	if c.DefaultRateLimitMax < 0 {
		return fmt.Errorf("%w: default rate limit max must be >= 0", ErrInvalidInput)
	}
	if c.DefaultRateLimitWindow < 0 {
		return fmt.Errorf("%w: default rate limit window must be >= 0", ErrInvalidInput)
	}
	return nil
}

// AllAcceptedPrefixes returns the deduplicated list of active + legacy prefixes.
func (c Config) AllAcceptedPrefixes() []string {
	seen := make(map[string]struct{}, 1+len(c.AcceptedPrefixes))
	out := make([]string, 0, 1+len(c.AcceptedPrefixes))
	if c.Prefix != "" {
		seen[c.Prefix] = struct{}{}
		out = append(out, c.Prefix)
	}
	for _, raw := range c.AcceptedPrefixes {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; !exists {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}
