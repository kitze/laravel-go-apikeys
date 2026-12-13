package apikeys

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/web"
)

// AuthStatus classifies the result of authenticating an HTTP request.
type AuthStatus int

const (
	StatusMissing AuthStatus = iota
	StatusInvalid
	StatusExpired
	StatusRevoked
	StatusRateLimited
	StatusValid
)

// AuthOutcome contains the full authentication and rate-limit result for a request.
type AuthOutcome struct {
	Status    AuthStatus
	Key       *Key
	RateLimit *RateLimitResult
}

type keyContextKey struct{}

// WithKey returns a context carrying the authenticated API key.
func WithKey(ctx context.Context, key *Key) context.Context {
	return context.WithValue(ctx, keyContextKey{}, key)
}

// KeyFromContext returns the authenticated API key attached by Middleware, if any.
func KeyFromContext(ctx context.Context) (*Key, bool) {
	key, ok := ctx.Value(keyContextKey{}).(*Key)
	return key, ok && key != nil
}

// Service manages API key issuance, verification, rate limiting, and usage metering.
// It implements laravel.Package and can be registered in laravel.Options.Packages.
type Service struct {
	configure []func(*Config)

	mu               sync.RWMutex
	initialized      bool
	cfg              Config
	acceptedPrefixes []string
	store            Store
	limiter          *SlidingWindowLimiter
}

// New creates a new apikeys Service and laravel.Package.
// Each configure function runs once during initialization (either on Register
// or lazily on first standalone use).
func New(configure ...func(*Config)) *Service {
	return &Service{
		configure: slices.Clone(configure),
	}
}

func normalizeConfig(cfg Config) Config {
	if cfg.Header == "" {
		cfg.Header = DefaultHeader
	}
	if cfg.QueryParam == "" {
		cfg.QueryParam = DefaultQueryParam
	}
	if cfg.MaxRateLimitEntries <= 0 {
		cfg.MaxRateLimitEntries = DefaultMaxRateLimitEntries
	}
	cfg.AcceptedPrefixes = slices.Clone(cfg.AcceptedPrefixes)
	return cfg
}

func (s *Service) prepareConfig(base Config) Config {
	cfg := base
	cfg.AcceptedPrefixes = slices.Clone(base.AcceptedPrefixes)
	for _, fn := range s.configure {
		if fn != nil {
			fn(&cfg)
		}
	}
	return normalizeConfig(cfg)
}

func mergeEnvIntoInitialized(current, envCfg Config, env *config.Env) Config {
	merged := current
	merged.AcceptedPrefixes = slices.Clone(current.AcceptedPrefixes)
	if env == nil {
		return normalizeConfig(merged)
	}
	def := DefaultConfig()
	if _, ok := env.Lookup("API_KEYS_PREFIX"); ok && current.Prefix == def.Prefix {
		merged.Prefix = envCfg.Prefix
	}
	if _, ok := env.Lookup("API_KEYS_ACCEPTED_PREFIXES"); ok && len(current.AcceptedPrefixes) == 0 {
		merged.AcceptedPrefixes = slices.Clone(envCfg.AcceptedPrefixes)
	}
	if _, ok := env.Lookup("API_KEYS_HEADER"); ok && current.Header == def.Header {
		merged.Header = envCfg.Header
	}
	if _, ok := env.Lookup("API_KEYS_ALLOW_QUERY_PARAM"); ok && current.AllowQueryParam == def.AllowQueryParam {
		merged.AllowQueryParam = envCfg.AllowQueryParam
	}
	if _, ok := env.Lookup("API_KEYS_QUERY_PARAM"); ok && current.QueryParam == def.QueryParam {
		merged.QueryParam = envCfg.QueryParam
	}
	if _, ok := env.Lookup("API_KEYS_DEFAULT_RATE_LIMIT_MAX"); ok && current.DefaultRateLimitMax == def.DefaultRateLimitMax {
		merged.DefaultRateLimitMax = envCfg.DefaultRateLimitMax
	}
	if _, ok := env.Lookup("API_KEYS_DEFAULT_RATE_LIMIT_WINDOW_SECS"); ok && current.DefaultRateLimitWindow == def.DefaultRateLimitWindow {
		merged.DefaultRateLimitWindow = envCfg.DefaultRateLimitWindow
	}
	return normalizeConfig(merged)
}

func (s *Service) installConfigLocked(cfg Config) {
	cfg = normalizeConfig(cfg)
	if s.store == nil {
		if cfg.Store != nil {
			s.store = cfg.Store
		} else {
			s.store = NewMemoryStore()
		}
	} else if cfg.Store != nil && !s.initialized {
		s.store = cfg.Store
	}
	if s.limiter == nil || s.limiter.maxEntries != cfg.MaxRateLimitEntries {
		s.limiter = NewSlidingWindowLimiter(cfg.MaxRateLimitEntries)
	}
	s.cfg = cfg
	s.acceptedPrefixes = cfg.AllAcceptedPrefixes()
	s.initialized = true
}

func (s *Service) ensureInitialized() {
	s.mu.RLock()
	if s.initialized {
		s.mu.RUnlock()
		return
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.initialized {
		return
	}
	cfg := s.prepareConfig(DefaultConfig())
	s.installConfigLocked(cfg)
}

// Register installs the apikeys service into a Laravel application.
func (s *Service) Register(app *laravel.Registrar) error {
	env := app.Env()
	envCfg, err := configFromEnv(env)
	if err != nil {
		return fmt.Errorf("apikeys: %w", err)
	}

	s.mu.Lock()
	var candidate Config
	if s.initialized {
		// Callbacks already ran and store may already hold records; preserve
		// runtime dependencies and apply unset-by-callback env settings.
		candidate = mergeEnvIntoInitialized(s.cfg, envCfg, env)
	} else {
		candidate = s.prepareConfig(envCfg)
	}
	if err := candidate.Validate(); err != nil {
		s.mu.Unlock()
		return fmt.Errorf("apikeys: %w", err)
	}
	s.installConfigLocked(candidate)
	s.mu.Unlock()

	app.Services(s)
	return nil
}

// From returns the apikeys Service registered on ctx's Laravel application.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

// Config returns a snapshot of the service configuration.
func (s *Service) Config() Config {
	s.ensureInitialized()
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.AcceptedPrefixes = slices.Clone(s.cfg.AcceptedPrefixes)
	return cp
}

// Store returns the underlying Store.
func (s *Service) Store() Store {
	s.ensureInitialized()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.store
}

func (s *Service) state() (Config, []string, Store, *SlidingWindowLimiter) {
	s.ensureInitialized()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg, s.acceptedPrefixes, s.store, s.limiter
}

func stripBearerScheme(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 7 && strings.EqualFold(trimmed[:7], "bearer ") {
		token := strings.TrimSpace(trimmed[7:])
		if token != "" {
			return token, true
		}
	}
	return "", false
}

func isPlausibleToken(token string, acceptedPrefixes []string) bool {
	if token == "" || len(token) > maxTokenLen {
		return false
	}
	for i := 0; i < len(token); i++ {
		b := token[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	if len(acceptedPrefixes) == 0 {
		return true
	}
	for _, prefix := range acceptedPrefixes {
		if strings.HasPrefix(token, prefix) {
			return true
		}
	}
	return false
}

// ExtractToken extracts an API key candidate from Authorization: Bearer, the
// configured custom header (default x-api-key), or (only when AllowQueryParam
// is enabled) the configured query parameter.
// The second return value reports whether any credential was present on the request.
func (s *Service) ExtractToken(r *web.Request) (string, bool) {
	cfg, prefixes, _, _ := s.state()
	sawCredential := false

	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if token, ok := stripBearerScheme(auth); ok {
			sawCredential = true
			if isPlausibleToken(token, prefixes) {
				return token, true
			}
		}
	}

	if headerVal := strings.TrimSpace(r.Header.Get(cfg.Header)); headerVal != "" {
		sawCredential = true
		candidate := headerVal
		if bearer, ok := stripBearerScheme(headerVal); ok {
			candidate = bearer
		}
		if isPlausibleToken(candidate, prefixes) {
			return candidate, true
		}
	}

	if cfg.AllowQueryParam && r.URL != nil {
		if qval := strings.TrimSpace(r.URL.Query().Get(cfg.QueryParam)); qval != "" {
			sawCredential = true
			if isPlausibleToken(qval, prefixes) {
				return qval, true
			}
		}
	}

	return "", sawCredential
}

// Issue generates, hashes, and persists a new API key, returning the plaintext secret once.
func (s *Service) Issue(ctx context.Context, input IssueInput) (*IssuedKey, error) {
	cfg, prefixes, store, _ := s.state()

	prefix := cfg.Prefix
	if input.Prefix != "" {
		prefix = input.Prefix
	}
	if err := ValidatePrefix(prefix); err != nil {
		return nil, err
	}
	if len(prefixes) > 0 && !slices.Contains(prefixes, prefix) {
		return nil, fmt.Errorf("%w: prefix %q is not in accepted prefixes", ErrInvalidInput, prefix)
	}

	ownerID := normalizeOwnerID(input.OwnerID)
	name := strings.TrimSpace(input.Name)
	if ownerID == "" || len(ownerID) > maxOwnerIDLen {
		return nil, fmt.Errorf("%w: owner_id must be 1..=%d bytes", ErrInvalidInput, maxOwnerIDLen)
	}
	if name == "" || len(name) > maxKeyNameLen {
		return nil, fmt.Errorf("%w: name must be 1..=%d bytes", ErrInvalidInput, maxKeyNameLen)
	}
	if input.RateLimitMax != nil && *input.RateLimitMax < 0 {
		return nil, fmt.Errorf("%w: rate_limit_max must be >= 0", ErrInvalidInput)
	}
	if input.RateLimitWindow != nil && *input.RateLimitWindow <= 0 {
		return nil, fmt.Errorf("%w: rate_limit_window must be positive", ErrInvalidInput)
	}

	gen, err := Generate(prefix)
	if err != nil {
		return nil, err
	}

	now := cfg.now()
	scopes := slices.Clone(input.Scopes)
	if scopes == nil {
		scopes = []string{}
	}

	record := &Key{
		ID:              uuid.NewString(),
		OwnerID:         ownerID,
		Name:            name,
		Prefix:          gen.Prefix,
		KeyPrefix:       gen.KeyPrefix,
		KeyHash:         gen.KeyHash,
		Enabled:         true,
		Scopes:          scopes,
		RateLimitMax:    input.RateLimitMax,
		RateLimitWindow: input.RateLimitWindow,
		ExpiresAt:       input.ExpiresAt,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	if err := store.Create(ctx, record); err != nil {
		return nil, err
	}

	return &IssuedKey{
		Key:       record.Clone(),
		Plaintext: gen.Plaintext,
	}, nil
}

// Verify verifies a plaintext API key using constant-time hash comparison,
// checks revocation and expiration, and updates RequestCount / LastUsedAt.
func (s *Service) Verify(ctx context.Context, plaintext string) (*Key, error) {
	cfg, prefixes, store, _ := s.state()

	trimmed := strings.TrimSpace(plaintext)
	if !isPlausibleToken(trimmed, prefixes) {
		return nil, ErrInvalidKey
	}

	hash := HashKey(trimmed)
	found, err := store.FindByHash(ctx, hash)
	if err != nil {
		if isNotFound(err) {
			return nil, ErrInvalidKey
		}
		return nil, err
	}

	if !VerifyHash(trimmed, found.KeyHash) {
		return nil, ErrInvalidKey
	}

	now := cfg.now()
	if found.IsRevoked() {
		return nil, ErrRevokedKey
	}
	if found.IsExpired(now) {
		return nil, ErrExpiredKey
	}

	updated, err := store.TouchUsage(ctx, found.ID, now)
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// CheckRateLimit evaluates the per-key sliding-window rate limit for key.
func (s *Service) CheckRateLimit(key *Key) RateLimitResult {
	cfg, _, _, limiter := s.state()
	now := cfg.now()

	limit := cfg.DefaultRateLimitMax
	if key.RateLimitMax != nil {
		limit = *key.RateLimitMax
	}
	if limit <= 0 {
		return RateLimitResult{Allowed: true, Limit: 0, Remaining: 0, ResetAt: now}
	}

	window := cfg.DefaultRateLimitWindow
	if key.RateLimitWindow != nil && *key.RateLimitWindow > 0 {
		window = *key.RateLimitWindow
	}
	if window <= 0 {
		window = DefaultRateLimitWindow
	}

	return limiter.Allow(key.ID, limit, window, now)
}

// AuthenticateRequest performs full HTTP API key extraction, verification, and rate limiting.
func (s *Service) AuthenticateRequest(r *web.Request) (*AuthOutcome, error) {
	token, present := s.ExtractToken(r)
	if !present {
		return &AuthOutcome{Status: StatusMissing}, nil
	}
	if token == "" {
		return &AuthOutcome{Status: StatusInvalid}, nil
	}

	cfg, prefixes, store, _ := s.state()
	trimmed := strings.TrimSpace(token)
	if !isPlausibleToken(trimmed, prefixes) {
		return &AuthOutcome{Status: StatusInvalid}, nil
	}

	found, err := store.FindByHash(r.Context(), HashKey(trimmed))
	if err != nil {
		if isNotFound(err) {
			return &AuthOutcome{Status: StatusInvalid}, nil
		}
		return nil, err
	}
	if !VerifyHash(trimmed, found.KeyHash) {
		return &AuthOutcome{Status: StatusInvalid}, nil
	}

	now := cfg.now()
	if found.IsRevoked() {
		return &AuthOutcome{Status: StatusRevoked}, nil
	}
	if found.IsExpired(now) {
		return &AuthOutcome{Status: StatusExpired}, nil
	}

	rl := s.CheckRateLimit(found)
	if !rl.Allowed {
		return &AuthOutcome{
			Status:    StatusRateLimited,
			Key:       found,
			RateLimit: &rl,
		}, nil
	}

	key, err := store.TouchUsage(r.Context(), found.ID, now)
	if err != nil {
		switch {
		case errors.Is(err, ErrRevokedKey):
			return &AuthOutcome{Status: StatusRevoked}, nil
		case errors.Is(err, ErrExpiredKey):
			return &AuthOutcome{Status: StatusExpired}, nil
		case isNotFound(err):
			return &AuthOutcome{Status: StatusInvalid}, nil
		default:
			return nil, err
		}
	}

	return &AuthOutcome{
		Status:    StatusValid,
		Key:       key,
		RateLimit: &rl,
	}, nil
}

// ListForOwner returns all API keys belonging to ownerID.
func (s *Service) ListForOwner(ctx context.Context, ownerID string) ([]*Key, error) {
	_, _, store, _ := s.state()
	return store.ListByOwner(ctx, ownerID)
}

// SetEnabled enables or disables an API key owned by ownerID.
func (s *Service) SetEnabled(ctx context.Context, ownerID, keyID string, enabled bool) (*Key, error) {
	cfg, _, store, _ := s.state()
	return store.SetEnabled(ctx, ownerID, keyID, enabled, cfg.now())
}

// Revoke revokes an API key owned by ownerID and resets its rate-limit bucket.
func (s *Service) Revoke(ctx context.Context, ownerID, keyID string) error {
	cfg, _, store, limiter := s.state()
	if err := store.Revoke(ctx, ownerID, keyID, cfg.now()); err != nil {
		return err
	}
	limiter.Reset(keyID)
	return nil
}

// PruneExpired deletes expired API keys from the backing store.
func (s *Service) PruneExpired(ctx context.Context) (int64, error) {
	cfg, _, store, _ := s.state()
	return store.PruneExpired(ctx, cfg.now())
}

func normalizeOwnerID(ownerID string) string {
	return strings.TrimSpace(ownerID)
}

// RecordUsage records a daily UTC usage event for (ownerID, keyID, transport, operation).
func (s *Service) RecordUsage(ctx context.Context, ownerID, keyID, transport, operation string) error {
	cfg, _, store, _ := s.state()
	ownerID = normalizeOwnerID(ownerID)
	transport = strings.TrimSpace(transport)
	operation = strings.TrimSpace(operation)
	if ownerID == "" || len(ownerID) > maxOwnerIDLen ||
		transport == "" || len(transport) > 32 ||
		operation == "" || len(operation) > 128 {
		return fmt.Errorf("%w: invalid usage metering dimensions", ErrInvalidInput)
	}
	day := cfg.now().UTC().Format("2006-01-02")
	return store.RecordUsage(ctx, ownerID, keyID, day, transport, operation)
}

// RecordUsageForKey records daily UTC usage bound directly to a verified Key.
func (s *Service) RecordUsageForKey(ctx context.Context, key *Key, transport, operation string) error {
	if key == nil {
		return fmt.Errorf("%w: key is required", ErrInvalidInput)
	}
	return s.RecordUsage(ctx, key.OwnerID, key.ID, transport, operation)
}

// UsageForOwner returns all daily UTC usage buckets for ownerID.
func (s *Service) UsageForOwner(ctx context.Context, ownerID string) ([]UsageDaily, error) {
	_, _, store, _ := s.state()
	return store.UsageByOwner(ctx, normalizeOwnerID(ownerID))
}

// PruneUsageBefore deletes daily usage buckets strictly older than beforeDay (YYYY-MM-DD).
func (s *Service) PruneUsageBefore(ctx context.Context, beforeDay string) (int64, error) {
	if err := validateUsageDay(beforeDay); err != nil {
		return 0, err
	}
	_, _, store, _ := s.state()
	return store.PruneUsageBefore(ctx, beforeDay)
}

// Middleware returns a configured Laravel Middleware bound to this Service and optional required scopes.
func (s *Service) Middleware(scopes ...string) Middleware {
	return Middleware{
		Service: s,
		Scopes:  scopes,
	}
}

// Middleware authenticates incoming Laravel HTTP requests using API keys,
// enforces per-key sliding-window rate limits, validates optional required scopes,
// sets X-RateLimit-* / Retry-After headers, and attaches the authenticated *Key
// to the request context (retrievable via KeyFromContext).
type Middleware struct {
	// Service to authenticate against. If nil, resolved from the request context via From(r).
	Service *Service
	// Scopes lists all scopes required on the authenticated key.
	Scopes []string
	// Optional allows unauthenticated requests (no credential present) to continue.
	// Invalid, expired, revoked, or rate-limited credentials are still rejected.
	Optional bool
}

// Handle implements web.Middleware.
func (m Middleware) Handle(r *web.Request, next web.Next) *web.Response {
	svc := m.Service
	if svc == nil {
		svc = From(r)
	}

	outcome, err := svc.AuthenticateRequest(r)
	if err != nil {
		return web.Fail(err)
	}

	switch outcome.Status {
	case StatusMissing:
		if m.Optional {
			return next(r)
		}
		return jsonError(ErrMissingKey)
	case StatusInvalid:
		return jsonError(ErrInvalidKey)
	case StatusExpired:
		return jsonError(ErrExpiredKey)
	case StatusRevoked:
		return jsonError(ErrRevokedKey)
	case StatusRateLimited:
		retrySecs := retryAfterSeconds(outcome.RateLimit)
		res := web.JSON(map[string]any{
			"error":       ErrRateLimited.Code,
			"message":     ErrRateLimited.Message,
			"retry_after": retrySecs,
		}).WithStatus(http.StatusTooManyRequests)
		applyRateLimitHeaders(res, outcome.RateLimit)
		res.Header.Set("Retry-After", strconv.Itoa(retrySecs))
		return res
	case StatusValid:
		if len(m.Scopes) > 0 && !outcome.Key.HasAllScopes(m.Scopes...) {
			res := jsonError(ErrInsufficientScope)
			applyRateLimitHeaders(res, outcome.RateLimit)
			return res
		}
		res := next(r.WithContext(WithKey(r.Context(), outcome.Key)))
		applyRateLimitHeaders(res, outcome.RateLimit)
		return res
	default:
		return jsonError(ErrInvalidKey)
	}
}

func jsonError(e *Error) *web.Response {
	res := web.JSON(map[string]any{
		"error":   e.Code,
		"message": e.Message,
	}).WithStatus(e.HTTPStatus)
	if e.HTTPStatus == http.StatusUnauthorized {
		if e == ErrMissingKey {
			res = res.WithHeader("WWW-Authenticate", `Bearer realm="api"`)
		} else {
			res = res.WithHeader("WWW-Authenticate", `Bearer realm="api", error="invalid_token"`)
		}
	}
	return res
}

func applyRateLimitHeaders(res *web.Response, rl *RateLimitResult) {
	if res == nil || rl == nil || rl.Limit <= 0 {
		return
	}
	if res.Header == nil {
		res.Header = make(http.Header)
	}
	res.Header.Set("X-RateLimit-Limit", strconv.Itoa(rl.Limit))
	res.Header.Set("X-RateLimit-Remaining", strconv.Itoa(rl.Remaining))
	res.Header.Set("X-RateLimit-Reset", strconv.FormatInt(rl.ResetAt.Unix(), 10))
}

func retryAfterSeconds(rl *RateLimitResult) int {
	if rl == nil || rl.RetryAfter <= 0 {
		return 1
	}
	secs := int(math.Ceil(rl.RetryAfter.Seconds()))
	if secs < 1 {
		return 1
	}
	return secs
}
