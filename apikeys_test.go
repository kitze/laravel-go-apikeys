package apikeys_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-apikeys"
)

func intPtr(v int) *int                     { return &v }
func durPtr(v time.Duration) *time.Duration { return &v }

func newTestApp(t testing.TB, pkg *apikeys.Service, envVars map[string]string) *laravel.App {
	t.Helper()

	vars := map[string]string{
		"APP_ENV":   "testing",
		"APP_KEY":   crypt.GenerateKey(crypt.AES256CBC),
		"APP_DEBUG": "true",
	}
	for k, v := range envVars {
		vars[k] = v
	}
	env := config.NewEnv(vars)

	app, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(env),
		Env:      env,
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Get("/probe", func(r *web.Request) *web.Response {
					key, ok := apikeys.KeyFromContext(r)
					if !ok {
						return web.JSON(map[string]any{"authenticated": false})
					}
					return web.JSON(map[string]any{
						"authenticated": true,
						"id":            key.ID,
						"owner_id":      key.OwnerID,
						"request_count": key.RequestCount,
						"has_last_used": key.LastUsedAt != nil,
					})
				}).Middleware(apikeys.Middleware{})

				route.Get("/write", func(r *web.Request) *web.Response {
					key, _ := apikeys.KeyFromContext(r)
					return web.JSON(map[string]any{"ok": true, "id": key.ID})
				}).Middleware(apikeys.Middleware{Scopes: []string{"items:write"}})

				route.Get("/optional", func(r *web.Request) *web.Response {
					key, ok := apikeys.KeyFromContext(r)
					if !ok {
						return web.JSON(map[string]any{"guest": true})
					}
					return web.JSON(map[string]any{"guest": false, "id": key.ID})
				}).Middleware(apikeys.Middleware{Optional: true})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

func decodeJSONResponse(data []byte) (map[string]any, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var body map[string]any
	if err := json.Unmarshal(data, &body); err != nil {
		return nil, err
	}
	return body, nil
}

func doJSON(t testing.TB, app http.Handler, method, target string, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	body, err := decodeJSONResponse(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("%s %s: invalid JSON response (status %d): %v (body=%q)", method, target, rec.Code, err, rec.Body.String())
	}
	return rec, body
}

func TestValidatePrefixAndGenerateAndConstantTimeVerify(t *testing.T) {
	t.Parallel()

	for _, valid := range []string{"zts_", "tc_", "ak_", "a", strings.Repeat("a", apikeys.MaxPrefixBytes)} {
		if err := apikeys.ValidatePrefix(valid); err != nil {
			t.Errorf("ValidatePrefix(%q) = %v, want nil", valid, err)
		}
	}

	for _, invalid := range []string{
		"",
		"bad prefix",
		"tab\t_",
		"nl\n_",
		"🚀_",
		strings.Repeat("a", apikeys.MaxPrefixBytes+1),
	} {
		if err := apikeys.ValidatePrefix(invalid); err == nil {
			t.Errorf("ValidatePrefix(%q) = nil, want error", invalid)
		}
	}

	gen, err := apikeys.Generate("zts_")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.HasPrefix(gen.Plaintext, "zts_") {
		t.Fatalf("plaintext %q missing prefix", gen.Plaintext)
	}
	if len(gen.KeyPrefix) != len("zts_")+6 {
		t.Fatalf("KeyPrefix %q length = %d, want %d", gen.KeyPrefix, len(gen.KeyPrefix), len("zts_")+6)
	}
	if !strings.HasPrefix(gen.Plaintext, gen.KeyPrefix) {
		t.Fatalf("Plaintext should start with KeyPrefix")
	}
	if !apikeys.VerifyHash(gen.Plaintext, gen.KeyHash) {
		t.Fatalf("VerifyHash failed for generated key")
	}
	if apikeys.VerifyHash(gen.Plaintext+"x", gen.KeyHash) {
		t.Fatalf("VerifyHash accepted wrong key")
	}
	if apikeys.VerifyHash("", gen.KeyHash) || apikeys.VerifyHash(gen.Plaintext, "short") {
		t.Fatalf("VerifyHash accepted malformed input")
	}
	if strings.Contains(fmt.Sprintf("%s %#v", gen, gen), gen.Plaintext) {
		t.Fatalf("GeneratedKey leaked plaintext in String/GoString")
	}
}

func TestScopesAndWildcardFailClosed(t *testing.T) {
	t.Parallel()

	readKey := &apikeys.Key{Scopes: []string{"items:read", "projects:read"}}
	wildKey := &apikeys.Key{Scopes: []string{"*"}}
	emptyKey := &apikeys.Key{Scopes: []string{}}

	if !readKey.HasScope("items:read") || readKey.HasScope("items:write") {
		t.Fatalf("unexpected scope evaluation on readKey")
	}
	if !readKey.HasAllScopes("items:read", "projects:read") || readKey.HasAllScopes("items:read", "items:write") {
		t.Fatalf("unexpected HasAllScopes evaluation on readKey")
	}
	if readKey.HasScope("") || readKey.HasScope("   ") {
		t.Fatalf("blank required scope must fail closed")
	}
	if !wildKey.HasScope("anything:delete") || wildKey.HasScope("") {
		t.Fatalf("unexpected wildcard scope evaluation")
	}
	if emptyKey.HasScope("items:read") {
		t.Fatalf("empty scopes must fail closed")
	}
}

func TestSlidingWindowRateLimiterExactAndBounded(t *testing.T) {
	t.Parallel()

	limiter := apikeys.NewSlidingWindowLimiter(3)
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	r1 := limiter.Allow("k1", 3, 60*time.Second, base)
	if !r1.Allowed || r1.Limit != 3 || r1.Remaining != 2 {
		t.Fatalf("r1 = %+v, want allowed remaining=2", r1)
	}
	r2 := limiter.Allow("k1", 3, 60*time.Second, base.Add(20*time.Second))
	if !r2.Allowed || r2.Remaining != 1 {
		t.Fatalf("r2 = %+v, want allowed remaining=1", r2)
	}
	r3 := limiter.Allow("k1", 3, 60*time.Second, base.Add(40*time.Second))
	if !r3.Allowed || r3.Remaining != 0 {
		t.Fatalf("r3 = %+v, want allowed remaining=0", r3)
	}

	r4 := limiter.Allow("k1", 3, 60*time.Second, base.Add(50*time.Second))
	if r4.Allowed || r4.Remaining != 0 || r4.RetryAfter != 10*time.Second || !r4.ResetAt.Equal(base.Add(60*time.Second)) {
		t.Fatalf("r4 = %+v, want denied RetryAfter=10s ResetAt=+60s", r4)
	}

	r5 := limiter.Allow("k1", 3, 60*time.Second, base.Add(61*time.Second))
	if !r5.Allowed || r5.Remaining != 0 {
		t.Fatalf("r5 = %+v, want allowed remaining=0", r5)
	}

	// Memory bound: inserting 10 distinct keys keeps Len() <= maxEntries (3).
	for i := range 10 {
		limiter.Allow(fmt.Sprintf("key-%d", i), 5, 60*time.Second, base.Add(time.Duration(i)*time.Second))
	}
	if got := limiter.Len(); got > 3 {
		t.Fatalf("limiter.Len() = %d, want <= 3", got)
	}
}

func TestSlidingWindowConcurrentRaceSafe(t *testing.T) {
	t.Parallel()

	limiter := apikeys.NewSlidingWindowLimiter(64)
	now := time.Now().UTC()
	const limit = 25
	var allowed atomic.Int64
	var wg sync.WaitGroup

	for range 80 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := limiter.Allow("concurrent-key", limit, time.Minute, now)
			if res.Allowed {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := allowed.Load(); got != limit {
		t.Fatalf("concurrent allowed = %d, want exact %d", got, limit)
	}
}

func TestLaravelIntegrationMiddlewareRateLimitScopesAndLifecycle(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	pkg := apikeys.New(func(cfg *apikeys.Config) {
		cfg.Now = clock
	})
	app := newTestApp(t, pkg, map[string]string{
		"API_KEYS_PREFIX":            "zts_",
		"API_KEYS_ACCEPTED_PREFIXES": "legacy_",
	})

	ctx := app.Context(context.Background())
	svc := apikeys.From(ctx)
	if svc != pkg {
		t.Fatalf("apikeys.From(ctx) did not return registered package")
	}

	k1, err := svc.Issue(ctx, apikeys.IssueInput{
		OwnerID:         "42",
		Name:            "Primary",
		Scopes:          []string{"items:read"},
		RateLimitMax:    intPtr(2),
		RateLimitWindow: durPtr(60 * time.Second),
	})
	if err != nil {
		t.Fatalf("Issue k1: %v", err)
	}

	if strings.Contains(fmt.Sprintf("%v %#v", k1, k1), k1.Plaintext) {
		t.Fatalf("IssuedKey leaked plaintext")
	}
	rawJSON, err := json.Marshal(k1.Key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if strings.Contains(string(rawJSON), "key_hash") || strings.Contains(string(rawJSON), k1.Key.KeyHash) {
		t.Fatalf("Key JSON leaked key_hash: %s", string(rawJSON))
	}

	// Missing credential -> 401 on protected route, 200 guest on optional route.
	rec, body := doJSON(t, app, http.MethodGet, "/api/probe", nil)
	if rec.Code != http.StatusUnauthorized || body["error"] != "missing_api_key" {
		t.Fatalf("missing key: status=%d body=%v", rec.Code, body)
	}
	rec, body = doJSON(t, app, http.MethodGet, "/api/optional", nil)
	if rec.Code != http.StatusOK || body["guest"] != true {
		t.Fatalf("optional guest: status=%d body=%v", rec.Code, body)
	}

	// Invalid credential -> 401 even on optional route.
	rec, body = doJSON(t, app, http.MethodGet, "/api/optional", map[string]string{"x-api-key": "zts_does_not_exist"})
	if rec.Code != http.StatusUnauthorized || body["error"] != "invalid_api_key" {
		t.Fatalf("invalid key on optional: status=%d body=%v", rec.Code, body)
	}

	// Query param is OFF by default.
	rec, _ = doJSON(t, app, http.MethodGet, "/api/probe?api_key="+k1.Plaintext, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("query param should be off by default, got status=%d", rec.Code)
	}

	// 1st request via case-insensitive Authorization: bearer <key> succeeds with X-RateLimit headers.
	rec, body = doJSON(t, app, http.MethodGet, "/api/probe", map[string]string{"Authorization": "bearer " + k1.Plaintext})
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer auth failed: status=%d body=%v", rec.Code, body)
	}
	if body["authenticated"] != true || body["owner_id"] != "42" || body["request_count"] != float64(1) || body["has_last_used"] != true {
		t.Fatalf("unexpected probe body: %v", body)
	}
	if rec.Header().Get("X-RateLimit-Limit") != "2" || rec.Header().Get("X-RateLimit-Remaining") != "1" || rec.Header().Get("X-RateLimit-Reset") == "" {
		t.Fatalf("unexpected rate limit headers: %v", rec.Header())
	}

	// 2nd request via x-api-key to scope-protected route returns 403 insufficient_scope.
	rec, body = doJSON(t, app, http.MethodGet, "/api/write", map[string]string{"x-api-key": k1.Plaintext})
	if rec.Code != http.StatusForbidden || body["error"] != "insufficient_scope" {
		t.Fatalf("scope check: status=%d body=%v", rec.Code, body)
	}
	if rec.Header().Get("X-RateLimit-Remaining") != "0" {
		t.Fatalf("expected X-RateLimit-Remaining=0, got %q", rec.Header().Get("X-RateLimit-Remaining"))
	}

	// 3rd request within 60s window returns 429 Too Many Requests + Retry-After header.
	rec, body = doJSON(t, app, http.MethodGet, "/api/probe", map[string]string{"x-api-key": k1.Plaintext})
	if rec.Code != http.StatusTooManyRequests || body["error"] != "rate_limit_exceeded" {
		t.Fatalf("rate limit: status=%d body=%v", rec.Code, body)
	}
	if rec.Header().Get("Retry-After") == "" || rec.Header().Get("X-RateLimit-Remaining") != "0" {
		t.Fatalf("missing Retry-After or X-RateLimit-Remaining on 429: %v", rec.Header())
	}

	// Advancing clock past 60s window restores quota.
	advance(61 * time.Second)
	rec, _ = doJSON(t, app, http.MethodGet, "/api/probe", map[string]string{"x-api-key": k1.Plaintext})
	if rec.Code != http.StatusOK || rec.Header().Get("X-RateLimit-Remaining") != "1" {
		t.Fatalf("post-window request: status=%d rem=%q", rec.Code, rec.Header().Get("X-RateLimit-Remaining"))
	}

	// Wildcard key with legacy prefix passes scope-protected /api/write.
	kWild, err := svc.Issue(ctx, apikeys.IssueInput{
		OwnerID: "42",
		Name:    "Admin",
		Prefix:  "legacy_",
		Scopes:  []string{"*"},
	})
	if err != nil {
		t.Fatalf("Issue kWild: %v", err)
	}
	rec, _ = doJSON(t, app, http.MethodGet, "/api/write", map[string]string{"Authorization": "Bearer " + kWild.Plaintext})
	if rec.Code != http.StatusOK {
		t.Fatalf("wildcard key write: status=%d", rec.Code)
	}

	// Usage metering isolates keys for the same owner.
	if err := svc.RecordUsageForKey(ctx, k1.Key, "rest", "items.list"); err != nil {
		t.Fatalf("RecordUsageForKey: %v", err)
	}
	if err := svc.RecordUsageForKey(ctx, k1.Key, "rest", "items.list"); err != nil {
		t.Fatalf("RecordUsageForKey: %v", err)
	}
	if err := svc.RecordUsageForKey(ctx, kWild.Key, "rest", "items.list"); err != nil {
		t.Fatalf("RecordUsageForKey: %v", err)
	}
	usage, err := svc.UsageForOwner(ctx, "42")
	if err != nil {
		t.Fatalf("UsageForOwner: %v", err)
	}
	if len(usage) != 2 {
		t.Fatalf("usage len = %d, want 2", len(usage))
	}

	// Cross-owner disable and revoke return ErrNotFound.
	if _, err := svc.SetEnabled(ctx, "999", k1.Key.ID, false); !errors.Is(err, apikeys.ErrNotFound) {
		t.Fatalf("cross-owner SetEnabled = %v, want ErrNotFound", err)
	}
	if err := svc.Revoke(ctx, "999", k1.Key.ID); !errors.Is(err, apikeys.ErrNotFound) {
		t.Fatalf("cross-owner Revoke = %v, want ErrNotFound", err)
	}

	// Owner disable -> 401 revoked_api_key.
	if _, err := svc.SetEnabled(ctx, "42", k1.Key.ID, false); err != nil {
		t.Fatalf("SetEnabled false: %v", err)
	}
	rec, body = doJSON(t, app, http.MethodGet, "/api/probe", map[string]string{"x-api-key": k1.Plaintext})
	if rec.Code != http.StatusUnauthorized || body["error"] != "revoked_api_key" {
		t.Fatalf("disabled key: status=%d body=%v", rec.Code, body)
	}

	// Owner revoke works.
	if err := svc.Revoke(ctx, "42", k1.Key.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := svc.Verify(ctx, k1.Plaintext); !errors.Is(err, apikeys.ErrRevokedKey) {
		t.Fatalf("Verify revoked key = %v, want ErrRevokedKey", err)
	}

	// Expiration check and PruneExpired.
	past := clock().Add(-time.Minute)
	kExp, err := svc.Issue(ctx, apikeys.IssueInput{
		OwnerID:   "42",
		Name:      "Expired",
		ExpiresAt: &past,
	})
	if err != nil {
		t.Fatalf("Issue expired: %v", err)
	}
	rec, body = doJSON(t, app, http.MethodGet, "/api/probe", map[string]string{"x-api-key": kExp.Plaintext})
	if rec.Code != http.StatusUnauthorized || body["error"] != "expired_api_key" {
		t.Fatalf("expired key: status=%d body=%v", rec.Code, body)
	}

	pruned, err := svc.PruneExpired(ctx)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpired = (%d, %v), want (1, nil)", pruned, err)
	}
}

func TestOptInQueryParamAndStartupValidation(t *testing.T) {
	t.Parallel()

	pkg := apikeys.New()
	app := newTestApp(t, pkg, map[string]string{
		"API_KEYS_PREFIX":            "tc_",
		"API_KEYS_ALLOW_QUERY_PARAM": "true",
	})

	ctx := app.Context(context.Background())
	issued, err := apikeys.From(ctx).Issue(ctx, apikeys.IssueInput{
		OwnerID: "7",
		Name:    "QueryKey",
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	rec, body := doJSON(t, app, http.MethodGet, "/api/probe?api_key="+issued.Plaintext, nil)
	if rec.Code != http.StatusOK || body["owner_id"] != "7" {
		t.Fatalf("query param auth: status=%d body=%v", rec.Code, body)
	}

	// Invalid prefix must prevent Laravel application startup.
	badEnv := config.NewEnv(map[string]string{
		"APP_ENV":         "testing",
		"APP_KEY":         crypt.GenerateKey(crypt.AES256CBC),
		"API_KEYS_PREFIX": "bad prefix",
	})
	_, err = laravel.New(laravel.Options{
		Config:   config.FromEnv(badEnv),
		Env:      badEnv,
		Packages: []laravel.Package{apikeys.New()},
	})
	if err == nil {
		t.Fatalf("expected startup error for invalid API_KEYS_PREFIX, got nil")
	}
}

func TestIssueRejectsUnacceptedPrefixAndRateLimitBeforeTouchAnd401Challenge(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	svc := apikeys.New(func(cfg *apikeys.Config) {
		cfg.Prefix = "ak_"
		cfg.AcceptedPrefixes = []string{"legacy_"}
		cfg.Now = func() time.Time { return now }
	})
	app := newTestApp(t, svc, map[string]string{
		"API_KEYS_PREFIX":            "ak_",
		"API_KEYS_ACCEPTED_PREFIXES": "legacy_",
	})
	ctx := app.Context(context.Background())

	// 1. Unaccepted prefix override must be rejected before persistence.
	if _, err := svc.Issue(ctx, apikeys.IssueInput{
		OwnerID: "owner-1",
		Name:    "BadPrefix",
		Prefix:  "unknown_",
	}); !errors.Is(err, apikeys.ErrInvalidInput) {
		t.Fatalf("Issue with unaccepted prefix = %v, want ErrInvalidInput", err)
	}
	keys, err := svc.ListForOwner(ctx, "owner-1")
	if err != nil || len(keys) != 0 {
		t.Fatalf("unaccepted prefix should not have persisted any key, got %d err=%v", len(keys), err)
	}

	// 2. 401 responses must include WWW-Authenticate challenge.
	recMissing, _ := doJSON(t, app, http.MethodGet, "/api/probe", nil)
	if recMissing.Code != http.StatusUnauthorized || !strings.Contains(recMissing.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("401 missing key WWW-Authenticate=%q", recMissing.Header().Get("WWW-Authenticate"))
	}
	recInvalid, _ := doJSON(t, app, http.MethodGet, "/api/probe", map[string]string{"Authorization": "Bearer ak_invalid_token_xyz"})
	if recInvalid.Code != http.StatusUnauthorized || !strings.Contains(recInvalid.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("401 invalid key WWW-Authenticate=%q", recInvalid.Header().Get("WWW-Authenticate"))
	}

	// 3. Rate-limited requests (429) must NOT call TouchUsage / increment RequestCount.
	issued, err := svc.Issue(ctx, apikeys.IssueInput{
		OwnerID:         "owner-1",
		Name:            "Limited",
		RateLimitMax:    intPtr(1),
		RateLimitWindow: durPtr(time.Minute),
	})
	if err != nil {
		t.Fatalf("Issue limited key: %v", err)
	}
	rec1, _ := doJSON(t, app, http.MethodGet, "/api/probe", map[string]string{"x-api-key": issued.Plaintext})
	if rec1.Code != http.StatusOK {
		t.Fatalf("1st request status=%d", rec1.Code)
	}
	for range 3 {
		recRL, _ := doJSON(t, app, http.MethodGet, "/api/probe", map[string]string{"x-api-key": issued.Plaintext})
		if recRL.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429, got %d", recRL.Code)
		}
		if recRL.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("429 should not set WWW-Authenticate, got %q", recRL.Header().Get("WWW-Authenticate"))
		}
	}
	stored, err := svc.Store().FindByID(ctx, "owner-1", issued.Key.ID)
	if err != nil {
		t.Fatalf("FindByID: %v", err)
	}
	if stored.RequestCount != 1 {
		t.Fatalf("RequestCount = %d after 3 rate-limited requests, want 1", stored.RequestCount)
	}
}

func TestRateLimiterPerBucketExpiryOutOfOrderAndStoreDuplicateRejection(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	// 1. Short-window key triggering eviction must NOT purge an active long-window bucket as stale.
	limiter := apikeys.NewSlidingWindowLimiter(2)
	if r := limiter.Allow("long-key", 1, time.Hour, base); !r.Allowed {
		t.Fatalf("long-key initial should be allowed")
	}
	// short-expired finishes at base+10s; at base+2m it is genuinely expired while long-key has 58m left.
	if r := limiter.Allow("short-expired", 1, 10*time.Second, base); !r.Allowed {
		t.Fatalf("short-expired initial should be allowed")
	}
	if r := limiter.Allow("short-new", 1, time.Minute, base.Add(2*time.Minute)); !r.Allowed {
		t.Fatalf("short-new initial should be allowed")
	}
	// long-key must STILL be rate-limited (its 1h bucket survived eviction because short-expired was pruned).
	if r := limiter.Allow("long-key", 1, time.Hour, base.Add(2*time.Minute+time.Second)); r.Allowed {
		t.Fatalf("long-key active 1h bucket was prematurely evicted by short-window key")
	}

	// 2. Out-of-order timestamps in exact sliding window must remain sorted and prune accurately.
	ooo := apikeys.NewSlidingWindowLimiter(10)
	if r := ooo.Allow("k", 2, time.Minute, base.Add(2*time.Second)); !r.Allowed {
		t.Fatalf("first out-of-order allow failed")
	}
	if r := ooo.Allow("k", 2, time.Minute, base); !r.Allowed {
		t.Fatalf("second out-of-order allow failed")
	}
	// At base+61s, the entry at base has expired while base+2s is still active -> request must be allowed!
	if r := ooo.Allow("k", 2, time.Minute, base.Add(61*time.Second)); !r.Allowed {
		t.Fatalf("expired out-of-order timestamp was not pruned: %+v", r)
	}

	// 3. MemoryStore.Create rejects duplicate IDs and duplicate KeyHashes.
	store := apikeys.NewMemoryStore()
	ctx := context.Background()
	exp := base.Add(-time.Minute)
	if err := store.Create(ctx, &apikeys.Key{ID: "id-1", OwnerID: "o", KeyHash: "hash-dup", Enabled: true, ExpiresAt: &exp}); err != nil {
		t.Fatalf("Create first key: %v", err)
	}
	if err := store.Create(ctx, &apikeys.Key{ID: "id-2", OwnerID: "o", KeyHash: "hash-dup", Enabled: true}); !errors.Is(err, apikeys.ErrInvalidInput) {
		t.Fatalf("duplicate hash Create = %v, want ErrInvalidInput", err)
	}
	if err := store.Create(ctx, &apikeys.Key{ID: "id-1", OwnerID: "o", KeyHash: "hash-other", Enabled: true}); !errors.Is(err, apikeys.ErrInvalidInput) {
		t.Fatalf("duplicate id Create = %v, want ErrInvalidInput", err)
	}
}

func TestMemoryStoreTouchUsageOutOfOrder(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := apikeys.NewMemoryStore()

	t0 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(1 * time.Second)
	t2 := t0.Add(2 * time.Second)
	t3 := t0.Add(5 * time.Second)

	if err := store.Create(ctx, &apikeys.Key{
		ID:        "key-ooo",
		OwnerID:   "owner-1",
		KeyHash:   "hash-ooo",
		Enabled:   true,
		CreatedAt: t0,
		UpdatedAt: t0,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Later timestamp arrives first, earlier timestamp arrives second.
	if _, err := store.TouchUsage(ctx, "key-ooo", t2); err != nil {
		t.Fatalf("TouchUsage t2: %v", err)
	}
	if _, err := store.TouchUsage(ctx, "key-ooo", t1); err != nil {
		t.Fatalf("TouchUsage t1: %v", err)
	}

	got, err := store.FindByID(ctx, "owner-1", "key-ooo")
	if err != nil {
		t.Fatalf("FindByID: %v", err)
	}
	if got.RequestCount != 2 {
		t.Fatalf("RequestCount = %d, want 2", got.RequestCount)
	}
	if got.LastUsedAt == nil || !got.LastUsedAt.Equal(t2) {
		t.Fatalf("LastUsedAt = %v, want %v", got.LastUsedAt, t2)
	}
	if !got.UpdatedAt.Equal(t2) {
		t.Fatalf("UpdatedAt = %v, want %v", got.UpdatedAt, t2)
	}

	// Equal timestamp still increments count without regressing timestamps.
	if _, err := store.TouchUsage(ctx, "key-ooo", t2); err != nil {
		t.Fatalf("TouchUsage equal t2: %v", err)
	}
	got, err = store.FindByID(ctx, "owner-1", "key-ooo")
	if err != nil {
		t.Fatalf("FindByID after equal: %v", err)
	}
	if got.RequestCount != 3 || !got.LastUsedAt.Equal(t2) || !got.UpdatedAt.Equal(t2) {
		t.Fatalf("after equal touch: count=%d last=%v updated=%v", got.RequestCount, got.LastUsedAt, got.UpdatedAt)
	}

	// Independent comparisons: SetEnabled advances UpdatedAt to t3; a TouchUsage at t2+1s
	// advances LastUsedAt to t2+1s while preserving UpdatedAt at t3.
	if _, err := store.SetEnabled(ctx, "owner-1", "key-ooo", true, t3); err != nil {
		t.Fatalf("SetEnabled: %v", err)
	}
	t2b := t2.Add(time.Second)
	if _, err := store.TouchUsage(ctx, "key-ooo", t2b); err != nil {
		t.Fatalf("TouchUsage t2b: %v", err)
	}
	got, err = store.FindByID(ctx, "owner-1", "key-ooo")
	if err != nil {
		t.Fatalf("FindByID after SetEnabled+TouchUsage: %v", err)
	}
	if got.RequestCount != 4 || !got.LastUsedAt.Equal(t2b) || !got.UpdatedAt.Equal(t3) {
		t.Fatalf("independent monotonic check failed: count=%d last=%v (want %v) updated=%v (want %v)",
			got.RequestCount, got.LastUsedAt, t2b, got.UpdatedAt, t3)
	}

	// Channel-coordinated concurrent out-of-order variant.
	laterDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	tLater := t3.Add(10 * time.Second)
	tEarlier := t3.Add(5 * time.Second)
	go func() {
		defer wg.Done()
		if _, err := store.TouchUsage(ctx, "key-ooo", tLater); err != nil {
			t.Errorf("concurrent later TouchUsage: %v", err)
		}
		close(laterDone)
	}()
	go func() {
		defer wg.Done()
		<-laterDone
		if _, err := store.TouchUsage(ctx, "key-ooo", tEarlier); err != nil {
			t.Errorf("concurrent earlier TouchUsage: %v", err)
		}
	}()
	wg.Wait()

	got, err = store.FindByID(ctx, "owner-1", "key-ooo")
	if err != nil {
		t.Fatalf("FindByID concurrent: %v", err)
	}
	if got.RequestCount != 6 || !got.LastUsedAt.Equal(tLater) || !got.UpdatedAt.Equal(tLater) {
		t.Fatalf("concurrent out-of-order regressed: count=%d last=%v updated=%v want %v",
			got.RequestCount, got.LastUsedAt, got.UpdatedAt, tLater)
	}
}

func TestUsageForOwnerNormalizationRoundTrip(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		recorded string
		queried  string
	}{
		{name: "exact", recorded: "owner-1", queried: "owner-1"},
		{name: "spaces on record", recorded: " owner-1 ", queried: "owner-1"},
		{name: "spaces on both", recorded: " owner-1 ", queried: " owner-1 "},
		{name: "tabs and newlines on record", recorded: "\towner-1\n", queried: "owner-1"},
		{name: "spaces on query", recorded: "owner-1", queried: " owner-1 "},
		{name: "tabs and newlines on query", recorded: "owner-1", queried: "\towner-1\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			svc := apikeys.New(func(cfg *apikeys.Config) {
				cfg.Store = apikeys.NewMemoryStore()
				cfg.Now = func() time.Time { return fixedNow }
			})
			ctx := context.Background()

			if err := svc.RecordUsage(ctx, tc.recorded, "key-1", "rest", "items.list"); err != nil {
				t.Fatalf("RecordUsage(%q): %v", tc.recorded, err)
			}
			got, err := svc.UsageForOwner(ctx, tc.queried)
			if err != nil {
				t.Fatalf("UsageForOwner(%q): %v", tc.queried, err)
			}
			if len(got) != 1 {
				t.Fatalf("UsageForOwner(%q) len = %d, want 1", tc.queried, len(got))
			}
			if got[0].OwnerID != "owner-1" || got[0].Requests != 1 || got[0].Day != "2026-12-06" {
				t.Fatalf("unexpected usage row: %+v", got[0])
			}
		})
	}
}

func TestMemoryStoreUsagePartitioningPruningAndConcurrency(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := apikeys.NewMemoryStore()

	// Populate 3 owners with multiple days and operations.
	for _, rec := range []struct {
		owner, key, day, transport, op string
		count                          int
	}{
		{"owner-a", "k1", "2026-12-04", "rest", "items.get", 2},
		{"owner-a", "k1", "2026-12-06", "rest", "items.list", 3},
		{"owner-a", "k2", "2026-12-06", "mcp", "items.create", 1},
		{"owner-b", "k3", "2026-12-03", "rest", "items.delete", 4},
		{"owner-c", "k4", "2026-12-05", "rest", "items.update", 5},
	} {
		for range rec.count {
			if err := store.RecordUsage(ctx, rec.owner, rec.key, rec.day, rec.transport, rec.op); err != nil {
				t.Fatalf("RecordUsage: %v", err)
			}
		}
	}

	usageA, err := store.UsageByOwner(ctx, "owner-a")
	if err != nil {
		t.Fatalf("UsageByOwner(owner-a): %v", err)
	}
	if len(usageA) != 3 {
		t.Fatalf("owner-a usage len = %d, want 3", len(usageA))
	}
	// Verify descending day, then ascending key ID ordering.
	if usageA[0].Day != "2026-12-06" || usageA[0].APIKeyID != "k1" || usageA[0].Requests != 3 ||
		usageA[1].Day != "2026-12-06" || usageA[1].APIKeyID != "k2" || usageA[1].Requests != 1 ||
		usageA[2].Day != "2026-12-04" || usageA[2].APIKeyID != "k1" || usageA[2].Requests != 2 {
		t.Fatalf("unexpected owner-a ordering/counts: %+v", usageA)
	}

	absent, err := store.UsageByOwner(ctx, "owner-absent")
	if err != nil {
		t.Fatalf("UsageByOwner(absent): %v", err)
	}
	if len(absent) != 0 {
		t.Fatalf("absent owner usage len = %d, want 0", len(absent))
	}

	// Prune strictly older than 2026-12-05 -> deletes owner-a 12-04 and owner-b 12-03 (2 buckets).
	pruned, err := store.PruneUsageBefore(ctx, "2026-12-05")
	if err != nil || pruned != 2 {
		t.Fatalf("PruneUsageBefore = (%d, %v), want (2, nil)", pruned, err)
	}
	usageB, _ := store.UsageByOwner(ctx, "owner-b")
	if len(usageB) != 0 {
		t.Fatalf("owner-b after prune len = %d, want 0", len(usageB))
	}
	usageC, _ := store.UsageByOwner(ctx, "owner-c")
	if len(usageC) != 1 || usageC[0].Requests != 5 {
		t.Fatalf("owner-c after prune = %+v, want 1 bucket with 5 requests", usageC)
	}

	// Concurrent reader/writer stress test under -race.
	var wg sync.WaitGroup
	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	for i := range 8 {
		owner := fmt.Sprintf("conc-owner-%d", i%3)
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			for j := range 20 {
				id := fmt.Sprintf("k-%d-%d", idx, j)
				_ = store.Create(ctx, &apikeys.Key{
					ID:        id,
					OwnerID:   owner,
					KeyHash:   "hash-" + id,
					Enabled:   true,
					CreatedAt: now.Add(time.Duration(j) * time.Second),
					UpdatedAt: now,
				})
				_ = store.RecordUsage(ctx, owner, id, "2026-12-06", "rest", "op")
				_, _ = store.TouchUsage(ctx, id, now.Add(time.Duration(20-j)*time.Second))
			}
		}(i)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = store.ListByOwner(ctx, owner)
				_, _ = store.UsageByOwner(ctx, owner)
			}
		}()
	}
	wg.Wait()
}

func TestPruneUsageBeforeRejectsMalformedDates(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := apikeys.NewMemoryStore()
	svc := apikeys.New(func(c *apikeys.Config) {
		c.Store = store
	})

	if err := store.RecordUsage(ctx, "owner-1", "k1", "2026-10-01", "rest", "op"); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if err := store.RecordUsage(ctx, "owner-1", "k1", "2026-09-15", "rest", "op"); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}

	for _, bad := range []string{"2026-2-01", "2026-02-30", "", "invalid", "2026-10-01T00:00:00Z"} {
		if n, err := store.PruneUsageBefore(ctx, bad); !errors.Is(err, apikeys.ErrInvalidInput) || n != 0 {
			t.Fatalf("store.PruneUsageBefore(%q) = (%d, %v), want (0, ErrInvalidInput)", bad, n, err)
		}
		if n, err := svc.PruneUsageBefore(ctx, bad); !errors.Is(err, apikeys.ErrInvalidInput) || n != 0 {
			t.Fatalf("svc.PruneUsageBefore(%q) = (%d, %v), want (0, ErrInvalidInput)", bad, n, err)
		}
	}

	// Both records must remain untouched.
	rows, err := store.UsageByOwner(ctx, "owner-1")
	if err != nil || len(rows) != 2 {
		t.Fatalf("UsageByOwner after invalid prune = (%d, %v), want 2", len(rows), err)
	}

	// Valid cutoff preserves record exactly on the cutoff date and prunes older ones.
	pruned, err := svc.PruneUsageBefore(ctx, "2026-10-01")
	if err != nil || pruned != 1 {
		t.Fatalf("PruneUsageBefore(2026-10-01) = (%d, %v), want (1, nil)", pruned, err)
	}
	rows, _ = store.UsageByOwner(ctx, "owner-1")
	if len(rows) != 1 || rows[0].Day != "2026-10-01" {
		t.Fatalf("remaining rows = %+v, want only 2026-10-01", rows)
	}
}

func TestSetEnabledAndRevokeMonotonicUpdatedAt(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := apikeys.NewMemoryStore()
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	if err := store.Create(ctx, &apikeys.Key{
		ID:        "k-mono",
		OwnerID:   "owner-1",
		KeyHash:   "hash-mono",
		Enabled:   true,
		CreatedAt: base,
		UpdatedAt: base.Add(10 * time.Second),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	k, err := store.SetEnabled(ctx, "owner-1", "k-mono", false, base.Add(5*time.Second))
	if err != nil {
		t.Fatalf("SetEnabled: %v", err)
	}
	if !k.UpdatedAt.Equal(base.Add(10 * time.Second)) {
		t.Fatalf("SetEnabled regressed UpdatedAt to %v, want %v", k.UpdatedAt, base.Add(10*time.Second))
	}

	if err := store.Revoke(ctx, "owner-1", "k-mono", base.Add(3*time.Second)); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	got, err := store.FindByID(ctx, "owner-1", "k-mono")
	if err != nil {
		t.Fatalf("FindByID: %v", err)
	}
	if !got.UpdatedAt.Equal(base.Add(10 * time.Second)) {
		t.Fatalf("Revoke regressed UpdatedAt to %v, want %v", got.UpdatedAt, base.Add(10*time.Second))
	}
}

func TestConfigureCallbackRunsOnceAndPreservesStoreAcrossRegister(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// Case 1: Normal Laravel registration runs callback exactly once.
	var calls1 atomic.Int32
	pkg1 := apikeys.New(func(c *apikeys.Config) {
		calls1.Add(1)
		c.Store = apikeys.NewMemoryStore()
	})
	_ = newTestApp(t, pkg1, map[string]string{"API_KEYS_PREFIX": "zts_"})
	if got := calls1.Load(); got != 1 {
		t.Fatalf("normal registration callback calls = %d, want 1", got)
	}

	// Case 2: Issuing a key before registration preserves the callback-created store and key.
	var calls2 atomic.Int32
	var createdStore apikeys.Store
	pkg2 := apikeys.New(func(c *apikeys.Config) {
		calls2.Add(1)
		s := apikeys.NewMemoryStore()
		createdStore = s
		c.Store = s
	})

	issued, err := pkg2.Issue(ctx, apikeys.IssueInput{
		OwnerID: "owner-pre",
		Name:    "PreReg",
	})
	if err != nil {
		t.Fatalf("pre-register Issue: %v", err)
	}

	_ = newTestApp(t, pkg2, map[string]string{})
	if got := calls2.Load(); got != 1 {
		t.Fatalf("pre-used registration callback calls = %d, want 1", got)
	}
	if pkg2.Store() != createdStore {
		t.Fatalf("Register replaced pre-initialized store")
	}
	if _, err := pkg2.Verify(ctx, issued.Plaintext); err != nil {
		t.Fatalf("pre-register issued key lost after Register: %v", err)
	}
}

func TestFailedRegisterDoesNotMutateExistingServiceState(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := apikeys.NewMemoryStore()
	svc := apikeys.New(func(c *apikeys.Config) {
		c.Store = store
	})

	issued, err := svc.Issue(ctx, apikeys.IssueInput{
		OwnerID: "owner-keep",
		Name:    "Existing",
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	beforeCfg := svc.Config()

	badEnv := config.NewEnv(map[string]string{
		"APP_ENV":         "testing",
		"APP_KEY":         crypt.GenerateKey(crypt.AES256CBC),
		"API_KEYS_PREFIX": "bad prefix",
	})
	_, err = laravel.New(laravel.Options{
		Config:   config.FromEnv(badEnv),
		Env:      badEnv,
		Packages: []laravel.Package{svc},
	})
	if err == nil {
		t.Fatal("expected Register to fail for invalid API_KEYS_PREFIX")
	}

	afterCfg := svc.Config()
	if afterCfg.Prefix != beforeCfg.Prefix {
		t.Fatalf("failed Register mutated Prefix from %q to %q", beforeCfg.Prefix, afterCfg.Prefix)
	}
	if svc.Store() != store {
		t.Fatal("failed Register replaced store")
	}
	if _, err := svc.Verify(ctx, issued.Plaintext); err != nil {
		t.Fatalf("existing record broken after failed Register: %v", err)
	}
}

func TestConfigFromEnvWindowSecondsRangeAndOverflow(t *testing.T) {
	t.Parallel()

	maxValidSecs := int64(math.MaxInt64) / int64(time.Second)

	// Normal value succeeds.
	svcNormal := apikeys.New()
	_ = newTestApp(t, svcNormal, map[string]string{
		"API_KEYS_DEFAULT_RATE_LIMIT_WINDOW_SECS": "120",
	})
	if got := svcNormal.Config().DefaultRateLimitWindow; got != 120*time.Second {
		t.Fatalf("normal window = %v, want 120s", got)
	}

	// Max representable whole-second duration succeeds.
	svcMax := apikeys.New()
	_ = newTestApp(t, svcMax, map[string]string{
		"API_KEYS_DEFAULT_RATE_LIMIT_WINDOW_SECS": strconv.FormatInt(maxValidSecs, 10),
	})
	if got := svcMax.Config().DefaultRateLimitWindow; got != time.Duration(maxValidSecs)*time.Second {
		t.Fatalf("max valid window = %v, want %v", got, time.Duration(maxValidSecs)*time.Second)
	}

	// Overflow (+1 above max), negative, and non-numeric must fail registration.
	for _, bad := range []string{
		strconv.FormatInt(maxValidSecs+1, 10),
		"-10",
		"999999999999999999999999",
		"not-a-number",
	} {
		badEnv := config.NewEnv(map[string]string{
			"APP_ENV": "testing",
			"APP_KEY": crypt.GenerateKey(crypt.AES256CBC),
			"API_KEYS_DEFAULT_RATE_LIMIT_WINDOW_SECS": bad,
		})
		_, err := laravel.New(laravel.Options{
			Config:   config.FromEnv(badEnv),
			Env:      badEnv,
			Packages: []laravel.Package{apikeys.New()},
		})
		if err == nil {
			t.Fatalf("expected registration error for API_KEYS_DEFAULT_RATE_LIMIT_WINDOW_SECS=%q", bad)
		}
	}
}

func TestConfigAcceptedPrefixesCallerMutationIsolated(t *testing.T) {
	t.Parallel()

	callerSlice := []string{"leg1_", "leg2_"}
	svc := apikeys.New(func(c *apikeys.Config) {
		c.AcceptedPrefixes = callerSlice
	})

	// Trigger initialization, then mutate caller slice concurrently while reading Config().
	_ = svc.Config()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 50 {
			callerSlice[0] = fmt.Sprintf("mut_%d_", i)
		}
	}()
	go func() {
		defer wg.Done()
		for range 50 {
			got := svc.Config().AcceptedPrefixes
			if len(got) != 2 || got[0] != "leg1_" || got[1] != "leg2_" {
				t.Errorf("Config().AcceptedPrefixes mutated to %v", got)
				return
			}
		}
	}()
	wg.Wait()
}

func TestExactLimiterRetryAfterLimitReduction(t *testing.T) {
	t.Parallel()

	limiter := apikeys.NewSlidingWindowLimiter(10)
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	window := 60 * time.Second

	for _, off := range []time.Duration{0, 10 * time.Second, 20 * time.Second} {
		if r := limiter.Allow("k-red", 3, window, base.Add(off)); !r.Allowed {
			t.Fatalf("initial allow at +%v failed", off)
		}
	}

	// Lower limit from 3 to 1 at t=30s; all 3 entries must expire -> t=80s (RetryAfter=50s).
	res := limiter.Allow("k-red", 1, window, base.Add(30*time.Second))
	if res.Allowed {
		t.Fatal("expected denied after limit reduction")
	}
	wantReset := base.Add(80 * time.Second)
	if !res.ResetAt.Equal(wantReset) || res.RetryAfter != 50*time.Second {
		t.Fatalf("got ResetAt=%v RetryAfter=%v, want ResetAt=%v RetryAfter=50s", res.ResetAt, res.RetryAfter, wantReset)
	}
	if r := limiter.Allow("k-red", 1, window, wantReset.Add(-time.Nanosecond)); r.Allowed {
		t.Fatal("expected still denied 1ns before ResetAt")
	}
	if r := limiter.Allow("k-red", 1, window, wantReset); !r.Allowed {
		t.Fatalf("expected allowed at ResetAt %v, got %+v", wantReset, r)
	}
}

func TestApproxLimiterRetryAfterAccuracy(t *testing.T) {
	t.Parallel()

	const limit = 5000
	window := 60 * time.Second
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1. Full previous bucket at exact start of next window: should NOT report ~60s!
	l1 := apikeys.NewSlidingWindowLimiter(10)
	for range limit {
		if r := l1.Allow("k", limit, window, base); !r.Allowed {
			t.Fatal("filling prev bucket failed")
		}
	}
	nextWin := base.Add(window)
	res1 := l1.Allow("k", limit, window, nextWin)
	if res1.Allowed {
		t.Fatal("expected blocked at exact boundary of full prev bucket")
	}
	if res1.RetryAfter > time.Second {
		t.Fatalf("full prev bucket RetryAfter = %v, want <= 1s (not full 60s window)", res1.RetryAfter)
	}
	if r := l1.Allow("k", limit, window, res1.ResetAt); !r.Allowed {
		t.Fatalf("expected allowed at reported ResetAt %v, got %+v", res1.ResetAt, r)
	}

	// 2. Partially occupied current bucket (prev=5000, curr=2500 at +30s): should unblock shortly after, not at window end.
	l3 := apikeys.NewSlidingWindowLimiter(10)
	for range limit {
		l3.Allow("k", limit, window, base)
	}
	tPartial := nextWin.Add(30 * time.Second)
	// At +30s, weight = 0.5, prev*weight = 2500; 2500 requests succeed (curr becomes 2500), 2501st blocks!
	for i := range 2500 {
		if r := l3.Allow("k", limit, window, tPartial.Add(time.Millisecond)); !r.Allowed {
			t.Fatalf("request %d at +30s+1ms unexpectedly blocked: %+v", i, r)
		}
	}
	// Now curr=2500, prev=5000. At +30s+1ms, est = 2500 + 5000*(29.999/60) = 4999.91 -> 1 more makes curr=2501 -> est=5000.91 -> blocked!
	blocked := l3.Allow("k", limit, window, tPartial.Add(time.Millisecond))
	if blocked.Allowed {
		// One more brings curr=2501, definitely blocked at +30s+1ms.
		blocked = l3.Allow("k", limit, window, tPartial.Add(time.Millisecond))
	}
	if blocked.Allowed {
		t.Fatal("expected partial bucket to be blocked")
	}
	if blocked.RetryAfter >= 5*time.Second {
		t.Fatalf("partial bucket RetryAfter = %v, want small wait (<5s), not rest of window", blocked.RetryAfter)
	}
	if r := l3.Allow("k", limit, window, blocked.ResetAt); !r.Allowed {
		t.Fatalf("partial bucket not allowed at ResetAt %v: %+v", blocked.ResetAt, r)
	}

	// 3. Full current bucket (curr=5000 at +10s): must wait until just past next window boundary (~50s).
	l4 := apikeys.NewSlidingWindowLimiter(10)
	t10 := base.Add(10 * time.Second)
	for range limit {
		if r := l4.Allow("k", limit, window, t10); !r.Allowed {
			t.Fatal("filling full current bucket failed")
		}
	}
	fullBlocked := l4.Allow("k", limit, window, t10)
	if fullBlocked.Allowed {
		t.Fatal("expected full current bucket to be blocked")
	}
	if fullBlocked.RetryAfter < 50*time.Second || fullBlocked.RetryAfter > 51*time.Second {
		t.Fatalf("full current bucket RetryAfter = %v, want ~50s", fullBlocked.RetryAfter)
	}
	if r := l4.Allow("k", limit, window, fullBlocked.ResetAt); !r.Allowed {
		t.Fatalf("full current bucket not allowed at ResetAt %v: %+v", fullBlocked.ResetAt, r)
	}
}

func TestUsageByOwnerDeterministicTransportOrder(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := apikeys.NewMemoryStore()

	for _, tr := range []string{"rest", "grpc", "graphql"} {
		if err := store.RecordUsage(ctx, "owner-t", "k1", "2026-12-10", tr, "items.list"); err != nil {
			t.Fatalf("RecordUsage(%s): %v", tr, err)
		}
	}

	want := []string{"graphql", "grpc", "rest"}
	for range 20 {
		rows, err := store.UsageByOwner(ctx, "owner-t")
		if err != nil {
			t.Fatalf("UsageByOwner: %v", err)
		}
		if len(rows) != 3 {
			t.Fatalf("len = %d, want 3", len(rows))
		}
		for i, w := range want {
			if rows[i].Transport != w {
				t.Fatalf("rows[%d].Transport = %q, want %q (full=%+v)", i, rows[i].Transport, w, rows)
			}
		}
	}
}

func TestDecodeJSONResponseHelper(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		data    string
		wantErr bool
	}{
		{"valid object", `{"ok":true}`, false},
		{"empty body", "", false},
		{"malformed json", `{"ok":`, true},
		{"html error", `<html><body>500</body></html>`, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeJSONResponse([]byte(tc.data))
			if (err != nil) != tc.wantErr {
				t.Fatalf("decodeJSONResponse(%q) err=%v, wantErr=%v", tc.data, err, tc.wantErr)
			}
		})
	}
}
