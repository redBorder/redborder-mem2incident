package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestReadConfig_LegacyAndSentinelDefaults(t *testing.T) {
	t.Run("legacy_yaml_applies_defaults_and_trims_blanks", func(t *testing.T) {
		tmp := filepath.Join(t.TempDir(), "legacy.yml")
		content := `
api_endpoint: "https://webui.service/api/v1/incidents"
insecure_skip_verify: true
auth_token: "legacy-token"
redis_hosts: ["  rb-manager01  ", "", "   ", "rb-manager02"]
redis_password: "secret"
`
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatalf("failed writing temp config: %v", err)
		}

		cfg, err := readConfig(tmp)
		if err != nil {
			t.Fatalf("readConfig failed: %v", err)
		}

		if len(cfg.RedisHosts) != 2 || cfg.RedisHosts[0] != "rb-manager01" || cfg.RedisHosts[1] != "rb-manager02" {
			t.Fatalf("unexpected RedisHosts: %#v", cfg.RedisHosts)
		}
		if len(cfg.RedisSentinelAddrs) != 0 {
			t.Fatalf("expected empty RedisSentinelAddrs, got %#v", cfg.RedisSentinelAddrs)
		}
		if cfg.RedisPort != 26379 {
			t.Fatalf("expected default RedisPort 26379, got %d", cfg.RedisPort)
		}
		if cfg.RedisSentinelPort != 26380 {
			t.Fatalf("expected default RedisSentinelPort 26380, got %d", cfg.RedisSentinelPort)
		}
		if cfg.RedisSentinelMaster != "mymaster" {
			t.Fatalf("expected default RedisSentinelMaster %q, got %q", "mymaster", cfg.RedisSentinelMaster)
		}
		if cfg.LoopInterval != 60 {
			t.Fatalf("expected default LoopInterval 60, got %d", cfg.LoopInterval)
		}
	})

	t.Run("sentinel_yaml_parses_all_fields_and_trims_blanks", func(t *testing.T) {
		tmp := filepath.Join(t.TempDir(), "sentinel.yml")
		content := `
api_endpoint: "https://webui.service/api/v1/incidents"
loop_interval: 15
insecure_skip_verify: false
auth_token: "sentinel-token"
redis_sentinel_addrs:
  - "  sentinel-1:26380 "
  - ""
  - "sentinel-2:26380"
redis_sentinel_port: 26381
redis_sentinel_master: "  rb-master  "
redis_sentinel_password: "sentinel-secret"
redis_hosts: ["redis.service", " "]
redis_port: 26379
redis_db: 4
redis_password: "master-secret"
`
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatalf("failed writing temp config: %v", err)
		}

		cfg, err := readConfig(tmp)
		if err != nil {
			t.Fatalf("readConfig failed: %v", err)
		}

		if len(cfg.RedisSentinelAddrs) != 2 || cfg.RedisSentinelAddrs[0] != "sentinel-1:26380" || cfg.RedisSentinelAddrs[1] != "sentinel-2:26380" {
			t.Fatalf("unexpected RedisSentinelAddrs: %#v", cfg.RedisSentinelAddrs)
		}
		if cfg.RedisSentinelPort != 26381 {
			t.Fatalf("expected RedisSentinelPort 26381, got %d", cfg.RedisSentinelPort)
		}
		if cfg.RedisSentinelMaster != "rb-master" {
			t.Fatalf("expected RedisSentinelMaster %q, got %q", "rb-master", cfg.RedisSentinelMaster)
		}
		if cfg.RedisSentinelPassword != "sentinel-secret" {
			t.Fatalf("expected RedisSentinelPassword %q, got %q", "sentinel-secret", cfg.RedisSentinelPassword)
		}
		if len(cfg.RedisHosts) != 1 || cfg.RedisHosts[0] != "redis.service" {
			t.Fatalf("unexpected RedisHosts: %#v", cfg.RedisHosts)
		}
		if cfg.RedisDB != 4 {
			t.Fatalf("expected RedisDB 4, got %d", cfg.RedisDB)
		}
		if cfg.LoopInterval != 15 {
			t.Fatalf("expected LoopInterval 15, got %d", cfg.LoopInterval)
		}
	})

	t.Run("config_yml_default_parses_cleanly", func(t *testing.T) {
		cfg, err := readConfig("config.yml.default")
		if err != nil {
			t.Fatalf("readConfig(config.yml.default) failed: %v", err)
		}
		if cfg.ApiEndpoint == "" || len(cfg.RedisHosts) == 0 || cfg.RedisPort != 26379 {
			t.Fatalf("unexpected config.yml.default parse result: %+v", cfg)
		}
		if cfg.RedisSentinelMaster != "mymaster" || cfg.RedisSentinelPort != 26380 || cfg.LoopInterval != 60 {
			t.Fatalf("unexpected defaults from config.yml.default: %+v", cfg)
		}
	})
}

func TestIncidentProcessor_ZeroDuplicate_ZeroLoss_AcrossRedisMasterSwap(t *testing.T) {
	const (
		incidentKey = "rbincident:incident:11111111-1111-1111-1111-111111111111"
		relationKey = "rbincident:relation:22222222-2222-2222-2222-222222222222"
		authSecret  = "SuperSecretAuthToken-DoNotLog-9876"
	)

	var createCalls atomic.Int32
	var linkCalls atomic.Int32

	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/incidents":
			var body map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if body["auth_token"] != authSecret {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			createCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"created"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/incidents/link":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if body["auth_token"] != authSecret ||
				body["parent_incident_uuid"] != "22222222-2222-2222-2222-222222222222" ||
				body["child_incident_uuid"] != "33333333-3333-3333-3333-333333333333" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			linkCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"linked"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiServer.Close()

	mockRedis := newMockRedisServer(t, "master")
	mockRedis.SeedKey(incidentKey, `{"title":"port scan","severity":"high"}`)
	mockRedis.SeedKey(relationKey, `"33333333-3333-3333-3333-333333333333"`)
	// Simulate mid-failover READONLY right when DEL executes (SCAN/GET still work).
	mockRedis.SetReadOnly(true)

	rdb := redis.NewClient(&redis.Options{
		Addr:       mockRedis.addr,
		MaxRetries: 1,
		Protocol:   2,
	})
	defer rdb.Close()

	cfg := &Config{
		ApiEndpoint:        apiServer.URL + "/api/v1/incidents",
		AuthToken:          authSecret,
		InsecureSkipVerify: true,
		LoopInterval:       1,
	}

	processor := NewIncidentProcessor(cfg, rdb)
	processor.deleteRetryBackoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Cycle 1: WebUI creates & links once, DEL fails with READONLY -> keys tracked in pendingDeletes.
	logs := captureLogs(t, func() {
		processor.RunOnce(ctx)
	})

	if strings.Contains(logs, authSecret) {
		t.Fatalf("AuthToken leaked into logs during incident processing: %s", logs)
	}
	if got := createCalls.Load(); got != 1 {
		t.Fatalf("Cycle 1: expected 1 incident create call, got %d", got)
	}
	if got := linkCalls.Load(); got != 1 {
		t.Fatalf("Cycle 1: expected 1 incident link call, got %d", got)
	}
	if _, ok := processor.pendingDeletes[incidentKey]; !ok {
		t.Fatalf("Cycle 1: expected %s in pendingDeletes", incidentKey)
	}
	if _, ok := processor.pendingDeletes[relationKey]; !ok {
		t.Fatalf("Cycle 1: expected %s in pendingDeletes", relationKey)
	}
	if !mockRedis.HasKey(incidentKey) || !mockRedis.HasKey(relationKey) {
		t.Fatalf("Cycle 1: expected keys to still exist in READONLY mock Redis")
	}

	// Cycle 2: Redis STILL READONLY -> pending delete retry fails, scan skips both keys -> ZERO duplicate WebUI calls!
	processor.RunOnce(ctx)

	if got := createCalls.Load(); got != 1 {
		t.Fatalf("Cycle 2: expected ZERO duplicate creates (total 1), got %d", got)
	}
	if got := linkCalls.Load(); got != 1 {
		t.Fatalf("Cycle 2: expected ZERO duplicate links (total 1), got %d", got)
	}
	if len(processor.pendingDeletes) != 2 {
		t.Fatalf("Cycle 2: expected 2 pendingDeletes, got %d", len(processor.pendingDeletes))
	}

	// Cycle 3: New master promoted (writable) -> pendingDeletes flushed, keys removed, ZERO duplicate WebUI calls!
	mockRedis.SetReadOnly(false)
	processor.RunOnce(ctx)

	if got := createCalls.Load(); got != 1 {
		t.Fatalf("Cycle 3: expected ZERO duplicate creates (total 1), got %d", got)
	}
	if got := linkCalls.Load(); got != 1 {
		t.Fatalf("Cycle 3: expected ZERO duplicate links (total 1), got %d", got)
	}
	if mockRedis.HasKey(incidentKey) {
		t.Fatalf("Cycle 3: expected %s to be deleted from Redis", incidentKey)
	}
	if mockRedis.HasKey(relationKey) {
		t.Fatalf("Cycle 3: expected %s to be deleted from Redis", relationKey)
	}
	if len(processor.pendingDeletes) != 0 {
		t.Fatalf("Cycle 3: expected pendingDeletes to be empty, got %v", processor.pendingDeletes)
	}
}

func TestKeyRegexesAndMalformedRelationKeySafety(t *testing.T) {
	validIncidents := []string{
		"rbincident:incident:11111111-1111-1111-1111-111111111111",
		"rbincident:dead-beef:incident:abcdef01-2345-6789-abcd-ef0123456789",
	}
	for _, k := range validIncidents {
		if !incidentKeyRegex.MatchString(k) {
			t.Fatalf("expected incidentKeyRegex to match %q", k)
		}
	}

	invalidIncidents := []string{
		"rbincident:incident:",
		"rbincident:relation:11111111-1111-1111-1111-111111111111",
		"other:incident:11111111-1111-1111-1111-111111111111",
	}
	for _, k := range invalidIncidents {
		if incidentKeyRegex.MatchString(k) {
			t.Fatalf("expected incidentKeyRegex NOT to match %q", k)
		}
	}

	if !relationKeyRegex.MatchString("rbincident:relation:22222222-2222-2222-2222-222222222222") {
		t.Fatalf("expected relationKeyRegex to match valid relation key")
	}
	uuid, ok := extractRelationParentUUID("rbincident:relation:22222222-2222-2222-2222-222222222222")
	if !ok || uuid != "22222222-2222-2222-2222-222222222222" {
		t.Fatalf("unexpected extractRelationParentUUID result: (%q, %v)", uuid, ok)
	}

	malformedRelations := []string{
		"",
		"rbincident",
		"rbincident:relation",
		"rbincident:relation:",
		"rbincident:relation:not-valid-uuid!",
		"rbincident:relation:1111:extra",
	}
	for _, k := range malformedRelations {
		if got, ok := extractRelationParentUUID(k); ok || got != "" {
			t.Fatalf("expected malformed relation key %q to fail safely, got (%q, %v)", k, got, ok)
		}
	}
}

func TestIncidentProcessor_ShutdownMidPostStillDeletesKey(t *testing.T) {
	const incidentKey = "rbincident:incident:44444444-4444-4444-4444-444444444444"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var createCalls atomic.Int32
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/incidents" {
			createCalls.Add(1)
			// Simulate SIGTERM arriving while WebUI POST is in flight, right before 201 returns.
			cancel()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"created"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer apiServer.Close()

	mockRedis := newMockRedisServer(t, "master")
	mockRedis.SeedKey(incidentKey, `{"title":"mid-shutdown incident"}`)

	rdb := redis.NewClient(&redis.Options{Addr: mockRedis.addr, Protocol: 2})
	defer rdb.Close()

	cfg := &Config{
		ApiEndpoint:        apiServer.URL + "/api/v1/incidents",
		AuthToken:          "tok",
		InsecureSkipVerify: true,
		LoopInterval:       1,
	}

	processor := NewIncidentProcessor(cfg, rdb)
	processor.deleteRetryBackoffs = []time.Duration{5 * time.Millisecond}
	processor.RunOnce(ctx)

	if got := createCalls.Load(); got != 1 {
		t.Fatalf("expected 1 create call, got %d", got)
	}
	if mockRedis.HasKey(incidentKey) {
		t.Fatalf("expected incident key %s to be deleted even when ctx cancelled mid-POST", incidentKey)
	}
	if len(processor.pendingDeletes) != 0 {
		t.Fatalf("expected pendingDeletes to be empty after detached cleanup DEL, got %v", processor.pendingDeletes)
	}

	// Also verify exported FlushPendingDeletes clears buffered pending keys on graceful shutdown.
	const pendingKey = "rbincident:incident:55555555-5555-5555-5555-555555555555"
	mockRedis.SeedKey(pendingKey, `{"title":"buffered"}`)
	processor.pendingDeletes[pendingKey] = struct{}{}
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer flushCancel()
	processor.FlushPendingDeletes(flushCtx)

	if mockRedis.HasKey(pendingKey) {
		t.Fatalf("expected FlushPendingDeletes to delete %s", pendingKey)
	}
	if len(processor.pendingDeletes) != 0 {
		t.Fatalf("expected pendingDeletes empty after FlushPendingDeletes, got %v", processor.pendingDeletes)
	}
}

func TestIncidentProcessor_NullJSONPayloadDoesNotPanic(t *testing.T) {
	const (
		nullKey  = "rbincident:incident:66666666-6666-6666-6666-666666666666"
		validKey = "rbincident:incident:77777777-7777-7777-7777-777777777777"
	)

	var createCalls atomic.Int32
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/incidents" {
			createCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"created"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer apiServer.Close()

	mockRedis := newMockRedisServer(t, "master")
	mockRedis.SeedKey(nullKey, "null")
	mockRedis.SeedKey(validKey, `{"title":"valid incident"}`)

	rdb := redis.NewClient(&redis.Options{Addr: mockRedis.addr, Protocol: 2})
	defer rdb.Close()

	cfg := &Config{
		ApiEndpoint:        apiServer.URL + "/api/v1/incidents",
		AuthToken:          "tok",
		InsecureSkipVerify: true,
		LoopInterval:       1,
	}

	processor := NewIncidentProcessor(cfg, rdb)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Must not panic on JSON "null" and must still process validKey.
	processor.RunOnce(ctx)

	if got := createCalls.Load(); got != 1 {
		t.Fatalf("expected valid incident to be created once despite null payload key, got %d", got)
	}
	if mockRedis.HasKey(validKey) {
		t.Fatalf("expected validKey to be deleted after processing")
	}
}
