package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	redisDialTimeout  = 2 * time.Second
	redisReadTimeout  = 3 * time.Second
	redisWriteTimeout = 3 * time.Second
	redisMaxRetries   = 3
	redisProbeTimeout = 5 * time.Second
)

var defaultStartupRetryBackoffs = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	2 * time.Second,
	2 * time.Second,
}

// RedisRole represents the parsed response of a Redis ROLE command.
type RedisRole struct {
	Role         string
	ReplicaCount int
	MasterHost   string
	MasterPort   int
}

type parsedRedisEndpoint struct {
	addr      string
	username  string
	password  string
	hasPass   bool
	db        int
	hasDB     bool
	tlsConfig *tls.Config
}

// NormalizeRedisAddr extracts a sanitized host:port address suitable for dialing
// or logging without leaking embedded URL credentials. It handles bare hostnames,
// host:port pairs, bare/bracketed IPv6 literals, and redis:// or rediss:// URLs
// (including @ in query/fragment and unescaped #, ?, / inside passwords).
func NormalizeRedisAddr(raw string, defaultPort int) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}

	if rest, isURL := stripRedisURLScheme(s); isURL {
		hostPort := extractHostPortFromRedisURL(s, rest)
		if hostPort == "" {
			return ""
		}
		return formatHostPort(hostPort, defaultPort)
	}

	return formatHostPort(s, defaultPort)
}

func stripRedisURLScheme(s string) (string, bool) {
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "redis://") {
		return s[len("redis://"):], true
	}
	if strings.HasPrefix(lower, "rediss://") {
		return s[len("rediss://"):], true
	}
	return s, false
}

func hasURLScheme(s string) bool {
	return strings.Contains(s, "://")
}

func extractHostPortFromRedisURL(raw, rest string) string {
	if u, err := url.Parse(raw); err == nil && isTrustedParsedRedisURL(u) {
		return u.Host
	}

	// Fallback for URLs whose password contains unescaped '#', '?', or '/'.
	// Scan '@' positions to locate the authority boundary without ever returning
	// userinfo/password segments as a host.
	atIdx := -1
	searchStart := 0
	var fallbackHost string
	for {
		pos := strings.IndexByte(rest[searchStart:], '@')
		if pos < 0 {
			break
		}
		idx := searchStart + pos
		atIdx = idx
		after := rest[idx+1:]
		if u, err := url.Parse("redis://" + after); err == nil && isTrustedParsedRedisURL(u) {
			return u.Host
		}
		if hostPart := takeAuthoritySegment(after); hostPart != "" {
			fallbackHost = hostPart
		}
		searchStart = idx + 1
	}

	if atIdx >= 0 {
		return fallbackHost
	}
	// No '@' in URL: there are no credentials; strip any path/query/fragment.
	return takeAuthoritySegment(rest)
}

func isValidPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func hasHostPortAfterAt(s string) bool {
	searchStart := 0
	for {
		pos := strings.IndexByte(s[searchStart:], '@')
		if pos < 0 {
			return false
		}
		idx := searchStart + pos
		after := s[idx+1:]
		cand := takeAuthoritySegmentOrAmp(after)
		if host, port, err := net.SplitHostPort(cand); err == nil && host != "" && isValidPort(port) {
			return true
		}
		searchStart = idx + 1
	}
}

func takeAuthoritySegmentOrAmp(s string) string {
	end := len(s)
	for i := 0; i < len(s); i++ {
		if s[i] == '/' || s[i] == '?' || s[i] == '#' || s[i] == '&' {
			end = i
			break
		}
	}
	return strings.TrimSpace(s[:end])
}

func isTrustedParsedRedisURL(u *url.URL) bool {
	if u == nil || u.Hostname() == "" {
		return false
	}
	if p := u.Port(); p != "" && !isValidPort(p) {
		return false
	}
	// An '@' in the path indicates an unescaped '/' inside the password before '@host'.
	if strings.Contains(u.Path, "@") || hasHostPortAfterAt(u.Path) {
		return false
	}
	// An '@host:port' inside query or fragment indicates an unescaped '?' or '#'
	// inside the password (even when the query contains '=' or path is non-empty).
	if hasHostPortAfterAt(u.RawQuery) || hasHostPortAfterAt(u.Fragment) {
		return false
	}
	// An '@' in raw query without a preceding '=' indicates an unescaped '?'
	// inside the password (e.g. redis://user:123?pass@host).
	if at := strings.IndexByte(u.RawQuery, '@'); at >= 0 {
		if eq := strings.IndexByte(u.RawQuery, '='); eq < 0 || eq > at {
			return false
		}
	}
	// An '@' in fragment when there is no path or query indicates an unescaped '#'
	// inside the password (e.g. redis://user:p@ss#1@host:6379).
	if u.Path == "" && u.RawQuery == "" && strings.Contains(u.Fragment, "@") {
		return false
	}
	return true
}

func takeAuthoritySegment(s string) string {
	end := len(s)
	for i := 0; i < len(s); i++ {
		if s[i] == '/' || s[i] == '?' || s[i] == '#' {
			end = i
			break
		}
	}
	return strings.TrimSpace(s[:end])
}

func formatHostPort(hostPort string, defaultPort int) string {
	s := strings.TrimSpace(hostPort)
	if s == "" {
		return ""
	}
	portStr := ""
	if defaultPort > 0 {
		portStr = strconv.Itoa(defaultPort)
	}

	if host, port, err := net.SplitHostPort(s); err == nil {
		if port == "" {
			if portStr == "" {
				return host
			}
			return net.JoinHostPort(host, portStr)
		}
		return net.JoinHostPort(host, port)
	}

	// Handle bracketed IPv6 without port (e.g. "[::1]") or bare IPv6 ("fd00::1")
	// or bare hostname ("redis.service").
	host := strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if portStr == "" {
		return host
	}
	return net.JoinHostPort(host, portStr)
}

func parseRedisEndpoint(raw string, defaultPort int) (parsedRedisEndpoint, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedRedisEndpoint{}, errors.New("empty redis address")
	}

	if hasURLScheme(s) {
		idx := strings.Index(s, "://")
		scheme := s[:idx]
		if !strings.EqualFold(scheme, "redis") && !strings.EqualFold(scheme, "rediss") {
			return parsedRedisEndpoint{}, fmt.Errorf("unsupported Redis URL scheme %q", scheme)
		}

		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" || !isTrustedParsedRedisURL(u) {
			sanitized := NormalizeRedisAddr(s, defaultPort)
			if sanitized == "" {
				sanitized = "<redacted>"
			}
			if err != nil {
				return parsedRedisEndpoint{}, fmt.Errorf("invalid redis URL for %s: %s", sanitized, sanitizeURLParseErr(err, s))
			}
			return parsedRedisEndpoint{}, fmt.Errorf("invalid redis URL for %s: invalid Redis URL format or embedded credentials must be percent-encoded", sanitized)
		}

		opts, err := redis.ParseURL(s)
		if err != nil {
			sanitized := NormalizeRedisAddr(s, defaultPort)
			if sanitized == "" {
				sanitized = "<redacted>"
			}
			return parsedRedisEndpoint{}, fmt.Errorf("invalid redis URL for %s: %s", sanitized, sanitizeURLParseErr(err, s))
		}

		addr := opts.Addr
		if u.Port() == "" && defaultPort > 0 {
			addr = formatHostPort(u.Hostname(), defaultPort)
		}

		hasPass := false
		if u.User != nil {
			_, hasPass = u.User.Password()
		}
		hasDB := strings.Trim(u.Path, "/") != "" || u.Query().Has("db")

		return parsedRedisEndpoint{
			addr:      addr,
			username:  opts.Username,
			password:  opts.Password,
			hasPass:   hasPass,
			db:        opts.DB,
			hasDB:     hasDB,
			tlsConfig: opts.TLSConfig,
		}, nil
	}

	addr := formatHostPort(s, defaultPort)
	if addr == "" {
		return parsedRedisEndpoint{}, errors.New("invalid empty redis address")
	}
	return parsedRedisEndpoint{addr: addr}, nil
}

func sanitizeURLParseErr(err error, raw string) string {
	// Never echo raw URL fragments or go-redis ParseURL errors when '@' is present,
	// as go-redis error messages can include unescaped password segments.
	if strings.Contains(raw, "@") {
		return "invalid Redis URL format or embedded credentials must be percent-encoded"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err.Error()
	}
	return err.Error()
}

// QueryRedisRole issues a ROLE command and validates the reply structure.
func QueryRedisRole(ctx context.Context, rdb *redis.Client) (RedisRole, error) {
	if rdb == nil {
		return RedisRole{}, errors.New("redis client is nil")
	}
	res, err := rdb.Do(ctx, "ROLE").Result()
	if err != nil {
		return RedisRole{}, fmt.Errorf("ROLE command failed: %w", err)
	}

	arr, ok := res.([]interface{})
	if !ok || len(arr) == 0 {
		return RedisRole{}, fmt.Errorf("malformed ROLE reply: expected non-empty array, got %T", res)
	}

	roleStr, ok := asRedisString(arr[0])
	if !ok || strings.TrimSpace(roleStr) == "" {
		return RedisRole{}, fmt.Errorf("malformed ROLE reply: invalid role element %T", arr[0])
	}
	roleName := strings.ToLower(strings.TrimSpace(roleStr))

	switch roleName {
	case "master":
		if len(arr) < 3 {
			return RedisRole{}, fmt.Errorf("malformed master ROLE reply: expected at least 3 elements, got %d", len(arr))
		}
		replicas, ok := arr[2].([]interface{})
		if !ok {
			return RedisRole{}, fmt.Errorf("malformed master ROLE reply: expected replica list, got %T", arr[2])
		}
		return RedisRole{
			Role:         "master",
			ReplicaCount: len(replicas),
		}, nil

	case "slave", "replica":
		if len(arr) < 3 {
			return RedisRole{}, fmt.Errorf("malformed slave ROLE reply: expected at least 3 elements, got %d", len(arr))
		}
		masterHost, ok := asRedisString(arr[1])
		if !ok || strings.TrimSpace(masterHost) == "" {
			return RedisRole{}, errors.New("malformed slave ROLE reply: missing master host")
		}
		masterHost = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(masterHost), "]"), "[")

		masterPort, ok := asRedisPort(arr[2])
		if !ok {
			return RedisRole{}, fmt.Errorf("malformed slave ROLE reply: invalid master port %v", arr[2])
		}
		return RedisRole{
			Role:       "slave",
			MasterHost: masterHost,
			MasterPort: masterPort,
		}, nil

	case "sentinel":
		return RedisRole{Role: "sentinel"}, nil

	default:
		return RedisRole{}, fmt.Errorf("malformed ROLE reply: unknown role %q", roleName)
	}
}

func asRedisString(v interface{}) (string, bool) {
	switch val := v.(type) {
	case string:
		return val, true
	case []byte:
		return string(val), true
	default:
		return "", false
	}
}

func asRedisPort(v interface{}) (int, bool) {
	var port int
	switch val := v.(type) {
	case int64:
		port = int(val)
	case int:
		port = val
	case uint64:
		if val > 65535 {
			return 0, false
		}
		port = int(val)
	case string:
		p, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return 0, false
		}
		port = p
	case []byte:
		p, err := strconv.Atoi(strings.TrimSpace(string(val)))
		if err != nil {
			return 0, false
		}
		port = p
	default:
		return 0, false
	}
	if port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

// ConnectRedis connects to Redis using Sentinel discovery, ROLE-guarded standalone
// fallback, or legacy redis_hosts auto-upgrade/redirect with bounded startup retries.
func ConnectRedis(ctx context.Context, cfg *Config) (*redis.Client, error) {
	return connectRedisWithRetries(ctx, cfg, defaultStartupRetryBackoffs)
}

func connectRedisWithRetries(ctx context.Context, cfg *Config, backoffs []time.Duration) (*redis.Client, error) {
	if cfg == nil {
		return nil, errors.New("redis configuration is nil")
	}

	cfgCopy := *cfg
	cfgCopy.RedisHosts = append([]string(nil), cfg.RedisHosts...)
	cfgCopy.RedisSentinelAddrs = append([]string(nil), cfg.RedisSentinelAddrs...)
	applyConfigDefaults(&cfgCopy)

	if len(cfgCopy.RedisSentinelAddrs) == 0 && len(cfgCopy.RedisHosts) == 0 {
		return nil, errors.New("no Redis endpoints configured: both redis_sentinel_addrs and redis_hosts are empty")
	}

	// Validate configured endpoints up front so malformed URLs (including rediss://)
	// are rejected immediately and never downgraded to plaintext.
	sentinelEndpoints, err := parseEndpoints(cfgCopy.RedisSentinelAddrs, cfgCopy.RedisSentinelPort)
	if err != nil {
		return nil, err
	}
	hostEndpoints, err := parseEndpoints(cfgCopy.RedisHosts, cfgCopy.RedisPort)
	if err != nil {
		return nil, err
	}

	totalAttempts := len(backoffs) + 1
	var lastErr error

	for attempt := 0; attempt < totalAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		rdb, err := connectRedisOnce(ctx, &cfgCopy, sentinelEndpoints, hostEndpoints)
		if err == nil {
			return rdb, nil
		}
		lastErr = err

		if attempt < len(backoffs) {
			wait := backoffs[attempt]
			log.Printf("Redis connection attempt %d/%d failed: %v (retrying in %v)", attempt+1, totalAttempts, err, wait)
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}

	return nil, fmt.Errorf("failed to connect to Redis after %d attempts: %w", totalAttempts, lastErr)
}

func parseEndpoints(raws []string, defaultPort int) ([]parsedRedisEndpoint, error) {
	if len(raws) == 0 {
		return nil, nil
	}
	endpoints := make([]parsedRedisEndpoint, 0, len(raws))
	for _, raw := range raws {
		ep, err := parseRedisEndpoint(raw, defaultPort)
		if err != nil {
			return nil, err
		}
		endpoints = append(endpoints, ep)
	}
	return endpoints, nil
}

func connectRedisOnce(
	ctx context.Context,
	cfg *Config,
	sentinelEndpoints []parsedRedisEndpoint,
	hostEndpoints []parsedRedisEndpoint,
) (*redis.Client, error) {
	// Explicit Sentinel mode
	if len(sentinelEndpoints) > 0 {
		rdb, sentinelErr := connectViaSentinel(ctx, cfg, sentinelEndpoints)
		if sentinelErr == nil {
			return rdb, nil
		}

		if len(hostEndpoints) == 0 {
			return nil, sentinelErr
		}

		log.Printf("Sentinel discovery failed (%v); checking redis_hosts for single-node standalone fallback", sentinelErr)
		fallbackClient, fallbackErr := connectStandaloneFallback(ctx, cfg, hostEndpoints)
		if fallbackErr == nil {
			return fallbackClient, nil
		}
		return nil, fmt.Errorf("sentinel failed (%v); standalone fallback rejected/failed (%v)", sentinelErr, fallbackErr)
	}

	// Legacy redis_hosts-only mode
	return connectLegacyHosts(ctx, cfg, hostEndpoints)
}

func connectViaSentinel(ctx context.Context, cfg *Config, sentinelEndpoints []parsedRedisEndpoint) (*redis.Client, error) {
	addrs := make([]string, 0, len(sentinelEndpoints))
	sentinelPassword := cfg.RedisSentinelPassword
	sentinelUsername := ""
	var tlsCfg *tls.Config

	for _, ep := range sentinelEndpoints {
		addrs = append(addrs, ep.addr)
		if sentinelPassword == "" && ep.hasPass {
			sentinelPassword = ep.password
		}
		if sentinelUsername == "" && ep.username != "" {
			sentinelUsername = ep.username
		}
		if tlsCfg == nil && ep.tlsConfig != nil {
			tlsCfg = ep.tlsConfig.Clone()
		}
	}

	failoverOpts := &redis.FailoverOptions{
		MasterName:       cfg.RedisSentinelMaster,
		SentinelAddrs:    addrs,
		SentinelUsername: sentinelUsername,
		SentinelPassword: sentinelPassword,
		Password:         cfg.RedisPassword,
		DB:               cfg.RedisDB,
		TLSConfig:        tlsCfg,
		DialTimeout:      redisDialTimeout,
		ReadTimeout:      redisReadTimeout,
		WriteTimeout:     redisWriteTimeout,
		MaxRetries:       redisMaxRetries,
		DialerRetries:    1,
		Protocol:         2,
	}

	rdb := redis.NewFailoverClient(failoverOpts)
	probeCtx, cancel := context.WithTimeout(ctx, redisProbeTimeout)
	defer cancel()

	if err := rdb.Ping(probeCtx).Err(); err != nil {
		_ = rdb.Close()
		return nil, fmt.Errorf("sentinel failover PING failed for master %q via %v: %w", cfg.RedisSentinelMaster, addrs, err)
	}

	role, err := QueryRedisRole(probeCtx, rdb)
	if err != nil {
		_ = rdb.Close()
		return nil, fmt.Errorf("sentinel failover ROLE failed for master %q: %w", cfg.RedisSentinelMaster, err)
	}
	if role.Role != "master" {
		_ = rdb.Close()
		return nil, fmt.Errorf("sentinel returned non-master node (role=%s) for %q", role.Role, cfg.RedisSentinelMaster)
	}

	log.Printf("Connected to Redis master %q via Sentinel %v (db=%d)", cfg.RedisSentinelMaster, addrs, cfg.RedisDB)
	return rdb, nil
}

func buildStandaloneOptions(cfg *Config, ep parsedRedisEndpoint) *redis.Options {
	password := cfg.RedisPassword
	if ep.hasPass {
		password = ep.password
	}
	db := cfg.RedisDB
	if ep.hasDB {
		db = ep.db
	}
	var tlsCfg *tls.Config
	if ep.tlsConfig != nil {
		tlsCfg = ep.tlsConfig.Clone()
	}

	return &redis.Options{
		Addr:          ep.addr,
		Username:      ep.username,
		Password:      password,
		DB:            db,
		TLSConfig:     tlsCfg,
		DialTimeout:   redisDialTimeout,
		ReadTimeout:   redisReadTimeout,
		WriteTimeout:  redisWriteTimeout,
		MaxRetries:    redisMaxRetries,
		DialerRetries: 1,
		Protocol:      2,
	}
}

func connectStandaloneFallback(ctx context.Context, cfg *Config, hostEndpoints []parsedRedisEndpoint) (*redis.Client, error) {
	var lastErr error
	for _, ep := range hostEndpoints {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		rdb := redis.NewClient(buildStandaloneOptions(cfg, ep))
		probeCtx, cancel := context.WithTimeout(ctx, redisProbeTimeout)
		pingErr := rdb.Ping(probeCtx).Err()
		if pingErr != nil {
			cancel()
			_ = rdb.Close()
			lastErr = fmt.Errorf("host %s PING failed: %w", ep.addr, pingErr)
			continue
		}

		role, roleErr := QueryRedisRole(probeCtx, rdb)
		cancel()
		if roleErr != nil {
			_ = rdb.Close()
			lastErr = fmt.Errorf("host %s ROLE failed: %w", ep.addr, roleErr)
			continue
		}

		if role.Role == "master" && role.ReplicaCount == 0 {
			log.Printf("Warning: falling back to single-node standalone Redis master at %s (0 replicas, db=%d)", ep.addr, cfg.RedisDB)
			return rdb, nil
		}

		_ = rdb.Close()
		lastErr = fmt.Errorf("refusing standalone fallback to clustered node %s (role=%s, replicas=%d): Sentinel must remain authoritative", ep.addr, role.Role, role.ReplicaCount)
	}

	if lastErr == nil {
		lastErr = errors.New("no redis_hosts available for fallback")
	}
	return nil, lastErr
}

func connectLegacyHosts(ctx context.Context, cfg *Config, hostEndpoints []parsedRedisEndpoint) (*redis.Client, error) {
	var lastErr error
	for _, ep := range hostEndpoints {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		opts := buildStandaloneOptions(cfg, ep)
		rdb := redis.NewClient(opts)
		probeCtx, cancel := context.WithTimeout(ctx, redisProbeTimeout)
		pingErr := rdb.Ping(probeCtx).Err()
		if pingErr != nil {
			cancel()
			_ = rdb.Close()
			lastErr = fmt.Errorf("host %s PING failed: %w", ep.addr, pingErr)
			continue
		}

		role, roleErr := QueryRedisRole(probeCtx, rdb)
		cancel()
		if roleErr != nil {
			_ = rdb.Close()
			lastErr = fmt.Errorf("host %s ROLE failed: %w", ep.addr, roleErr)
			continue
		}

		if role.Role == "master" && role.ReplicaCount == 0 {
			log.Printf("Connected to standalone Redis master at %s (db=%d)", ep.addr, opts.DB)
			return rdb, nil
		}

		if role.Role == "slave" || (role.Role == "master" && role.ReplicaCount > 0) {
			// Replicated topology detected: auto-probe Sentinel across all redis_hosts on RedisSentinelPort.
			autoSentinelEndpoints := deriveSentinelEndpointsFromHosts(hostEndpoints, cfg.RedisSentinelPort)
			if len(autoSentinelEndpoints) > 0 {
				sentinelCfg := *cfg
				sentinelCfg.RedisPassword = opts.Password
				sentinelCfg.RedisDB = opts.DB
				if failoverClient, sErr := connectViaSentinel(ctx, &sentinelCfg, autoSentinelEndpoints); sErr == nil {
					_ = rdb.Close()
					log.Printf("Auto-upgraded legacy redis_hosts connection to Sentinel master %q", cfg.RedisSentinelMaster)
					return failoverClient, nil
				} else {
					log.Printf("Auto-Sentinel probe on port %d failed (%v); continuing with ROLE-based resolution", cfg.RedisSentinelPort, sErr)
				}
			}

			if role.Role == "slave" {
				_ = rdb.Close()
				redirectAddr := net.JoinHostPort(role.MasterHost, strconv.Itoa(role.MasterPort))
				redirectOpts := *opts
				redirectOpts.Addr = redirectAddr
				if opts.TLSConfig != nil {
					tlsCopy := opts.TLSConfig.Clone()
					tlsCopy.ServerName = role.MasterHost
					redirectOpts.TLSConfig = tlsCopy
				}

				masterClient := redis.NewClient(&redirectOpts)
				redirCtx, redirCancel := context.WithTimeout(ctx, redisProbeTimeout)
				if err := masterClient.Ping(redirCtx).Err(); err != nil {
					redirCancel()
					_ = masterClient.Close()
					lastErr = fmt.Errorf("redirected master %s PING failed: %w", redirectAddr, err)
					continue
				}
				masterRole, err := QueryRedisRole(redirCtx, masterClient)
				redirCancel()
				if err != nil {
					_ = masterClient.Close()
					lastErr = fmt.Errorf("redirected master %s ROLE failed: %w", redirectAddr, err)
					continue
				}
				if masterRole.Role != "master" {
					_ = masterClient.Close()
					lastErr = fmt.Errorf("redirected node %s is not master (role=%s)", redirectAddr, masterRole.Role)
					continue
				}
				log.Printf("Redirected from replica %s to Redis master %s via ROLE (db=%d)", ep.addr, redirectAddr, redirectOpts.DB)
				return masterClient, nil
			}

			// Replicated master with Sentinel unreachable: return verified master client cleanly.
			log.Printf("Connected to replicated Redis master at %s (replicas=%d, Sentinel unavailable, db=%d)", ep.addr, role.ReplicaCount, opts.DB)
			return rdb, nil
		}

		_ = rdb.Close()
		lastErr = fmt.Errorf("host %s has unexpected Redis role %q", ep.addr, role.Role)
	}

	if lastErr == nil {
		lastErr = errors.New("no reachable Redis hosts")
	}
	return nil, lastErr
}

func deriveSentinelEndpointsFromHosts(hostEndpoints []parsedRedisEndpoint, sentinelPort int) []parsedRedisEndpoint {
	seen := make(map[string]struct{}, len(hostEndpoints))
	out := make([]parsedRedisEndpoint, 0, len(hostEndpoints))
	for _, ep := range hostEndpoints {
		host, _, err := net.SplitHostPort(ep.addr)
		if err != nil {
			host = strings.TrimPrefix(strings.TrimSuffix(ep.addr, "]"), "[")
		}
		if host == "" {
			continue
		}
		sAddr := net.JoinHostPort(host, strconv.Itoa(sentinelPort))
		if _, exists := seen[sAddr]; exists {
			continue
		}
		seen[sAddr] = struct{}{}
		out = append(out, parsedRedisEndpoint{
			addr:      sAddr,
			tlsConfig: ep.tlsConfig,
		})
	}
	return out
}
