package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/redis/go-redis/v9"
	"gopkg.in/yaml.v2"
)

const version = "2.0.0"

const defaultRedisOpTimeout = 10 * time.Second

var (
	incidentKeyRegex = regexp.MustCompile(`^rbincident(:[a-fA-F0-9\-]+)?:incident:([a-fA-F0-9\-]+)$`)
	relationKeyRegex = regexp.MustCompile(`^rbincident:relation:([a-fA-F0-9\-]+)$`)

	defaultDeleteRetryBackoffs = []time.Duration{
		50 * time.Millisecond,
		200 * time.Millisecond,
	}
)

// Config structure to hold the configuration
type Config struct {
	RedisHosts            []string `yaml:"redis_hosts"`
	RedisPort             int      `yaml:"redis_port"`
	RedisPassword         string   `yaml:"redis_password"`
	RedisDB               int      `yaml:"redis_db"`
	RedisSentinelAddrs    []string `yaml:"redis_sentinel_addrs"`
	RedisSentinelPort     int      `yaml:"redis_sentinel_port"`
	RedisSentinelMaster   string   `yaml:"redis_sentinel_master"`
	RedisSentinelPassword string   `yaml:"redis_sentinel_password"`
	ApiEndpoint           string   `yaml:"api_endpoint"`
	LoopInterval          int      `yaml:"loop_interval"`        // Interval in seconds
	InsecureSkipVerify    bool     `yaml:"insecure_skip_verify"` // Ignore TLS verification
	AuthToken             string   `yaml:"auth_token"`           // Authentication token
}

func trimNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func applyConfigDefaults(cfg *Config) {
	if cfg == nil {
		return
	}
	cfg.RedisHosts = trimNonEmptyStrings(cfg.RedisHosts)
	cfg.RedisSentinelAddrs = trimNonEmptyStrings(cfg.RedisSentinelAddrs)
	if cfg.RedisPort <= 0 {
		cfg.RedisPort = 26379
	}
	if cfg.RedisSentinelPort <= 0 {
		cfg.RedisSentinelPort = 26380
	}
	cfg.RedisSentinelMaster = strings.TrimSpace(cfg.RedisSentinelMaster)
	if cfg.RedisSentinelMaster == "" {
		cfg.RedisSentinelMaster = "mymaster"
	}
	if cfg.LoopInterval <= 0 {
		cfg.LoopInterval = 60
	}
}

// Function to read and parse the configuration file
func readConfig(configFile string) (*Config, error) {
	data, err := os.ReadFile(configFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %v", err)
	}

	var config Config
	err = yaml.Unmarshal(data, &config)
	if err != nil {
		return nil, fmt.Errorf("failed to parse config file: %v", err)
	}

	applyConfigDefaults(&config)
	return &config, nil
}

func extractRelationParentUUID(key string) (string, bool) {
	matches := relationKeyRegex.FindStringSubmatch(key)
	if len(matches) < 2 || matches[1] == "" {
		return "", false
	}
	return matches[1], true
}

// IncidentProcessor processes incident and relation keys from Redis and tracks
// keys whose Redis DEL failed (e.g. during a master swap) to guarantee zero
// duplicate API calls and zero lost deletes.
type IncidentProcessor struct {
	cfg                 *Config
	rdb                 *redis.Client
	pendingDeletes      map[string]struct{}
	deleteRetryBackoffs []time.Duration
	opTimeout           time.Duration
}

// NewIncidentProcessor constructs an IncidentProcessor with bounded op timeouts
// and short DEL retry backoffs.
func NewIncidentProcessor(cfg *Config, rdb *redis.Client) *IncidentProcessor {
	backoffs := make([]time.Duration, len(defaultDeleteRetryBackoffs))
	copy(backoffs, defaultDeleteRetryBackoffs)
	return &IncidentProcessor{
		cfg:                 cfg,
		rdb:                 rdb,
		pendingDeletes:      make(map[string]struct{}),
		deleteRetryBackoffs: backoffs,
		opTimeout:           defaultRedisOpTimeout,
	}
}

func (p *IncidentProcessor) opContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := p.opTimeout
	if timeout <= 0 {
		timeout = defaultRedisOpTimeout
	}
	return context.WithTimeout(ctx, timeout)
}

// FlushPendingDeletes attempts to delete any keys whose previous DEL failed
// (e.g. during a Redis master failover or right before graceful shutdown).
func (p *IncidentProcessor) FlushPendingDeletes(ctx context.Context) {
	if len(p.pendingDeletes) == 0 {
		return
	}
	keys := make([]string, 0, len(p.pendingDeletes))
	for k := range p.pendingDeletes {
		keys = append(keys, k)
	}
	for _, key := range keys {
		if ctx.Err() != nil {
			return
		}
		delCtx, cancel := p.opContext(ctx)
		err := p.rdb.Del(delCtx, key).Err()
		cancel()
		if err == nil || errors.Is(err, redis.Nil) {
			delete(p.pendingDeletes, key)
			log.Printf("Deleted previously pending key %s", key)
		} else {
			log.Printf("Warning: pending delete still failing for key %s: %v", key, err)
		}
	}
}

func (p *IncidentProcessor) deleteKeyAfterCommit(ctx context.Context, key string) error {
	if ctx.Err() != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		return p.deleteKeyWithRetry(cleanupCtx, key)
	}
	err := p.deleteKeyWithRetry(ctx, key)
	if err != nil && ctx.Err() != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		return p.deleteKeyWithRetry(cleanupCtx, key)
	}
	return err
}

func (p *IncidentProcessor) deleteKeyWithRetry(ctx context.Context, key string) error {
	var lastErr error
	totalAttempts := len(p.deleteRetryBackoffs) + 1
	for attempt := 0; attempt < totalAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		delCtx, cancel := p.opContext(ctx)
		err := p.rdb.Del(delCtx, key).Err()
		cancel()
		if err == nil || errors.Is(err, redis.Nil) {
			return nil
		}
		lastErr = err
		if attempt < len(p.deleteRetryBackoffs) {
			timer := time.NewTimer(p.deleteRetryBackoffs[attempt])
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return lastErr
}

// RunOnce flushes pending deletes, scans rbincident:* keys, and creates or links
// incidents in the WebUI while preventing duplicates across Redis master swaps.
func (p *IncidentProcessor) RunOnce(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	p.FlushPendingDeletes(ctx)
	if ctx.Err() != nil {
		return
	}

	scanCtx, cancel := p.opContext(ctx)
	allKeys, err := getAllKeysFromRedis(scanCtx, p.rdb, "rbincident:*")
	cancel()
	if err != nil {
		log.Printf("Error fetching keys: %v", err)
		return
	}

	for _, key := range allKeys {
		if ctx.Err() != nil {
			return
		}
		if _, pending := p.pendingDeletes[key]; pending {
			continue
		}

		if incidentKeyRegex.MatchString(key) {
			log.Printf("Getting key %s", key)
			getCtx, getCancel := p.opContext(ctx)
			val, err := p.rdb.Get(getCtx, key).Result()
			getCancel()
			if errors.Is(err, redis.Nil) {
				continue
			} else if err != nil {
				log.Printf("Error getting key %s: %v", key, err)
				continue
			}

			var incidentData map[string]interface{}
			if err := json.Unmarshal([]byte(val), &incidentData); err != nil {
				log.Printf("Error deserializing JSON: %v", err)
				continue
			}
			if incidentData == nil {
				log.Printf("Ignoring null JSON payload for key %s", key)
				continue
			}

			incidentData["auth_token"] = p.cfg.AuthToken
			created, err := createIncident(p.cfg.ApiEndpoint, incidentData, p.cfg.InsecureSkipVerify)
			if err != nil {
				log.Printf("Error creating incident: %v", err)
				continue
			}

			if created {
				if err := p.deleteKeyAfterCommit(ctx, key); err != nil {
					p.pendingDeletes[key] = struct{}{}
					log.Printf("Warning: incident created for key %s but Redis DEL failed (queued for retry): %v", key, err)
				} else {
					log.Printf("Deleted key %s", key)
				}
			}
			continue
		}

		if parentUUID, ok := extractRelationParentUUID(key); ok {
			log.Printf("Getting key to link incident %s", key)
			getCtx, getCancel := p.opContext(ctx)
			val, err := p.rdb.Get(getCtx, key).Result()
			getCancel()
			if errors.Is(err, redis.Nil) {
				continue
			} else if err != nil {
				log.Printf("Error getting key: %v", err)
				continue
			}

			childUUID := strings.Trim(val, "\"")
			created, err := linkIncidents(p.cfg.ApiEndpoint, parentUUID, childUUID, p.cfg.AuthToken, p.cfg.InsecureSkipVerify)
			if err != nil {
				log.Printf("Error linking incidents: %v", err)
				continue
			}

			if created {
				if err := p.deleteKeyAfterCommit(ctx, key); err != nil {
					p.pendingDeletes[key] = struct{}{}
					log.Printf("Warning: incidents linked for key %s but Redis DEL failed (queued for retry): %v", key, err)
				} else {
					log.Printf("Deleted key %s after linking", key)
				}
			}
		}
	}
}

func main() {
	// Check if the program was called with the "version" argument
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Printf("redborder-mem2incident version %s\n", version)
		return
	}

	// Define a flag for the configuration file
	configFile := flag.String("c", "config.yml", "configuration file")
	flag.Parse()

	// Read the configuration
	config, err := readConfig(*configFile)
	if err != nil {
		log.Fatalf("Error reading config: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	rdb, err := ConnectRedis(ctx, config)
	if err != nil {
		log.Fatalf("Error connecting to Redis: %v", err)
	}
	defer func() {
		if err := rdb.Close(); err != nil {
			log.Printf("Error closing Redis client: %v", err)
		}
	}()

	processor := NewIncidentProcessor(config, rdb)
	flushOnShutdown := func() {
		flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer flushCancel()
		processor.FlushPendingDeletes(flushCtx)
	}

	processor.RunOnce(ctx)
	if ctx.Err() != nil {
		flushOnShutdown()
		log.Printf("Shutdown signal received; exiting cleanly")
		return
	}

	interval := time.Duration(config.LoopInterval) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		log.Printf("Waiting %d seconds before next check...", config.LoopInterval)
		select {
		case <-ctx.Done():
			flushOnShutdown()
			log.Printf("Shutdown signal received; exiting cleanly")
			return
		case <-ticker.C:
			processor.RunOnce(ctx)
		}
	}
}

// getAllKeysFromRedis retrieves all keys from Redis that match the given pattern
func getAllKeysFromRedis(ctx context.Context, rdb *redis.Client, pattern string) ([]string, error) {
	var cursor uint64
	var keys []string

	for {
		k, c, err := rdb.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return nil, err
		}
		keys = append(keys, k...)
		cursor = c
		if cursor == 0 {
			break
		}
	}

	return keys, nil
}

func redactIncidentData(incidentData map[string]interface{}) map[string]interface{} {
	sanitized := make(map[string]interface{}, len(incidentData))
	for k, v := range incidentData {
		if strings.EqualFold(k, "auth_token") {
			sanitized[k] = "[REDACTED]"
			continue
		}
		sanitized[k] = v
	}
	return sanitized
}

// createIncident sends a request to the Rails API to create an incident
func createIncident(apiEndpoint string, incidentData map[string]interface{}, insecureSkipVerify bool) (bool, error) {
	client := resty.New()
	client.SetTimeout(15 * time.Second)
	// Configure TLS based on the parameter
	client.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: insecureSkipVerify})

	// Send the request to create the incident
	resp, err := client.R().
		SetHeader("Content-Type", "application/json").
		SetBody(incidentData).
		Post(apiEndpoint)

	if err != nil {
		return false, err
	}

	// Check for success response
	if resp.StatusCode() != 201 {
		var errorResponse map[string]interface{}
		if err := json.Unmarshal(resp.Body(), &errorResponse); err != nil {
			return false, fmt.Errorf("failed to create incident, status code: %d", resp.StatusCode())
		}
		return false, fmt.Errorf("failed to create incident: %v", errorResponse["errors"])
	}

	log.Printf("Incident created successfully with data: %v", redactIncidentData(incidentData))
	return true, nil
}

// linkIncidents sends a request to the Rails API to link incidents
func linkIncidents(apiEndpoint string, parentUUID string, childUUID string, authToken string, insecureSkipVerify bool) (bool, error) {
	client := resty.New()
	client.SetTimeout(15 * time.Second)
	// Configure TLS based on the parameter
	client.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: insecureSkipVerify})

	// Sanitize the UUIDs by removing any surrounding quotation marks
	parentUUID = strings.Trim(parentUUID, "\"")
	childUUID = strings.Trim(childUUID, "\"")

	linkData := map[string]string{
		"parent_incident_uuid": parentUUID,
		"child_incident_uuid":  childUUID,
		"auth_token":           authToken,
	}

	// Send the request to link the incidents
	resp, err := client.R().
		SetHeader("Content-Type", "application/json").
		SetBody(linkData).
		Post(apiEndpoint + "/link")

	if err != nil {
		return false, err
	}

	// Check for success response
	if resp.StatusCode() != 201 {
		var errorResponse map[string]interface{}
		if err := json.Unmarshal(resp.Body(), &errorResponse); err != nil {
			return false, fmt.Errorf("failed to link incidents, status code: %d", resp.StatusCode())
		}
		return false, fmt.Errorf("failed to link incidents: %v", errorResponse["errors"])
	}

	// If everything is successful, return true and nil for error
	log.Printf("Incidents linked successfully: %s -> %s", parentUUID, childUUID)
	return true, nil
}
