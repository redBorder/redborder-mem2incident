package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// mockRedisConn wraps a TCP connection with a mutex for safe concurrent writes
// (needed when Sentinel publishes +switch-master while conn reader is active).
type mockRedisConn struct {
	net.Conn
	wmu sync.Mutex
}

func (c *mockRedisConn) writeRESP(s string) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := io.WriteString(c.Conn, s)
	return err
}

// mockRedisServer is a lightweight in-process RESP2 TCP server supporting
// standalone Redis and Sentinel commands for race-safe unit testing.
type mockRedisServer struct {
	t        *testing.T
	listener net.Listener
	addr     string
	host     string
	port     int

	mu            sync.Mutex
	role          string // "master", "slave", "sentinel"
	replicaCount  int
	masterName    string
	masterHost    string
	masterPort    int
	requirePass   string
	readonly      bool
	rawRoleReply  string
	store         map[string]string
	commands      []string
	selectedDBs   []int
	subscribers   map[*mockRedisConn]bool
	conns         map[*mockRedisConn]bool
	closed        bool
	subCh         chan struct{}
	subOnce       sync.Once
}

func newMockRedisServer(t *testing.T, role string) *mockRedisServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start mock redis listener: %v", err)
	}
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("failed to split listener addr: %v", err)
	}
	port, _ := strconv.Atoi(portStr)

	s := &mockRedisServer{
		t:           t,
		listener:    ln,
		addr:        ln.Addr().String(),
		host:        host,
		port:        port,
		role:        role,
		masterName:  "mymaster",
		store:       make(map[string]string),
		subscribers: make(map[*mockRedisConn]bool),
		conns:       make(map[*mockRedisConn]bool),
		subCh:       make(chan struct{}),
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mc := &mockRedisConn{Conn: conn}
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				_ = conn.Close()
				return
			}
			s.conns[mc] = true
			s.mu.Unlock()

			wg.Add(1)
			go func() {
				defer wg.Done()
				s.handleConn(mc)
			}()
		}
	}()

	t.Cleanup(func() {
		s.Close()
		wg.Wait()
	})

	return s
}

func (s *mockRedisServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	conns := make([]*mockRedisConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	_ = s.listener.Close()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *mockRedisServer) SetPassword(pass string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requirePass = pass
}

func (s *mockRedisServer) SetReplicaCount(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replicaCount = n
}

func (s *mockRedisServer) SetMaster(name, host string, port int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.masterName = name
	s.masterHost = host
	s.masterPort = port
}

func (s *mockRedisServer) SetReadOnly(ro bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readonly = ro
}

func (s *mockRedisServer) SetRawRoleReply(raw string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rawRoleReply = raw
}

func (s *mockRedisServer) SeedKey(k, v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store[k] = v
}

func (s *mockRedisServer) HasKey(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.store[k]
	return ok
}

func (s *mockRedisServer) GetKey(k string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.store[k]
	return v, ok
}

func (s *mockRedisServer) CommandCount(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, cmd := range s.commands {
		if strings.HasPrefix(cmd, prefix) {
			n++
		}
	}
	return n
}

func (s *mockRedisServer) SelectedDBs() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]int, len(s.selectedDBs))
	copy(out, s.selectedDBs)
	return out
}

func (s *mockRedisServer) WaitSubscribed(timeout time.Duration) bool {
	select {
	case <-s.subCh:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (s *mockRedisServer) PublishSwitchMaster(masterName, oldHost string, oldPort int, newHost string, newPort int) {
	s.mu.Lock()
	s.masterName = masterName
	s.masterHost = newHost
	s.masterPort = newPort
	subs := make([]*mockRedisConn, 0, len(s.subscribers))
	for c := range s.subscribers {
		subs = append(subs, c)
	}
	s.mu.Unlock()

	payload := fmt.Sprintf("%s %s %d %s %d", masterName, oldHost, oldPort, newHost, newPort)
	msg := fmt.Sprintf("*3\r\n$7\r\nmessage\r\n$14\r\n+switch-master\r\n$%d\r\n%s\r\n", len(payload), payload)
	for _, c := range subs {
		_ = c.writeRESP(msg)
	}
}

func (s *mockRedisServer) handleConn(mc *mockRedisConn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, mc)
		delete(s.subscribers, mc)
		s.mu.Unlock()
		_ = mc.Close()
	}()

	reader := bufio.NewReader(mc)
	authed := false
	subscribed := false

	for {
		args, err := readRESPCommand(reader)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}

		cmd := strings.ToUpper(args[0])
		s.mu.Lock()
		reqPass := s.requirePass
		s.commands = append(s.commands, strings.ToUpper(strings.Join(args, " ")))
		s.mu.Unlock()

		if cmd == "HELLO" {
			_ = mc.writeRESP("-ERR unknown command 'HELLO'\r\n")
			continue
		}
		if cmd == "QUIT" {
			_ = mc.writeRESP("+OK\r\n")
			return
		}
		if cmd == "AUTH" {
			if reqPass == "" {
				_ = mc.writeRESP("-ERR Client sent AUTH, but no password is set\r\n")
				continue
			}
			pass := ""
			if len(args) == 2 {
				pass = args[1]
			} else if len(args) >= 3 {
				pass = args[2]
			}
			if pass == reqPass {
				authed = true
				_ = mc.writeRESP("+OK\r\n")
			} else {
				_ = mc.writeRESP("-WRONGPASS invalid username-password pair\r\n")
			}
			continue
		}

		if reqPass != "" && !authed {
			_ = mc.writeRESP("-NOAUTH Authentication required.\r\n")
			continue
		}

		switch cmd {
		case "CLIENT":
			_ = mc.writeRESP("+OK\r\n")
		case "PING":
			if subscribed {
				_ = mc.writeRESP("*2\r\n$4\r\npong\r\n$0\r\n\r\n")
			} else {
				_ = mc.writeRESP("+PONG\r\n")
			}
		case "SELECT":
			if len(args) < 2 {
				_ = mc.writeRESP("-ERR wrong number of arguments\r\n")
				continue
			}
			db, err := strconv.Atoi(args[1])
			if err != nil || db < 0 {
				_ = mc.writeRESP("-ERR invalid DB index\r\n")
				continue
			}
			s.mu.Lock()
			s.selectedDBs = append(s.selectedDBs, db)
			s.mu.Unlock()
			_ = mc.writeRESP("+OK\r\n")
		case "ROLE":
			_ = mc.writeRESP(s.buildRoleReply())
		case "SENTINEL":
			_ = mc.writeRESP(s.handleSentinelCmd(args))
		case "SUBSCRIBE":
			subscribed = true
			s.mu.Lock()
			s.subscribers[mc] = true
			s.mu.Unlock()
			var buf strings.Builder
			for i, ch := range args[1:] {
				fmt.Fprintf(&buf, "*3\r\n$9\r\nsubscribe\r\n$%d\r\n%s\r\n:%d\r\n", len(ch), ch, i+1)
			}
			_ = mc.writeRESP(buf.String())
			s.subOnce.Do(func() { close(s.subCh) })
		case "UNSUBSCRIBE":
			subscribed = false
			s.mu.Lock()
			delete(s.subscribers, mc)
			s.mu.Unlock()
			_ = mc.writeRESP("*3\r\n$11\r\nunsubscribe\r\n$-1\r\n:0\r\n")
		case "SCAN":
			pattern := "*"
			for i := 2; i+1 < len(args); i++ {
				if strings.EqualFold(args[i], "MATCH") {
					pattern = args[i+1]
				}
			}
			s.mu.Lock()
			var matched []string
			for k := range s.store {
				if ok, _ := filepath.Match(pattern, k); ok {
					matched = append(matched, k)
				}
			}
			s.mu.Unlock()
			var buf strings.Builder
			fmt.Fprintf(&buf, "*2\r\n$1\r\n0\r\n*%d\r\n", len(matched))
			for _, k := range matched {
				fmt.Fprintf(&buf, "$%d\r\n%s\r\n", len(k), k)
			}
			_ = mc.writeRESP(buf.String())
		case "GET":
			if len(args) < 2 {
				_ = mc.writeRESP("-ERR wrong number of arguments\r\n")
				continue
			}
			s.mu.Lock()
			val, ok := s.store[args[1]]
			s.mu.Unlock()
			if !ok {
				_ = mc.writeRESP("$-1\r\n")
			} else {
				_ = mc.writeRESP(fmt.Sprintf("$%d\r\n%s\r\n", len(val), val))
			}
		case "SET":
			if len(args) < 3 {
				_ = mc.writeRESP("-ERR wrong number of arguments\r\n")
				continue
			}
			s.mu.Lock()
			ro := s.readonly
			if !ro {
				s.store[args[1]] = args[2]
			}
			s.mu.Unlock()
			if ro {
				_ = mc.writeRESP("-READONLY You can't write against a read only replica.\r\n")
			} else {
				_ = mc.writeRESP("+OK\r\n")
			}
		case "DEL":
			if len(args) < 2 {
				_ = mc.writeRESP("-ERR wrong number of arguments\r\n")
				continue
			}
			s.mu.Lock()
			ro := s.readonly
			deleted := 0
			if !ro {
				for _, k := range args[1:] {
					if _, ok := s.store[k]; ok {
						delete(s.store, k)
						deleted++
					}
				}
			}
			s.mu.Unlock()
			if ro {
				_ = mc.writeRESP("-READONLY You can't write against a read only replica.\r\n")
			} else {
				_ = mc.writeRESP(fmt.Sprintf(":%d\r\n", deleted))
			}
		default:
			_ = mc.writeRESP(fmt.Sprintf("-ERR unknown command '%s'\r\n", cmd))
		}
	}
}

func (s *mockRedisServer) buildRoleReply() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rawRoleReply != "" {
		return s.rawRoleReply
	}
	switch s.role {
	case "master":
		var buf strings.Builder
		fmt.Fprintf(&buf, "*3\r\n$6\r\nmaster\r\n:0\r\n*%d\r\n", s.replicaCount)
		for i := 0; i < s.replicaCount; i++ {
			buf.WriteString("*3\r\n$9\r\n127.0.0.1\r\n$5\r\n26379\r\n$1\r\n0\r\n")
		}
		return buf.String()
	case "slave":
		return fmt.Sprintf("*5\r\n$5\r\nslave\r\n$%d\r\n%s\r\n:%d\r\n$9\r\nconnected\r\n:0\r\n",
			len(s.masterHost), s.masterHost, s.masterPort)
	case "sentinel":
		return fmt.Sprintf("*2\r\n$8\r\nsentinel\r\n*1\r\n$%d\r\n%s\r\n", len(s.masterName), s.masterName)
	default:
		return "-ERR unknown role\r\n"
	}
}

func (s *mockRedisServer) handleSentinelCmd(args []string) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(args) < 2 {
		return "-ERR wrong number of arguments\r\n"
	}
	sub := strings.ToLower(args[1])
	switch sub {
	case "get-master-addr-by-name":
		if len(args) < 3 || args[2] != s.masterName || s.masterHost == "" {
			return "*-1\r\n"
		}
		portStr := strconv.Itoa(s.masterPort)
		return fmt.Sprintf("*2\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n", len(s.masterHost), s.masterHost, len(portStr), portStr)
	case "sentinels", "replicas", "slaves":
		return "*0\r\n"
	default:
		return fmt.Sprintf("-ERR unknown sentinel subcommand '%s'\r\n", sub)
	}
}

func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, nil
	}
	if line[0] != '*' {
		return strings.Fields(line), nil
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n < 0 {
		return nil, fmt.Errorf("invalid RESP array len: %q", line)
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		lenLine = strings.TrimRight(lenLine, "\r\n")
		if len(lenLine) == 0 || lenLine[0] != '$' {
			return nil, fmt.Errorf("expected bulk string, got %q", lenLine)
		}
		blen, err := strconv.Atoi(lenLine[1:])
		if err != nil || blen < 0 {
			return nil, fmt.Errorf("invalid bulk length: %q", lenLine)
		}
		buf := make([]byte, blen+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:blen]))
	}
	return args, nil
}

// getClosedPort reserves an ephemeral port and immediately closes it so dialing fails fast.
func getClosedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate closed port: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	port, _ := strconv.Atoi(portStr)
	return port
}

func captureLogs(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(origOut)
	fn()
	return buf.String()
}

// Test 1: nopass Sentinel + requirepass Master discovery + DB selection + DEL goes to Master (never Sentinel).
func TestConnectRedis_SentinelDiscovery_NoPassSentinel_AuthMaster_DBSelection(t *testing.T) {
	master := newMockRedisServer(t, "master")
	master.SetPassword("super-secret-master-pass")
	master.SetReplicaCount(1)
	master.SeedKey("rbincident:incident:test-1", `{"title":"a"}`)

	sentinel := newMockRedisServer(t, "sentinel")
	sentinel.SetMaster("mymaster", master.host, master.port)

	cfg := &Config{
		RedisSentinelAddrs:  []string{sentinel.addr},
		RedisSentinelMaster: "mymaster",
		RedisPassword:       "super-secret-master-pass",
		RedisDB:             3,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
	if err != nil {
		t.Fatalf("expected Sentinel discovery to succeed, got error: %v", err)
	}
	defer rdb.Close()

	if err := rdb.Del(ctx, "rbincident:incident:test-1").Err(); err != nil {
		t.Fatalf("expected DEL on master to succeed, got error: %v", err)
	}

	if master.HasKey("rbincident:incident:test-1") {
		t.Fatalf("expected key to be deleted on master")
	}
	if master.CommandCount("DEL") == 0 {
		t.Fatalf("expected master to receive DEL command")
	}
	if sentinel.CommandCount("DEL") != 0 {
		t.Fatalf("expected sentinel NEVER to receive DEL command, got %d", sentinel.CommandCount("DEL"))
	}
	dbs := master.SelectedDBs()
	foundDB3 := false
	for _, db := range dbs {
		if db == 3 {
			foundDB3 = true
			break
		}
	}
	if !foundDB3 {
		t.Fatalf("expected SELECT 3 on master, got DB selections: %v", dbs)
	}
}

// Test 2: Optional RedisSentinelPassword auth + zero password leakage in logs.
func TestConnectRedis_SentinelPassword_ZeroLogLeak(t *testing.T) {
	const masterPass = "MasterSecret#991"
	const sentinelPass = "SentinelSecret#882"

	master := newMockRedisServer(t, "master")
	master.SetPassword(masterPass)

	sentinel := newMockRedisServer(t, "sentinel")
	sentinel.SetPassword(sentinelPass)
	sentinel.SetMaster("mymaster", master.host, master.port)

	cfg := &Config{
		RedisSentinelAddrs:    []string{sentinel.addr},
		RedisSentinelMaster:   "mymaster",
		RedisSentinelPassword: sentinelPass,
		RedisPassword:         masterPass,
		AuthToken:             "TopSecretApiToken#773",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var rdb *redis.Client
	var err error
	logs := captureLogs(t, func() {
		rdb, err = connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
	})
	if err != nil {
		t.Fatalf("expected Sentinel with password to succeed, got error: %v", err)
	}
	defer rdb.Close()

	for _, secret := range []string{masterPass, sentinelPass, cfg.AuthToken} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret %q leaked into logs: %s", secret, logs)
		}
	}
}

// Test 3: Sentinel node failover (1st Sentinel port closed, 2nd responds).
func TestConnectRedis_SentinelNodeFailover(t *testing.T) {
	closedPort := getClosedPort(t)
	master := newMockRedisServer(t, "master")
	sentinel2 := newMockRedisServer(t, "sentinel")
	sentinel2.SetMaster("mymaster", master.host, master.port)

	cfg := &Config{
		RedisSentinelAddrs: []string{
			fmt.Sprintf("127.0.0.1:%d", closedPort),
			sentinel2.addr,
		},
		RedisSentinelMaster: "mymaster",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
	if err != nil {
		t.Fatalf("expected failover to 2nd sentinel to succeed, got: %v", err)
	}
	defer rdb.Close()

	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("expected PING after sentinel failover to succeed, got: %v", err)
	}
}

// Test 4: Live master failover (READONLY + +switch-master) routing subsequent DEL/SET to Master 2.
func TestConnectRedis_LiveMasterFailover(t *testing.T) {
	master1 := newMockRedisServer(t, "master")
	master1.SetPassword("pass123")
	master2 := newMockRedisServer(t, "master")
	master2.SetPassword("pass123")
	master2.SeedKey("rbincident:incident:failover-1", `{"ok":true}`)

	sentinel := newMockRedisServer(t, "sentinel")
	sentinel.SetMaster("mymaster", master1.host, master1.port)

	cfg := &Config{
		RedisSentinelAddrs:  []string{sentinel.addr},
		RedisSentinelMaster: "mymaster",
		RedisPassword:       "pass123",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
	if err != nil {
		t.Fatalf("initial Sentinel connect failed: %v", err)
	}
	defer rdb.Close()

	if err := rdb.Set(ctx, "before-failover", "1", 0).Err(); err != nil {
		t.Fatalf("SET on master1 failed: %v", err)
	}
	if !master1.HasKey("before-failover") {
		t.Fatalf("expected SET before failover to land on master1")
	}

	if !sentinel.WaitSubscribed(2 * time.Second) {
		t.Fatalf("timed out waiting for failover client to subscribe to +switch-master")
	}

	// Simulate master1 demotion to readonly replica and Sentinel promoting master2.
	master1.SetReadOnly(true)
	sentinel.PublishSwitchMaster("mymaster", master1.host, master1.port, master2.host, master2.port)

	// Give the pubsub listener goroutine a brief moment to process +switch-master,
	// and also verify writes succeed via automatic reconnection/failover.
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		if err := rdb.Set(ctx, "after-failover", "2", 0).Err(); err == nil {
			lastErr = nil
			break
		} else {
			lastErr = err
			time.Sleep(25 * time.Millisecond)
		}
	}
	if lastErr != nil {
		t.Fatalf("expected SET after failover to succeed on master2, last error: %v", lastErr)
	}
	if err := rdb.Del(ctx, "rbincident:incident:failover-1").Err(); err != nil {
		t.Fatalf("expected DEL after failover to succeed on master2, got: %v", err)
	}

	if !master2.HasKey("after-failover") {
		t.Fatalf("expected after-failover key on master2")
	}
	if master2.HasKey("rbincident:incident:failover-1") {
		t.Fatalf("expected rbincident:incident:failover-1 to be deleted on master2")
	}
}

// Test 5: Single-node auto-fallback (Sentinel closed + redis_hosts returns master with 0 replicas).
func TestConnectRedis_SingleNodeAutoFallback(t *testing.T) {
	closedSentinelPort := getClosedPort(t)
	standalone := newMockRedisServer(t, "master")
	standalone.SetReplicaCount(0)
	standalone.SetPassword("standalone-pass")

	cfg := &Config{
		RedisSentinelAddrs: []string{fmt.Sprintf("127.0.0.1:%d", closedSentinelPort)},
		RedisHosts:         []string{standalone.host},
		RedisPort:          standalone.port,
		RedisPassword:      "standalone-pass",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
	if err != nil {
		t.Fatalf("expected single-node standalone fallback to succeed, got: %v", err)
	}
	defer rdb.Close()

	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("PING on fallback client failed: %v", err)
	}
}

// Test 6: Cluster safety guard (Sentinel closed + redis_hosts returns slave OR master with >0 replicas -> rejected).
func TestConnectRedis_ClusterSafetyGuard_RejectsReplicaAndReplicatedMaster(t *testing.T) {
	closedSentinelPort := getClosedPort(t)

	t.Run("rejects slave when sentinel unavailable", func(t *testing.T) {
		slave := newMockRedisServer(t, "slave")
		slave.SetMaster("mymaster", "127.0.0.1", 26379)

		cfg := &Config{
			RedisSentinelAddrs: []string{fmt.Sprintf("127.0.0.1:%d", closedSentinelPort)},
			RedisHosts:         []string{slave.host},
			RedisPort:          slave.port,
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
		if err == nil {
			_ = rdb.Close()
			t.Fatalf("expected slave fallback to be REJECTED when Sentinel is configured")
		}
	})

	t.Run("rejects replicated master when sentinel unavailable", func(t *testing.T) {
		replicatedMaster := newMockRedisServer(t, "master")
		replicatedMaster.SetReplicaCount(2)

		cfg := &Config{
			RedisSentinelAddrs: []string{fmt.Sprintf("127.0.0.1:%d", closedSentinelPort)},
			RedisHosts:         []string{replicatedMaster.host},
			RedisPort:          replicatedMaster.port,
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
		if err == nil {
			_ = rdb.Close()
			t.Fatalf("expected replicated master fallback (replicas > 0) to be REJECTED when Sentinel is configured")
		}
	})
}

// Test 7: Legacy redis_hosts-only mode:
// (a) standalone 0 replicas,
// (b) 1st host unreachable falls through to 2nd host,
// (c) replicated host auto-upgrades to Sentinel on RedisSentinelPort,
// (d) ROLE redirect to MasterHost:MasterPort when Sentinel absent.
func TestConnectRedis_LegacyHostsOnly(t *testing.T) {
	t.Run("a_standalone_zero_replicas", func(t *testing.T) {
		standalone := newMockRedisServer(t, "master")
		standalone.SetReplicaCount(0)

		cfg := &Config{
			RedisHosts: []string{standalone.host},
			RedisPort:  standalone.port,
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
		if err != nil {
			t.Fatalf("expected legacy standalone connect to succeed, got: %v", err)
		}
		defer rdb.Close()

		if err := rdb.Set(ctx, "k", "v", 0).Err(); err != nil {
			t.Fatalf("SET failed: %v", err)
		}
		if !standalone.HasKey("k") {
			t.Fatalf("expected key on standalone server")
		}
	})

	t.Run("b_first_host_unreachable_fallthrough", func(t *testing.T) {
		closedPort := getClosedPort(t)
		standalone := newMockRedisServer(t, "master")
		standalone.SetReplicaCount(0)

		cfg := &Config{
			RedisHosts: []string{
				fmt.Sprintf("127.0.0.1:%d", closedPort),
				standalone.addr,
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
		if err != nil {
			t.Fatalf("expected fallthrough to 2nd host to succeed, got: %v", err)
		}
		defer rdb.Close()

		if err := rdb.Ping(ctx).Err(); err != nil {
			t.Fatalf("PING failed: %v", err)
		}
	})

	t.Run("c_replicated_host_auto_upgrades_to_sentinel", func(t *testing.T) {
		realMaster := newMockRedisServer(t, "master")
		realMaster.SetReplicaCount(1)
		realMaster.SetPassword("cluster-pass")

		slave := newMockRedisServer(t, "slave")
		slave.SetPassword("cluster-pass")
		slave.SetMaster("mymaster", realMaster.host, realMaster.port)

		sentinel := newMockRedisServer(t, "sentinel")
		sentinel.SetMaster("mymaster", realMaster.host, realMaster.port)

		cfg := &Config{
			RedisHosts:          []string{slave.addr},
			RedisSentinelPort:   sentinel.port,
			RedisSentinelMaster: "mymaster",
			RedisPassword:       "cluster-pass",
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
		if err != nil {
			t.Fatalf("expected legacy auto-Sentinel upgrade to succeed, got: %v", err)
		}
		defer rdb.Close()

		if err := rdb.Set(ctx, "via-auto-sentinel", "yes", 0).Err(); err != nil {
			t.Fatalf("SET via auto-upgraded Sentinel client failed: %v", err)
		}
		if !realMaster.HasKey("via-auto-sentinel") {
			t.Fatalf("expected write to land on realMaster via Sentinel")
		}
		if sentinel.CommandCount("SENTINEL GET-MASTER-ADDR-BY-NAME") == 0 {
			t.Fatalf("expected Sentinel to be queried during auto-upgrade")
		}
	})

	t.Run("d_role_redirect_when_sentinel_absent", func(t *testing.T) {
		closedSentinelPort := getClosedPort(t)
		realMaster := newMockRedisServer(t, "master")
		realMaster.SetReplicaCount(1)
		realMaster.SetPassword("redirect-pass")

		slave := newMockRedisServer(t, "slave")
		slave.SetPassword("redirect-pass")
		slave.SetMaster("mymaster", realMaster.host, realMaster.port)

		cfg := &Config{
			RedisHosts:        []string{slave.addr},
			RedisSentinelPort: closedSentinelPort,
			RedisPassword:     "redirect-pass",
			RedisDB:           2,
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
		if err != nil {
			t.Fatalf("expected ROLE redirect to master to succeed, got: %v", err)
		}
		defer rdb.Close()

		if err := rdb.Set(ctx, "redirected-key", "ok", 0).Err(); err != nil {
			t.Fatalf("SET on redirected master failed: %v", err)
		}
		if !realMaster.HasKey("redirected-key") {
			t.Fatalf("expected redirected write on realMaster")
		}
		dbs := realMaster.SelectedDBs()
		foundDB2 := false
		for _, db := range dbs {
			if db == 2 {
				foundDB2 = true
				break
			}
		}
		if !foundDB2 {
			t.Fatalf("expected redirected master client to preserve DB=2, got %v", dbs)
		}
	})

	t.Run("e_replicated_master_without_sentinel_returns_master", func(t *testing.T) {
		closedSentinelPort := getClosedPort(t)
		replicatedMaster := newMockRedisServer(t, "master")
		replicatedMaster.SetReplicaCount(2)

		cfg := &Config{
			RedisHosts:        []string{replicatedMaster.addr},
			RedisSentinelPort: closedSentinelPort,
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
		if err != nil {
			t.Fatalf("expected replicated master without Sentinel in legacy mode to succeed, got: %v", err)
		}
		defer rdb.Close()

		if err := rdb.Set(ctx, "legacy-replicated-master", "ok", 0).Err(); err != nil {
			t.Fatalf("SET failed: %v", err)
		}
		if !replicatedMaster.HasKey("legacy-replicated-master") {
			t.Fatalf("expected key on replicatedMaster")
		}
	})
}

// Test 8: Empty RedisHosts + empty RedisSentinelAddrs returns clean error (no panic).
func TestConnectRedis_EmptyConfigReturnsErrorNoPanic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	rdb, err := ConnectRedis(ctx, &Config{
		RedisHosts:         []string{"   ", ""},
		RedisSentinelAddrs: []string{" "},
	})
	if err == nil {
		_ = rdb.Close()
		t.Fatalf("expected error for empty RedisHosts and RedisSentinelAddrs")
	}
}

// Test 9: Startup retries succeeding on later attempt + mid-backoff ctx cancellation.
func TestConnectRedis_RetriesAndContextCancellation(t *testing.T) {
	t.Run("succeeds on later retry attempt", func(t *testing.T) {
		master := newMockRedisServer(t, "master")
		sentinel := newMockRedisServer(t, "sentinel")
		// Initially Sentinel has no master registered; after 60ms it learns the master.
		go func() {
			time.Sleep(60 * time.Millisecond)
			sentinel.SetMaster("mymaster", master.host, master.port)
		}()

		cfg := &Config{
			RedisSentinelAddrs:  []string{sentinel.addr},
			RedisSentinelMaster: "mymaster",
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{
			30 * time.Millisecond,
			40 * time.Millisecond,
			50 * time.Millisecond,
			50 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("expected startup retries to succeed once Sentinel learns master, got: %v", err)
		}
		defer rdb.Close()
	})

	t.Run("cancels promptly mid-backoff", func(t *testing.T) {
		closedPort := getClosedPort(t)
		cfg := &Config{
			RedisSentinelAddrs: []string{fmt.Sprintf("127.0.0.1:%d", closedPort)},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()

		start := time.Now()
		rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{
			5 * time.Second,
			5 * time.Second,
		})
		elapsed := time.Since(start)
		if err == nil {
			_ = rdb.Close()
			t.Fatalf("expected context cancellation error")
		}
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context error, got: %v", err)
		}
		if elapsed > 1*time.Second {
			t.Fatalf("expected prompt mid-backoff cancellation, took %v", elapsed)
		}
	})
}

// Test 10: NormalizeRedisAddr, QueryRedisRole edge cases, and malformed rediss:// rejection.
func TestNormalizeRedisAddr_And_QueryRedisRole_EdgeCases(t *testing.T) {
	t.Run("NormalizeRedisAddr", func(t *testing.T) {
		cases := []struct {
			name        string
			raw         string
			defaultPort int
			want        string
			forbidden   []string
		}{
			{
				name:        "bare host gets default port",
				raw:         "redis.service",
				defaultPort: 26379,
				want:        "redis.service:26379",
			},
			{
				name:        "host with explicit port preserved",
				raw:         "redis.service:6379",
				defaultPort: 26379,
				want:        "redis.service:6379",
			},
			{
				name:        "IPv6 with brackets and port",
				raw:         "[::1]:26380",
				defaultPort: 26379,
				want:        "[::1]:26380",
			},
			{
				name:        "bare IPv6 gets brackets and default port",
				raw:         "fd00::1",
				defaultPort: 26379,
				want:        "[fd00::1]:26379",
			},
			{
				name:        "redis URL with credentials and @ in query and fragment",
				raw:         "redis://user:secPass1@redis.service:26379/0?tag=a@b#frag@c",
				defaultPort: 26379,
				want:        "redis.service:26379",
				forbidden:   []string{"secPass1", "user"},
			},
			{
				name:        "redis URL with unescaped # in password",
				raw:         "redis://user:p#ssword@redis.service:26379/0",
				defaultPort: 26379,
				want:        "redis.service:26379",
				forbidden:   []string{"p#ssword", "ssword"},
			},
			{
				name:        "redis URL with unescaped ? in password",
				raw:         "redis://:p?ssword@redis.service:26380",
				defaultPort: 26379,
				want:        "redis.service:26380",
				forbidden:   []string{"p?ssword", "ssword"},
			},
			{
				name:        "redis URL with unescaped / in password",
				raw:         "redis://:p/ssword@redis.service",
				defaultPort: 26379,
				want:        "redis.service:26379",
				forbidden:   []string{"p/ssword", "ssword"},
			},
			{
				name:        "redis URL with combined @ and #/?/ in password plus @ in query/fragment",
				raw:         "redis://user:p@ss#1?2/3@redis.service:26379/0?tag=a@b#frag@c",
				defaultPort: 26379,
				want:        "redis.service:26379",
				forbidden:   []string{"p@ss", "ss#1", "user"},
			},
			{
				name:        "redis URL with numeric password prefix and /a#secret@host:port",
				raw:         "redis://user:123/a#secret@redis.service:26379",
				defaultPort: 26379,
				want:        "redis.service:26379",
				forbidden:   []string{"user:123", "secret"},
			},
			{
				name:        "redis URL with numeric password prefix and ?a=1&secret@host:port",
				raw:         "redis://user:123?a=1&secret@redis.service:26379",
				defaultPort: 26379,
				want:        "redis.service:26379",
				forbidden:   []string{"user:123", "secret"},
			},
			{
				name:        "redis URL with valid @ without port in query and fragment",
				raw:         "redis://redis.service:26379/0?client=ops@host#section@1",
				defaultPort: 26379,
				want:        "redis.service:26379",
			},
			{
				name:        "rediss URL with IPv6 host",
				raw:         "rediss://user:secret@[::1]:26379/1",
				defaultPort: 26379,
				want:        "[::1]:26379",
				forbidden:   []string{"secret"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := NormalizeRedisAddr(tc.raw, tc.defaultPort)
				if got != tc.want {
					t.Fatalf("NormalizeRedisAddr(%q, %d) = %q, want %q", tc.raw, tc.defaultPort, got, tc.want)
				}
				for _, secret := range tc.forbidden {
					if strings.Contains(got, secret) {
						t.Fatalf("NormalizeRedisAddr leaked secret %q in output %q", secret, got)
					}
				}
			})
		}
	})

	t.Run("QueryRedisRole_string_port_and_IPv6_master", func(t *testing.T) {
		srv := newMockRedisServer(t, "slave")
		srv.SetRawRoleReply("*5\r\n$5\r\nslave\r\n$7\r\nfd00::1\r\n$5\r\n26379\r\n$9\r\nconnected\r\n:0\r\n")

		rdb := redis.NewClient(&redis.Options{Addr: srv.addr, Protocol: 2})
		defer rdb.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		role, err := QueryRedisRole(ctx, rdb)
		if err != nil {
			t.Fatalf("expected QueryRedisRole with string port & IPv6 master to succeed, got: %v", err)
		}
		if role.Role != "slave" || role.MasterHost != "fd00::1" || role.MasterPort != 26379 {
			t.Fatalf("unexpected RedisRole: %+v", role)
		}
	})

	t.Run("QueryRedisRole_rejects_malformed_replies", func(t *testing.T) {
		badReplies := []struct {
			name string
			raw  string
		}{
			{"empty array", "*0\r\n"},
			{"non-array status", "+OK\r\n"},
			{"master missing replica list", "*2\r\n$6\r\nmaster\r\n:0\r\n"},
			{"slave invalid port", "*5\r\n$5\r\nslave\r\n$9\r\n127.0.0.1\r\n$4\r\nnotp\r\n$9\r\nconnected\r\n:0\r\n"},
			{"slave missing host", "*5\r\n$5\r\nslave\r\n$0\r\n\r\n:26379\r\n$9\r\nconnected\r\n:0\r\n"},
		}
		for _, tc := range badReplies {
			t.Run(tc.name, func(t *testing.T) {
				srv := newMockRedisServer(t, "master")
				srv.SetRawRoleReply(tc.raw)
				rdb := redis.NewClient(&redis.Options{Addr: srv.addr, Protocol: 2})
				defer rdb.Close()

				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()

				if role, err := QueryRedisRole(ctx, rdb); err == nil {
					t.Fatalf("expected error for malformed ROLE %q, got %+v", tc.name, role)
				}
			})
		}
	})

	t.Run("malformed_rediss_URL_rejected_never_downgraded", func(t *testing.T) {
		standalone := newMockRedisServer(t, "master")
		urls := []string{
			fmt.Sprintf("rediss://user:p#ss@%s/notadb", standalone.addr),
			fmt.Sprintf("rediss://user:123#ss@%s/0", standalone.addr),
		}
		for _, raw := range urls {
			cfg := &Config{
				RedisHosts: []string{raw},
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			rdb, err := connectRedisWithRetries(ctx, cfg, []time.Duration{10 * time.Millisecond})
			cancel()
			if err == nil {
				_ = rdb.Close()
				t.Fatalf("expected malformed rediss:// URL %q to be rejected, never silently downgraded to plaintext", raw)
			}
		}
		if standalone.CommandCount("PING") != 0 {
			t.Fatalf("expected zero plaintext PING attempts on standalone server, got %d", standalone.CommandCount("PING"))
		}
	})

	t.Run("unsupported_scheme_and_malformed_URLs_never_leak_secrets", func(t *testing.T) {
		cases := []struct {
			name      string
			raw       string
			forbidden []string
		}{
			{
				name:      "unsupported http scheme with credentials",
				raw:       "http://user:SUPERSECRET@redis.service:26379",
				forbidden: []string{"SUPERSECRET", "user:"},
			},
			{
				name:      "unescaped slash in password single segment",
				raw:       "redis://user:123/SUPERSECRET@host:6379",
				forbidden: []string{"SUPERSECRET", "user:123"},
			},
			{
				name:      "unescaped slash in password multi segment",
				raw:       "redis://user:123/a/SUPERSECRET@host:6379",
				forbidden: []string{"SUPERSECRET", "user:123"},
			},
			{
				name:      "unescaped question mark in password",
				raw:       "redis://user:123?SUPERSECRET@host:6379",
				forbidden: []string{"SUPERSECRET", "user:123"},
			},
			{
				name:      "unescaped hash in rediss password with numeric prefix",
				raw:       "rediss://user:123#SUPERSECRET@redis.service:26379/0",
				forbidden: []string{"SUPERSECRET", "user:123"},
			},
			{
				name:      "combined @ and #/?/ in password",
				raw:       "redis://user:p@ss#1?2/3@redis.service:26379/0",
				forbidden: []string{"p@ss", "1?2/3", "user:"},
			},
			{
				name:      "empty host rediss URL",
				raw:       "rediss:///0",
				forbidden: nil,
			},
			{
				name:      "unescaped slash and hash in password",
				raw:       "redis://user:123/a#SUPERSECRET@redis.service:26379",
				forbidden: []string{"SUPERSECRET", "user:123"},
			},
			{
				name:      "unescaped query with equals and secret before @host:port",
				raw:       "redis://user:123?a=1&SUPERSECRET@redis.service:26379",
				forbidden: []string{"SUPERSECRET", "user:123"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				// Must be rejected immediately at URL validation (never attempting DNS/TCP dial).
				if ep, err := parseRedisEndpoint(tc.raw, 26379); err == nil {
					t.Fatalf("expected parseRedisEndpoint(%q) to fail immediately, got %+v", tc.raw, ep)
				} else {
					for _, secret := range tc.forbidden {
						if strings.Contains(err.Error(), secret) {
							t.Fatalf("parseRedisEndpoint error leaked secret %q: %s", secret, err.Error())
						}
					}
				}

				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()

				rdb, err := connectRedisWithRetries(ctx, &Config{RedisHosts: []string{tc.raw}}, []time.Duration{10 * time.Millisecond})
				if err == nil {
					_ = rdb.Close()
					t.Fatalf("expected URL %q to be rejected, but connect succeeded", tc.raw)
				}
				errMsg := err.Error()
				for _, secret := range tc.forbidden {
					if strings.Contains(errMsg, secret) {
						t.Fatalf("error leaked secret %q: %s", secret, errMsg)
					}
				}
			})
		}
	})
}
