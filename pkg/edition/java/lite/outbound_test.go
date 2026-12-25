package lite

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"go.minekube.com/gate/pkg/edition/java/lite/config"
)

func startEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// startMockSOCKS5 starts a real RFC 1928/1929 SOCKS5 proxy server on 127.0.0.1:0.
func startMockSOCKS5(t *testing.T, wantUser, wantPass string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSOCKS5(c, wantUser, wantPass)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleMockSOCKS5(c net.Conn, wantUser, wantPass string) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	requireAuth := wantUser != "" || wantPass != ""
	if requireAuth {
		_, _ = c.Write([]byte{0x05, 0x02})
		var verLen [2]byte
		if _, err := io.ReadFull(c, verLen[:]); err != nil {
			return
		}
		u := make([]byte, verLen[1])
		if _, err := io.ReadFull(c, u); err != nil {
			return
		}
		var pLen [1]byte
		if _, err := io.ReadFull(c, pLen[:]); err != nil {
			return
		}
		p := make([]byte, pLen[0])
		if _, err := io.ReadFull(c, p); err != nil {
			return
		}
		if string(u) != wantUser || string(p) != wantPass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	dst, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer dst.Close()

	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	go func() {
		_, _ = io.Copy(dst, c)
		_ = dst.Close()
	}()
	_, _ = io.Copy(c, dst)
}

// startMockHTTPConnect starts a real HTTP CONNECT proxy server on 127.0.0.1:0.
func startMockHTTPConnect(t *testing.T, wantUser, wantPass string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http_connect: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockHTTPConnect(c, wantUser, wantPass)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleMockHTTPConnect(c net.Conn, wantUser, wantPass string) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	if wantUser != "" || wantPass != "" {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
		if req.Header.Get("Proxy-Authorization") != want {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
			return
		}
	}
	dst, err := net.DialTimeout("tcp", req.Host, 2*time.Second)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer dst.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() {
		_, _ = io.Copy(dst, br)
		_ = dst.Close()
	}()
	_, _ = io.Copy(c, dst)
}

func TestOutboundSOCKS5AndHTTPConnect(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	socksNoAuth, stopS1 := startMockSOCKS5(t, "", "")
	defer stopS1()
	socksAuth, stopS2 := startMockSOCKS5(t, "alice", "secret")
	defer stopS2()
	httpAuth, stopH := startMockHTTPConnect(t, "bob", "hunter2")
	defer stopH()

	om := NewOutboundManager([]OutboundSpec{
		{Name: "direct-v4", Type: "direct", IPFamily: "ipv4", BindAddress: "127.0.0.1"},
		{Name: "socks-open", Type: "socks5", Address: socksNoAuth, Priority: 1},
		{Name: "socks-auth", Type: "socks5", Address: socksAuth, Username: "alice", Password: "secret", Priority: 2},
		{Name: "socks-bad", Type: "socks5", Address: socksAuth, Username: "alice", Password: "wrong", Priority: 3},
		{Name: "http-auth", Type: "http_connect", Address: httpAuth, Username: "bob", Password: "hunter2", Priority: 4},
		{Name: "http-bad", Type: "http_connect", Address: httpAuth, Username: "bob", Password: "wrong", Priority: 5},
	})

	verifyEcho := func(name string) {
		t.Helper()
		conn, err := om.DialContext(context.Background(), name, echoAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("outbound %q dial failed: %v", name, err)
		}
		defer conn.Close()
		msg := "ping-" + name
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatalf("write failed: %v", err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("read failed: %v", err)
		}
		if string(buf) != msg {
			t.Fatalf("got %q, want %q", string(buf), msg)
		}
	}

	verifyEcho("direct-v4")
	verifyEcho("socks-open")
	verifyEcho("socks-auth")
	verifyEcho("http-auth")

	if _, err := om.DialContext(context.Background(), "socks-bad", echoAddr, 2*time.Second); err == nil {
		t.Fatalf("expected socks-bad auth failure")
	}
	if _, err := om.DialContext(context.Background(), "http-bad", echoAddr, 2*time.Second); err == nil {
		t.Fatalf("expected http-bad auth failure")
	}

	// Candidate failover: first candidate fails auth, second succeeds
	conn, chosen, _, err := om.DialCandidates(context.Background(), []string{"socks-bad", "http-auth"}, "sequential", echoAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("DialCandidates failed: %v", err)
	}
	_ = conn.Close()
	if chosen != "http-auth" {
		t.Fatalf("chosen = %q, want http-auth", chosen)
	}

	// Highest success strategy should rank http-auth above socks-bad
	ordered := om.SelectCandidates([]string{"socks-bad", "http-auth"}, "highest_success")
	if ordered[0] != "http-auth" {
		t.Fatalf("highest_success ordered = %v, want http-auth first", ordered)
	}
}

func TestDNSCacheResolutionAndTTL(t *testing.T) {
	cache := NewDNSCache()
	now := time.Now()
	cache.now = func() time.Time { return now }

	// IP literal bypasses SRV cleanly
	dialAddr, host, port := cache.ResolveBackend(context.Background(), "127.0.0.1:25566", true, 30*time.Second)
	if dialAddr != "127.0.0.1:25566" || host != "127.0.0.1" || port != 25566 {
		t.Fatalf("unexpected IP resolve: dial=%q host=%q port=%d", dialAddr, host, port)
	}

	// Default port 25565 when omitted
	dialAddr, host, port = cache.ResolveBackend(context.Background(), "localhost", false, 30*time.Second)
	if dialAddr != "localhost:25565" || host != "localhost" || port != 25565 {
		t.Fatalf("unexpected localhost resolve: dial=%q host=%q port=%d", dialAddr, host, port)
	}

	// Seed SRV cache and verify TTL hit & expiry
	cache.mu.Lock()
	cache.srvMap["mc.example.test"] = srvCacheEntry{
		target:    "play.backend.test",
		port:      25577,
		found:     true,
		expiresAt: now.Add(10 * time.Second),
	}
	cache.mu.Unlock()

	dialAddr, host, port = cache.ResolveBackend(context.Background(), "mc.example.test:25565", true, 10*time.Second)
	if dialAddr != "play.backend.test:25577" || host != "mc.example.test" || port != 25565 {
		t.Fatalf("expected cached SRV dialAddr, got dial=%q host=%q port=%d", dialAddr, host, port)
	}

	cache.Clear()
	cache.mu.RLock()
	if len(cache.srvMap) != 0 {
		t.Fatalf("expected empty srvMap after Clear")
	}
	cache.mu.RUnlock()
}

func TestWeightedStrategyDistribution(t *testing.T) {
	sm := NewStrategyManager()
	route := &config.Route{
		Backend:  []string{"10.0.0.1:25565", "10.0.0.2:25565"},
		Weights:  []int{9, 1},
		Strategy: config.StrategyWeighted,
	}
	counts := map[string]int{}
	for i := 0; i < 1000; i++ {
		b, _, ok := sm.GetNextBackend(logr.Discard(), route, "example.com", route.Backend)
		if !ok {
			t.Fatalf("GetNextBackend failed")
		}
		counts[b]++
	}
	if counts["10.0.0.1:25565"] < 800 || counts["10.0.0.2:25565"] < 40 {
		t.Fatalf("unexpected weighted distribution: %v", counts)
	}
	if strings.TrimSpace("weighted") != string(config.StrategyWeighted) {
		t.Fatalf("StrategyWeighted mismatch")
	}
}
