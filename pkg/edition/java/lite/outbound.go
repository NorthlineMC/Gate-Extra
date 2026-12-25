package lite

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// OutboundSpec configures a single named outbound dialer.
type OutboundSpec struct {
	Name          string
	Type          string // direct | socks5 | http_connect
	Address       string
	Username      string
	Password      string
	BindAddress   string
	BindInterface string
	IPFamily      string // auto | ipv4 | ipv6 | dual_stack
	DialTimeout   time.Duration
	Priority      int
}

type outboundStats struct {
	mu           sync.Mutex
	attempts     int64
	successes    int64
	failures     int64
	ewmaLatency  float64 // milliseconds
	hasLatency   bool
	lastUpdated  time.Time
}

func (s *outboundStats) record(ok bool, latency time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempts++
	if ok {
		s.successes++
		ms := float64(latency.Microseconds()) / 1000.0
		if !s.hasLatency {
			s.ewmaLatency = ms
			s.hasLatency = true
		} else {
			s.ewmaLatency = s.ewmaLatency*0.7 + ms*0.3
		}
	} else {
		s.failures++
	}
	s.lastUpdated = time.Now()
}

func (s *outboundStats) snapshot() (attempts, successes int64, ewmaMs float64, hasLatency bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts, s.successes, s.ewmaLatency, s.hasLatency
}

// OutboundManager manages named outbound dialers and multi-candidate selection.
type OutboundManager struct {
	mu        sync.RWMutex
	outbounds map[string]OutboundSpec
	stats     map[string]*outboundStats
}

// NewOutboundManager creates a new OutboundManager with the implicit "direct" outbound.
func NewOutboundManager(specs []OutboundSpec) *OutboundManager {
	om := &OutboundManager{
		outbounds: make(map[string]OutboundSpec),
		stats:     make(map[string]*outboundStats),
	}
	om.Update(specs)
	return om
}

// Update atomically replaces the configured outbounds while preserving rolling stats
// for outbounds that remain configured.
func (om *OutboundManager) Update(specs []OutboundSpec) {
	om.mu.Lock()
	defer om.mu.Unlock()

	next := make(map[string]OutboundSpec, len(specs)+1)
	next["direct"] = OutboundSpec{
		Name:     "direct",
		Type:     "direct",
		IPFamily: "auto",
	}
	for _, s := range specs {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			continue
		}
		if s.Type == "" {
			s.Type = "direct"
		}
		if s.IPFamily == "" {
			s.IPFamily = "auto"
		}
		s.Name = name
		next[strings.ToLower(name)] = s
	}
	om.outbounds = next

	for key := range next {
		if _, ok := om.stats[key]; !ok {
			om.stats[key] = &outboundStats{}
		}
	}
}

// Get returns the OutboundSpec by name (case-insensitive). Defaults to "direct" if name is empty.
func (om *OutboundManager) Get(name string) (OutboundSpec, bool) {
	om.mu.RLock()
	defer om.mu.RUnlock()
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		key = "direct"
	}
	spec, ok := om.outbounds[key]
	return spec, ok
}

// List returns all configured outbound specs (including "direct").
func (om *OutboundManager) List() []OutboundSpec {
	om.mu.RLock()
	defer om.mu.RUnlock()
	out := make([]OutboundSpec, 0, len(om.outbounds))
	for _, spec := range om.outbounds {
		out = append(out, spec)
	}
	slices.SortFunc(out, func(a, b OutboundSpec) int {
		if a.Priority != b.Priority {
			return a.Priority - b.Priority
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out
}

// SelectCandidates orders candidate outbound names for a new connection according to strategy.
// Strategies: sequential, lowest_latency, highest_success, auto.
func (om *OutboundManager) SelectCandidates(candidates []string, strategy string) []string {
	if len(candidates) == 0 {
		return []string{"direct"}
	}
	if len(candidates) == 1 {
		return []string{candidates[0]}
	}

	om.mu.RLock()
	type scored struct {
		name        string
		origIdx     int
		priority    int
		attempts    int64
		successRate float64
		ewmaMs      float64
		hasLatency  bool
		autoScore   float64
	}
	items := make([]scored, 0, len(candidates))
	for i, raw := range candidates {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		spec := om.outbounds[key]
		st := om.stats[key]
		var attempts, successes int64
		var ewmaMs float64
		var hasLatency bool
		if st != nil {
			attempts, successes, ewmaMs, hasLatency = st.snapshot()
		}
		successRate := 1.0
		if attempts > 0 {
			successRate = float64(successes) / float64(attempts)
		}
		// Composite auto score: higher is better.
		// Reward high success rate, penalize latency, slight tie-break by priority.
		latPenalty := ewmaMs
		if !hasLatency {
			latPenalty = 50.0 // neutral baseline for unmeasured candidates
		}
		autoScore := successRate*1000.0 - latPenalty - float64(spec.Priority)*5.0
		items = append(items, scored{
			name:        name,
			origIdx:     i,
			priority:    spec.Priority,
			attempts:    attempts,
			successRate: successRate,
			ewmaMs:      ewmaMs,
			hasLatency:  hasLatency,
			autoScore:   autoScore,
		})
	}
	om.mu.RUnlock()

	if len(items) == 0 {
		return []string{"direct"}
	}

	switch strings.ToLower(strings.TrimSpace(strategy)) {
	case "lowest_latency":
		slices.SortStableFunc(items, func(a, b scored) int {
			// Prefer unmeasured candidates first so they get sampled, otherwise lowest EWMA latency.
			if a.hasLatency != b.hasLatency {
				if !a.hasLatency {
					return -1
				}
				return 1
			}
			if a.ewmaMs < b.ewmaMs {
				return -1
			}
			if a.ewmaMs > b.ewmaMs {
				return 1
			}
			return a.origIdx - b.origIdx
		})
	case "highest_success":
		slices.SortStableFunc(items, func(a, b scored) int {
			if a.successRate > b.successRate {
				return -1
			}
			if a.successRate < b.successRate {
				return 1
			}
			if a.hasLatency && b.hasLatency && a.ewmaMs != b.ewmaMs {
				if a.ewmaMs < b.ewmaMs {
					return -1
				}
				return 1
			}
			return a.origIdx - b.origIdx
		})
	case "auto":
		slices.SortStableFunc(items, func(a, b scored) int {
			if a.autoScore > b.autoScore {
				return -1
			}
			if a.autoScore < b.autoScore {
				return 1
			}
			return a.origIdx - b.origIdx
		})
	default: // "sequential" or empty
		slices.SortStableFunc(items, func(a, b scored) int {
			if a.priority != b.priority {
				return a.priority - b.priority
			}
			return a.origIdx - b.origIdx
		})
	}

	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.name
	}
	return out
}

// DialCandidates tries candidate outbounds in strategy-selected order until one connects.
func (om *OutboundManager) DialCandidates(
	ctx context.Context,
	candidates []string,
	strategy string,
	targetAddr string,
	fallbackTimeout time.Duration,
) (net.Conn, string, time.Duration, error) {
	ordered := om.SelectCandidates(candidates, strategy)
	var lastErr error
	for _, name := range ordered {
		t0 := time.Now()
		conn, err := om.DialContext(ctx, name, targetAddr, fallbackTimeout)
		dur := time.Since(t0)
		if err == nil {
			return conn, name, dur, nil
		}
		lastErr = fmt.Errorf("outbound %q: %w", name, err)
	}
	if lastErr == nil {
		lastErr = errors.New("no outbound candidates available")
	}
	return nil, "", 0, lastErr
}

// DialContext dials targetAddr through the named outbound (or "direct" if empty).
func (om *OutboundManager) DialContext(
	ctx context.Context,
	outboundName string,
	targetAddr string,
	fallbackTimeout time.Duration,
) (net.Conn, error) {
	spec, ok := om.Get(outboundName)
	if !ok {
		return nil, fmt.Errorf("unknown outbound %q", outboundName)
	}

	timeout := spec.DialTimeout
	if timeout <= 0 {
		timeout = fallbackTimeout
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	t0 := time.Now()
	conn, err := dialWithSpec(ctx, spec, targetAddr)
	dur := time.Since(t0)

	om.recordStat(spec.Name, err == nil, dur)
	return conn, err
}

func (om *OutboundManager) recordStat(name string, ok bool, dur time.Duration) {
	om.mu.RLock()
	st := om.stats[strings.ToLower(name)]
	om.mu.RUnlock()
	if st != nil {
		st.record(ok, dur)
	}
}

func dialWithSpec(ctx context.Context, spec OutboundSpec, targetAddr string) (net.Conn, error) {
	switch strings.ToLower(spec.Type) {
	case "", "direct":
		return dialDirect(ctx, spec, targetAddr)
	case "socks5":
		return dialSOCKS5(ctx, spec, targetAddr)
	case "http_connect":
		return dialHTTPConnect(ctx, spec, targetAddr)
	default:
		return nil, fmt.Errorf("unsupported outbound type %q", spec.Type)
	}
}

func networkForIPFamily(family string) string {
	switch strings.ToLower(strings.TrimSpace(family)) {
	case "ipv4":
		return "tcp4"
	case "ipv6":
		return "tcp6"
	default: // auto, dual_stack
		return "tcp"
	}
}

func buildBaseDialer(spec OutboundSpec) (*net.Dialer, error) {
	d := &net.Dialer{
		KeepAlive: 30 * time.Second,
	}
	if strings.EqualFold(spec.IPFamily, "dual_stack") {
		d.FallbackDelay = 300 * time.Millisecond
	}
	if strings.TrimSpace(spec.BindAddress) != "" {
		ip := net.ParseIP(strings.TrimSpace(spec.BindAddress))
		if ip == nil {
			return nil, fmt.Errorf("invalid bindAddress %q", spec.BindAddress)
		}
		d.LocalAddr = &net.TCPAddr{IP: ip}
	}
	if strings.TrimSpace(spec.BindInterface) != "" {
		d.Control = bindToDeviceControl(strings.TrimSpace(spec.BindInterface))
	}
	return d, nil
}

func dialDirect(ctx context.Context, spec OutboundSpec, targetAddr string) (net.Conn, error) {
	d, err := buildBaseDialer(spec)
	if err != nil {
		return nil, err
	}
	return d.DialContext(ctx, networkForIPFamily(spec.IPFamily), targetAddr)
}

// dialSOCKS5 implements RFC 1928 (with RFC 1929 username/password auth).
func dialSOCKS5(ctx context.Context, spec OutboundSpec, targetAddr string) (net.Conn, error) {
	if strings.TrimSpace(spec.Address) == "" {
		return nil, errors.New("socks5 outbound requires address")
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	d, err := buildBaseDialer(spec)
	if err != nil {
		return nil, err
	}
	conn, err := d.DialContext(ctx, networkForIPFamily(spec.IPFamily), spec.Address)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 proxy %s: %w", spec.Address, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()

	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		if !ok {
			stopCancel()
		}
	}()

	hasAuth := spec.Username != "" || spec.Password != ""
	var greeting []byte
	if hasAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return nil, fmt.Errorf("socks5 greeting write: %w", err)
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return nil, fmt.Errorf("socks5 greeting read: %w", err)
	}
	if methodResp[0] != 0x05 {
		return nil, fmt.Errorf("socks5 invalid version 0x%02x", methodResp[0])
	}
	switch methodResp[1] {
	case 0x00:
		// No authentication required
	case 0x02:
		if !hasAuth {
			return nil, errors.New("socks5 server required username/password auth but none configured")
		}
		if len(spec.Username) > 255 || len(spec.Password) > 255 {
			return nil, errors.New("socks5 username/password exceeds 255 bytes")
		}
		authReq := make([]byte, 0, 3+len(spec.Username)+len(spec.Password))
		authReq = append(authReq, 0x01, byte(len(spec.Username)))
		authReq = append(authReq, spec.Username...)
		authReq = append(authReq, byte(len(spec.Password)))
		authReq = append(authReq, spec.Password...)
		if _, err := conn.Write(authReq); err != nil {
			return nil, fmt.Errorf("socks5 auth write: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return nil, fmt.Errorf("socks5 auth read: %w", err)
		}
		if authResp[1] != 0x00 {
			return nil, fmt.Errorf("socks5 authentication failed (status 0x%02x)", authResp[1])
		}
	case 0xFF:
		return nil, errors.New("socks5 server rejected all authentication methods")
	default:
		return nil, fmt.Errorf("socks5 unsupported auth method 0x%02x", methodResp[1])
	}

	// Build CONNECT request
	req := make([]byte, 0, 4+len(host)+3)
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("socks5 target hostname too long: %d", len(host))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("socks5 connect write: %w", err)
	}

	var respHeader [4]byte
	if _, err := io.ReadFull(conn, respHeader[:]); err != nil {
		return nil, fmt.Errorf("socks5 connect read: %w", err)
	}
	if respHeader[0] != 0x05 {
		return nil, fmt.Errorf("socks5 invalid reply version 0x%02x", respHeader[0])
	}
	if respHeader[1] != 0x00 {
		return nil, fmt.Errorf("socks5 connect failed with reply code 0x%02x", respHeader[1])
	}

	// Consume BND.ADDR + BND.PORT
	var discardLen int
	switch respHeader[3] {
	case 0x01: // IPv4
		discardLen = 4 + 2
	case 0x04: // IPv6
		discardLen = 16 + 2
	case 0x03: // Domain
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, fmt.Errorf("socks5 read bound domain len: %w", err)
		}
		discardLen = int(lenBuf[0]) + 2
	default:
		return nil, fmt.Errorf("socks5 invalid bound address type 0x%02x", respHeader[3])
	}
	discard := make([]byte, discardLen)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return nil, fmt.Errorf("socks5 read bound addr: %w", err)
	}

	if !stopCancel() {
		return nil, fmt.Errorf("socks5 connect canceled: %w", ctx.Err())
	}
	_ = conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}

// dialHTTPConnect establishes a TCP tunnel via an HTTP CONNECT proxy.
func dialHTTPConnect(ctx context.Context, spec OutboundSpec, targetAddr string) (net.Conn, error) {
	if strings.TrimSpace(spec.Address) == "" {
		return nil, errors.New("http_connect outbound requires address")
	}
	d, err := buildBaseDialer(spec)
	if err != nil {
		return nil, err
	}
	conn, err := d.DialContext(ctx, networkForIPFamily(spec.IPFamily), spec.Address)
	if err != nil {
		return nil, fmt.Errorf("dial http_connect proxy %s: %w", spec.Address, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()

	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		if !ok {
			stopCancel()
		}
	}()

	var reqBuf strings.Builder
	reqBuf.WriteString("CONNECT ")
	reqBuf.WriteString(targetAddr)
	reqBuf.WriteString(" HTTP/1.1\r\nHost: ")
	reqBuf.WriteString(targetAddr)
	reqBuf.WriteString("\r\n")
	if spec.Username != "" || spec.Password != "" {
		token := base64.StdEncoding.EncodeToString([]byte(spec.Username + ":" + spec.Password))
		reqBuf.WriteString("Proxy-Authorization: Basic ")
		reqBuf.WriteString(token)
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		return nil, fmt.Errorf("http_connect write: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("http_connect read response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http_connect proxy rejected tunnel: %s", resp.Status)
	}

	if !stopCancel() {
		return nil, fmt.Errorf("http_connect canceled: %w", ctx.Err())
	}
	_ = conn.SetDeadline(time.Time{})
	ok = true
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, br: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

// Unwrap exposes the underlying net.Conn so Linux kernel socket inspection
// (TCP_INFO / TIOCOUTQ / TIOCINQ) can reach *net.TCPConn through HTTP CONNECT tunnels.
func (c *bufferedConn) Unwrap() net.Conn {
	return c.Conn
}

// CloseWrite preserves TCP half-close semantics through HTTP CONNECT buffered connections.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return net.ErrClosed
}
