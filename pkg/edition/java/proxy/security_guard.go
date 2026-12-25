package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.minekube.com/gate/pkg/edition/java/config"
)

// SecurityEventType identifies the category of a security event.
type SecurityEventType string

const (
	SecurityEventIPDenied         SecurityEventType = "ip_denied"
	SecurityEventMaxConnsExceeded SecurityEventType = "max_conns_exceeded"
	SecurityEventConnRateLimited  SecurityEventType = "conn_rate_limited"
	SecurityEventSLPRateLimited   SecurityEventType = "slp_rate_limited"
	SecurityEventHandshakeTimeout SecurityEventType = "handshake_timeout"
	SecurityEventAnomalyDetected  SecurityEventType = "anomaly_detected"
	SecurityEventLoopDetected     SecurityEventType = "loop_detected"
	SecurityEventAPIAuthFailed    SecurityEventType = "api_auth_failed"
)

// SecurityEventEntry represents one recorded security event in the bounded ring buffer.
type SecurityEventEntry struct {
	ID         string            `json:"id"`
	Timestamp  string            `json:"timestamp"`
	Type       SecurityEventType `json:"type"`
	RemoteIP   string            `json:"remoteIp"`
	ListenerID string            `json:"listenerId,omitempty"`
	Detail     string            `json:"detail"`
}

// ActiveTempBan describes an active temporary IP ban from anomaly detection.
type ActiveTempBan struct {
	IP        string `json:"ip"`
	ExpiresAt string `json:"expiresAt"`
	Reason    string `json:"reason"`
}

// SecurityEventsResponse is the JSON payload served by GET /extra/v1/security/events.
type SecurityEventsResponse struct {
	Timestamp      string               `json:"timestamp"`
	BlockedTotal   int64                `json:"blockedTotal"`
	AnomalyCount   int64                `json:"anomalyCount"`
	ActiveTempBans []ActiveTempBan      `json:"activeTempBans"`
	Events         []SecurityEventEntry `json:"events"`
}

var (
	ErrIPDenied         = errors.New("connection denied by IP access policy")
	ErrIPTempBanned     = errors.New("connection denied: IP temporarily banned")
	ErrMaxConnsPerIP    = errors.New("connection denied: max connections per IP exceeded")
	ErrConnRateLimited  = errors.New("connection denied: new connection rate limit exceeded")
	ErrSLPRateLimited   = errors.New("status ping denied: SLP rate limit exceeded")
	ErrAnomalyDetected  = errors.New("connection denied: anomalous traffic detected")
	ErrLoopDetected     = errors.New("connection denied: forwarding loop detected")
)

const (
	defaultSecurityEventCapacity = 500
	defaultAutoBanDuration       = 5 * time.Minute
	defaultLoopMaxHops           = 3
	maxTrackedRateLimitIPs       = 8192
)

type ipTokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

type anomalyWindow struct {
	burstSec         int64
	burstCount       int
	handshakeFails   []time.Time
	lastSeen         time.Time
}

type tempBanRecord struct {
	expiresAt time.Time
	reason    string
}

// SecurityGuard enforces Gate Extra connection security policies:
// IP/CIDR allowList & denyList, maxConnectionsPerIP, newConnRateLimit,
// slpRateLimit, handshakeTimeout, anomalyDetection with temporary auto-ban,
// loopProtection, and a bounded security event ring buffer.
type SecurityGuard struct {
	mu sync.Mutex

	now func() time.Time

	cfg       config.SecurityConfig
	allowNets []netip.Prefix
	denyNets  []netip.Prefix

	activeByIP     map[string]int
	connBuckets    map[string]*ipTokenBucket
	slpBuckets     map[string]*ipTokenBucket
	anomalyWindows map[string]*anomalyWindow
	tempBans       map[string]tempBanRecord

	events      []SecurityEventEntry
	eventCap    int
	eventHead   int
	eventCount  int
	eventSeq    atomic.Uint64

	blockedTotal atomic.Int64
	anomalyCount atomic.Int64
}

// NewSecurityGuard creates a new SecurityGuard initialized with cfg.
func NewSecurityGuard(cfg *config.SecurityConfig) *SecurityGuard {
	sg := &SecurityGuard{
		now:            time.Now,
		activeByIP:     make(map[string]int),
		connBuckets:    make(map[string]*ipTokenBucket),
		slpBuckets:     make(map[string]*ipTokenBucket),
		anomalyWindows: make(map[string]*anomalyWindow),
		tempBans:       make(map[string]tempBanRecord),
		eventCap:       defaultSecurityEventCapacity,
		events:         make([]SecurityEventEntry, defaultSecurityEventCapacity),
	}
	sg.UpdateConfig(cfg)
	return sg
}

// UpdateConfig hot-reloads the security policy without dropping active connection counts.
func (sg *SecurityGuard) UpdateConfig(cfg *config.SecurityConfig) {
	if sg == nil {
		return
	}
	sg.mu.Lock()
	defer sg.mu.Unlock()

	if cfg == nil {
		sg.cfg = config.SecurityConfig{}
		sg.allowNets = nil
		sg.denyNets = nil
		return
	}
	sg.cfg = *cfg
	sg.allowNets = parseIPOrCIDRList(cfg.AllowList)
	sg.denyNets = parseIPOrCIDRList(cfg.DenyList)
}

// HandshakeTimeout returns the configured handshake timeout duration (0 if unset).
func (sg *SecurityGuard) HandshakeTimeout() time.Duration {
	if sg == nil {
		return 0
	}
	sg.mu.Lock()
	defer sg.mu.Unlock()
	if sg.cfg.HandshakeTimeout <= 0 {
		return 0
	}
	return time.Duration(sg.cfg.HandshakeTimeout)
}

// AcquireConnection validates an incoming connection against temp-bans, deny/allow lists,
// anomaly burst detection, newConnRateLimit, and maxConnectionsPerIP.
// On success it returns a release function that MUST be called when the connection closes.
func (sg *SecurityGuard) AcquireConnection(remoteAddr, listenerID string) (func(), error) {
	if sg == nil {
		return func() {}, nil
	}
	ipStr, parsedIP := normalizeRemoteIP(remoteAddr)

	sg.mu.Lock()
	now := sg.now()

	// 1. Check temporary auto-ban
	if ban, banned := sg.tempBans[ipStr]; banned {
		if now.Before(ban.expiresAt) {
			sg.blockedTotal.Add(1)
			sg.recordEventLocked(now, SecurityEventIPDenied, ipStr, listenerID,
				fmt.Sprintf("temporarily banned until %s (%s)", ban.expiresAt.UTC().Format(time.RFC3339), ban.reason))
			sg.mu.Unlock()
			return nil, ErrIPTempBanned
		}
		delete(sg.tempBans, ipStr)
	}

	// 2. Check denyList (always takes precedence)
	if parsedIP.IsValid() && len(sg.denyNets) > 0 && prefixListContains(sg.denyNets, parsedIP) {
		sg.blockedTotal.Add(1)
		sg.recordEventLocked(now, SecurityEventIPDenied, ipStr, listenerID, "matched security.denyList")
		sg.mu.Unlock()
		return nil, ErrIPDenied
	}

	// 3. Check allowList (when non-empty, IP must match at least one entry)
	if len(sg.allowNets) > 0 {
		if !parsedIP.IsValid() || !prefixListContains(sg.allowNets, parsedIP) {
			sg.blockedTotal.Add(1)
			sg.recordEventLocked(now, SecurityEventIPDenied, ipStr, listenerID, "not in security.allowList")
			sg.mu.Unlock()
			return nil, ErrIPDenied
		}
	}

	// 4. Anomaly burst detection (connections per second)
	if sg.cfg.AnomalyDetection != nil && sg.cfg.AnomalyDetection.Enabled && sg.cfg.AnomalyDetection.BurstThresholdPerSec > 0 {
		w := sg.getOrCreateAnomalyWindowLocked(ipStr, now)
		sec := now.Unix()
		if w.burstSec != sec {
			w.burstSec = sec
			w.burstCount = 0
		}
		w.burstCount++
		w.lastSeen = now
		if float64(w.burstCount) > sg.cfg.AnomalyDetection.BurstThresholdPerSec {
			dur := sg.effectiveAutoBanDurationLocked()
			reason := fmt.Sprintf("burst rate %d/s exceeded threshold %.1f/s", w.burstCount, sg.cfg.AnomalyDetection.BurstThresholdPerSec)
			sg.tempBans[ipStr] = tempBanRecord{expiresAt: now.Add(dur), reason: reason}
			sg.blockedTotal.Add(1)
			sg.anomalyCount.Add(1)
			sg.recordEventLocked(now, SecurityEventAnomalyDetected, ipStr, listenerID,
				fmt.Sprintf("%s; auto-banned for %s", reason, dur))
			sg.mu.Unlock()
			return nil, ErrAnomalyDetected
		}
	}

	// 5. New connection rate limit (token bucket)
	if sg.cfg.NewConnRateLimit != nil && sg.cfg.NewConnRateLimit.Enabled && sg.cfg.NewConnRateLimit.RatePerSec > 0 {
		if !consumeTokenLocked(sg.connBuckets, ipStr, sg.cfg.NewConnRateLimit, now) {
			sg.blockedTotal.Add(1)
			sg.recordEventLocked(now, SecurityEventConnRateLimited, ipStr, listenerID,
				fmt.Sprintf("exceeded newConnRateLimit (%.1f/s, burst %d)", sg.cfg.NewConnRateLimit.RatePerSec, effectiveBurst(sg.cfg.NewConnRateLimit)))
			sg.mu.Unlock()
			return nil, ErrConnRateLimited
		}
	}

	// 6. Max concurrent connections per IP
	if sg.cfg.MaxConnectionsPerIP > 0 && sg.activeByIP[ipStr] >= sg.cfg.MaxConnectionsPerIP {
		sg.blockedTotal.Add(1)
		sg.recordEventLocked(now, SecurityEventMaxConnsExceeded, ipStr, listenerID,
			fmt.Sprintf("active connections %d reached maxConnectionsPerIP %d", sg.activeByIP[ipStr], sg.cfg.MaxConnectionsPerIP))
		sg.mu.Unlock()
		return nil, ErrMaxConnsPerIP
	}

	sg.activeByIP[ipStr]++
	sg.mu.Unlock()

	var released atomic.Bool
	return func() {
		if !released.CompareAndSwap(false, true) {
			return
		}
		sg.mu.Lock()
		defer sg.mu.Unlock()
		if cur := sg.activeByIP[ipStr]; cur <= 1 {
			delete(sg.activeByIP, ipStr)
		} else {
			sg.activeByIP[ipStr] = cur - 1
		}
	}, nil
}

// CheckSLP enforces the Server List Ping (status) rate limit per IP.
func (sg *SecurityGuard) CheckSLP(remoteAddr, listenerID string) error {
	if sg == nil {
		return nil
	}
	ipStr, _ := normalizeRemoteIP(remoteAddr)

	sg.mu.Lock()
	defer sg.mu.Unlock()

	if sg.cfg.SLPRateLimit == nil || !sg.cfg.SLPRateLimit.Enabled || sg.cfg.SLPRateLimit.RatePerSec <= 0 {
		return nil
	}
	now := sg.now()
	if !consumeTokenLocked(sg.slpBuckets, ipStr, sg.cfg.SLPRateLimit, now) {
		sg.blockedTotal.Add(1)
		sg.recordEventLocked(now, SecurityEventSLPRateLimited, ipStr, listenerID,
			fmt.Sprintf("exceeded slpRateLimit (%.1f/s, burst %d)", sg.cfg.SLPRateLimit.RatePerSec, effectiveBurst(sg.cfg.SLPRateLimit)))
		return ErrSLPRateLimited
	}
	return nil
}

// RecordHandshakeTimeout records a handshake timeout event and feeds anomalyDetection
// handshake failure tracking (triggering a temporary auto-ban if threshold is reached).
func (sg *SecurityGuard) RecordHandshakeTimeout(remoteAddr, listenerID string) {
	if sg == nil {
		return
	}
	ipStr, _ := normalizeRemoteIP(remoteAddr)

	sg.mu.Lock()
	defer sg.mu.Unlock()

	now := sg.now()
	sg.blockedTotal.Add(1)
	sg.recordEventLocked(now, SecurityEventHandshakeTimeout, ipStr, listenerID, "client handshake timed out")

	if sg.cfg.AnomalyDetection != nil && sg.cfg.AnomalyDetection.Enabled && sg.cfg.AnomalyDetection.HandshakeFailThreshold > 0 {
		w := sg.getOrCreateAnomalyWindowLocked(ipStr, now)
		cutoff := now.Add(-60 * time.Second)
		kept := w.handshakeFails[:0]
		for _, ts := range w.handshakeFails {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		kept = append(kept, now)
		w.handshakeFails = kept
		w.lastSeen = now

		if len(w.handshakeFails) >= sg.cfg.AnomalyDetection.HandshakeFailThreshold {
			dur := sg.effectiveAutoBanDurationLocked()
			reason := fmt.Sprintf("%d handshake failures within 60s (threshold %d)", len(w.handshakeFails), sg.cfg.AnomalyDetection.HandshakeFailThreshold)
			sg.tempBans[ipStr] = tempBanRecord{expiresAt: now.Add(dur), reason: reason}
			sg.anomalyCount.Add(1)
			sg.recordEventLocked(now, SecurityEventAnomalyDetected, ipStr, listenerID,
				fmt.Sprintf("%s; auto-banned for %s", reason, dur))
			w.handshakeFails = w.handshakeFails[:0]
		}
	}
}

// CheckLoop detects forwarding loops by hop count or self-referential target address.
func (sg *SecurityGuard) CheckLoop(localListenAddrs []string, targetAddr string, hopCount int, remoteAddr, listenerID string) error {
	if sg == nil {
		return nil
	}
	sg.mu.Lock()
	defer sg.mu.Unlock()

	if sg.cfg.LoopProtection == nil || !sg.cfg.LoopProtection.Enabled {
		return nil
	}
	maxHops := sg.cfg.LoopProtection.MaxHops
	if maxHops <= 0 {
		maxHops = defaultLoopMaxHops
	}

	now := sg.now()
	ipStr, _ := normalizeRemoteIP(remoteAddr)

	if hopCount > maxHops {
		sg.blockedTotal.Add(1)
		sg.recordEventLocked(now, SecurityEventLoopDetected, ipStr, listenerID,
			fmt.Sprintf("hop count %d exceeded maxHops %d", hopCount, maxHops))
		return ErrLoopDetected
	}

	if targetAddr != "" && isSelfTarget(localListenAddrs, targetAddr) {
		sg.blockedTotal.Add(1)
		sg.recordEventLocked(now, SecurityEventLoopDetected, ipStr, listenerID,
			fmt.Sprintf("target %s resolves to local listener address", targetAddr))
		return ErrLoopDetected
	}
	return nil
}

// RecordAPIAuthFailure records a failed /extra/v1/* API authentication attempt.
func (sg *SecurityGuard) RecordAPIAuthFailure(remoteAddr, detail string) {
	if sg == nil {
		return
	}
	ipStr, _ := normalizeRemoteIP(remoteAddr)
	if detail == "" {
		detail = "invalid or missing bearer token"
	}

	sg.mu.Lock()
	defer sg.mu.Unlock()
	sg.blockedTotal.Add(1)
	sg.recordEventLocked(sg.now(), SecurityEventAPIAuthFailed, ipStr, "", detail)
}

// Stats returns cumulative blocked and anomaly counters.
func (sg *SecurityGuard) Stats() (blockedTotal int64, anomalyCount int64) {
	if sg == nil {
		return 0, 0
	}
	return sg.blockedTotal.Load(), sg.anomalyCount.Load()
}

// Events returns a snapshot of security counters, active temporary bans, and
// recent security events (newest first) for GET /extra/v1/security/events.
func (sg *SecurityGuard) Events() SecurityEventsResponse {
	if sg == nil {
		return SecurityEventsResponse{
			Timestamp:      time.Now().UTC().Format(time.RFC3339),
			ActiveTempBans: []ActiveTempBan{},
			Events:         []SecurityEventEntry{},
		}
	}

	sg.mu.Lock()
	defer sg.mu.Unlock()

	now := sg.now()
	bans := make([]ActiveTempBan, 0, len(sg.tempBans))
	for ip, rec := range sg.tempBans {
		if now.Before(rec.expiresAt) {
			bans = append(bans, ActiveTempBan{
				IP:        ip,
				ExpiresAt: rec.expiresAt.UTC().Format(time.RFC3339),
				Reason:    rec.reason,
			})
		} else {
			delete(sg.tempBans, ip)
		}
	}
	slices.SortFunc(bans, func(a, b ActiveTempBan) int {
		return strings.Compare(a.IP, b.IP)
	})

	events := make([]SecurityEventEntry, 0, sg.eventCount)
	for i := 0; i < sg.eventCount; i++ {
		idx := (sg.eventHead - 1 - i + sg.eventCap) % sg.eventCap
		events = append(events, sg.events[idx])
	}

	return SecurityEventsResponse{
		Timestamp:      now.UTC().Format(time.RFC3339),
		BlockedTotal:   sg.blockedTotal.Load(),
		AnomalyCount:   sg.anomalyCount.Load(),
		ActiveTempBans: bans,
		Events:         events,
	}
}

func (sg *SecurityGuard) recordEventLocked(now time.Time, eventType SecurityEventType, remoteIP, listenerID, detail string) {
	seq := sg.eventSeq.Add(1)
	entry := SecurityEventEntry{
		ID:         fmt.Sprintf("sec-%d", seq),
		Timestamp:  now.UTC().Format(time.RFC3339Nano),
		Type:       eventType,
		RemoteIP:   remoteIP,
		ListenerID: listenerID,
		Detail:     detail,
	}
	sg.events[sg.eventHead] = entry
	sg.eventHead = (sg.eventHead + 1) % sg.eventCap
	if sg.eventCount < sg.eventCap {
		sg.eventCount++
	}
}

func (sg *SecurityGuard) effectiveAutoBanDurationLocked() time.Duration {
	if sg.cfg.AnomalyDetection != nil && sg.cfg.AnomalyDetection.AutoBanDuration > 0 {
		return time.Duration(sg.cfg.AnomalyDetection.AutoBanDuration)
	}
	return defaultAutoBanDuration
}

func (sg *SecurityGuard) getOrCreateAnomalyWindowLocked(ipStr string, now time.Time) *anomalyWindow {
	if len(sg.anomalyWindows) >= maxTrackedRateLimitIPs {
		cutoff := now.Add(-5 * time.Minute)
		for k, v := range sg.anomalyWindows {
			if v.lastSeen.Before(cutoff) {
				delete(sg.anomalyWindows, k)
			}
		}
	}
	w, ok := sg.anomalyWindows[ipStr]
	if !ok {
		w = &anomalyWindow{lastSeen: now}
		sg.anomalyWindows[ipStr] = w
	}
	return w
}

func effectiveBurst(rule *config.RateLimitRule) int {
	if rule == nil {
		return 1
	}
	if rule.Burst > 0 {
		return rule.Burst
	}
	if rule.RatePerSec >= 1 {
		return int(rule.RatePerSec)
	}
	return 1
}

func consumeTokenLocked(buckets map[string]*ipTokenBucket, ip string, rule *config.RateLimitRule, now time.Time) bool {
	if len(buckets) >= maxTrackedRateLimitIPs {
		cutoff := now.Add(-5 * time.Minute)
		for k, v := range buckets {
			if v.lastSeen.Before(cutoff) {
				delete(buckets, k)
			}
		}
	}
	burst := float64(effectiveBurst(rule))
	b, ok := buckets[ip]
	if !ok {
		b = &ipTokenBucket{
			tokens:   burst,
			lastSeen: now,
		}
		buckets[ip] = b
	} else {
		elapsed := now.Sub(b.lastSeen).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * rule.RatePerSec
			if b.tokens > burst {
				b.tokens = burst
			}
		}
		b.lastSeen = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func normalizeRemoteIP(remoteAddr string) (string, netip.Addr) {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return "", netip.Addr{}
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr.String(), addr
	}
	return host, netip.Addr{}
}

func parseIPOrCIDRList(entries []string) []netip.Prefix {
	if len(entries) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p.Masked())
			}
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

func prefixListContains(prefixes []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func isSelfTarget(localListenAddrs []string, targetAddr string) bool {
	tHost, tPortStr, err := net.SplitHostPort(strings.TrimSpace(targetAddr))
	if err != nil {
		return false
	}
	tPort, err := strconv.Atoi(tPortStr)
	if err != nil || tPort <= 0 {
		return false
	}
	tHost = strings.ToLower(strings.Trim(strings.TrimSpace(tHost), "[]"))
	tIsLoopback := tHost == "localhost"
	if addr, err := netip.ParseAddr(tHost); err == nil {
		addr = addr.Unmap()
		tHost = addr.String()
		if addr.IsLoopback() || addr.IsUnspecified() {
			tIsLoopback = true
		}
	}

	for _, local := range localListenAddrs {
		lHost, lPortStr, err := net.SplitHostPort(strings.TrimSpace(local))
		if err != nil {
			continue
		}
		lPort, err := strconv.Atoi(lPortStr)
		if err != nil || lPort != tPort {
			continue
		}
		lHost = strings.ToLower(strings.Trim(strings.TrimSpace(lHost), "[]"))
		if lHost == "" || lHost == "0.0.0.0" || lHost == "::" {
			if tIsLoopback {
				return true
			}
		}
		if lHost == tHost {
			return true
		}
		if lAddr, err := netip.ParseAddr(lHost); err == nil {
			lAddr = lAddr.Unmap()
			if lAddr.IsLoopback() && tIsLoopback {
				return true
			}
			if lAddr.String() == tHost {
				return true
			}
		}
	}
	return false
}
