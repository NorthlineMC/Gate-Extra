package proxy

import (
	"context"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/edition/java/lite"
)

// ExtraBackendHealthItem represents one backend target's health state.
type ExtraBackendHealthItem struct {
	ListenerID           string   `json:"listenerId"`
	Backend              string   `json:"backend"`
	Role                 string   `json:"role"`   // primary | backup
	Weight               int      `json:"weight"`
	Healthy              bool     `json:"healthy"`
	Status               string   `json:"status"` // online | degraded | offline | unknown
	Mode                 string   `json:"mode"`   // tcp | slp
	LatencyMs            *float64 `json:"latencyMs"`
	ConsecutiveFailures  int      `json:"consecutiveFailures"`
	ConsecutiveSuccesses int      `json:"consecutiveSuccesses"`
	LastCheckedAt        string   `json:"lastCheckedAt"`
	LastError            string   `json:"lastError,omitempty"`
}

// ExtraBackendsHealthResponse is served by GET /extra/v1/health/backends.
type ExtraBackendsHealthResponse struct {
	Timestamp string                   `json:"timestamp"`
	Backends  []ExtraBackendHealthItem `json:"backends"`
}

type healthTarget struct {
	key                string
	listenerID         string
	backend            string
	role               string
	weight             int
	mode               config.HealthCheckMode
	interval           time.Duration
	timeout            time.Duration
	unhealthyThreshold int
	healthyThreshold   int
	outbounds          []string
	outboundStrategy   string
	resolveSRV         bool
	dnsTTL             time.Duration
	enabled            bool

	healthy              bool
	status               string
	latencyMs            *float64
	consecutiveFailures  int
	consecutiveSuccesses int
	lastCheckedAt        time.Time
	lastError            string
	inFlight             bool
}

// HealthChecker performs active TCP and Minecraft SLP health probes against configured backends.
type HealthChecker struct {
	outbounds *lite.OutboundManager

	mu      sync.RWMutex
	targets map[string]*healthTarget // key: listenerID + "|" + backend
	byAddr  map[string]bool          // canonical backend addr -> healthy (true if any target for addr is healthy)

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewHealthChecker creates a HealthChecker using the given OutboundManager.
func NewHealthChecker(outbounds *lite.OutboundManager) *HealthChecker {
	return &HealthChecker{
		outbounds: outbounds,
		targets:   make(map[string]*healthTarget),
		byAddr:    make(map[string]bool),
	}
}

func effectiveHealthCheck(globalHC, lineHC *config.HealthCheckConfig) (enabled bool, mode config.HealthCheckMode, interval, timeout time.Duration, unThresh, hThresh int) {
	hc := globalHC
	if lineHC != nil {
		hc = lineHC
	}
	if hc == nil || !hc.Enabled {
		return false, config.HealthCheckModeTCP, 10 * time.Second, 3 * time.Second, 3, 2
	}
	mode = hc.Mode
	if mode == "" {
		mode = config.HealthCheckModeTCP
	}
	interval = time.Duration(hc.Interval)
	if interval <= 0 {
		interval = 10 * time.Second
	}
	timeout = time.Duration(hc.Timeout)
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	unThresh = hc.UnhealthyThreshold
	if unThresh <= 0 {
		unThresh = 3
	}
	hThresh = hc.HealthyThreshold
	if hThresh <= 0 {
		hThresh = 2
	}
	return true, mode, interval, timeout, unThresh, hThresh
}

// UpdateConfig reconciles monitored backend targets from global health check and listener configs.
func (hc *HealthChecker) UpdateConfig(globalHC *config.HealthCheckConfig, listeners []config.ListenerConfig) {
	hc.mu.Lock()
	defer hc.mu.Unlock()

	next := make(map[string]*healthTarget)
	for _, l := range listeners {
		if !l.Enabled {
			continue
		}
		enabled, mode, interval, timeout, unThresh, hThresh := effectiveHealthCheck(globalHC, l.HealthCheck)
		listenerID := l.ID
		if listenerID == "" {
			listenerID = l.Listen
		}
		addTarget := func(addr, role string, weight int) {
			trimmed := strings.TrimSpace(addr)
			if trimmed == "" || strings.Contains(trimmed, "$") {
				return
			}
			key := listenerID + "|" + strings.ToLower(trimmed)
			if existing, ok := hc.targets[key]; ok {
				existing.role = role
				existing.weight = weight
				existing.mode = mode
				existing.interval = interval
				existing.timeout = timeout
				existing.unhealthyThreshold = unThresh
				existing.healthyThreshold = hThresh
				existing.outbounds = l.EffectiveOutbounds()
				existing.outboundStrategy = string(l.OutboundStrategy)
				existing.resolveSRV = l.ResolveSRV || l.HypixelOptimization
				existing.dnsTTL = time.Duration(l.DNSTTL)
				existing.enabled = enabled
				next[key] = existing
				return
			}
			next[key] = &healthTarget{
				key:                key,
				listenerID:         listenerID,
				backend:            trimmed,
				role:               role,
				weight:             weight,
				mode:               mode,
				interval:           interval,
				timeout:            timeout,
				unhealthyThreshold: unThresh,
				healthyThreshold:   hThresh,
				outbounds:          l.EffectiveOutbounds(),
				outboundStrategy:   string(l.OutboundStrategy),
				resolveSRV:         l.ResolveSRV || l.HypixelOptimization,
				dnsTTL:             time.Duration(l.DNSTTL),
				enabled:            enabled,
				healthy:            true,
				status:             "unknown",
			}
		}

		for i, b := range l.Backend {
			w := 1
			if i < len(l.Weights) && l.Weights[i] > 0 {
				w = l.Weights[i]
			}
			addTarget(b, "primary", w)
		}
		for _, b := range l.BackupBackends {
			addTarget(b, "backup", 1)
		}
	}

	hc.targets = next
	hc.rebuildByAddrLocked()
}

func (hc *HealthChecker) rebuildByAddrLocked() {
	byAddr := make(map[string]bool, len(hc.targets))
	for _, t := range hc.targets {
		if !t.enabled {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(t.backend))
		if cur, exists := byAddr[k]; !exists || t.healthy {
			byAddr[k] = cur || t.healthy
		}
	}
	hc.byAddr = byAddr
}

// Start begins periodic health probing in a background goroutine.
func (hc *HealthChecker) Start(ctx context.Context) {
	hc.mu.Lock()
	if hc.cancel != nil {
		hc.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	hc.cancel = cancel
	hc.mu.Unlock()

	hc.wg.Add(1)
	go func() {
		defer hc.wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				hc.probeDue(runCtx)
			}
		}
	}()
}

// Stop halts background health probing.
func (hc *HealthChecker) Stop() {
	hc.mu.Lock()
	cancel := hc.cancel
	hc.cancel = nil
	hc.mu.Unlock()
	if cancel != nil {
		cancel()
		hc.wg.Wait()
	}
}

// ProbeAllNow probes every enabled target immediately (useful for startup and unit tests).
func (hc *HealthChecker) ProbeAllNow(ctx context.Context) {
	hc.mu.RLock()
	due := make([]*healthTarget, 0, len(hc.targets))
	for _, t := range hc.targets {
		if t.enabled {
			due = append(due, t)
		}
	}
	hc.mu.RUnlock()

	var wg sync.WaitGroup
	for _, t := range due {
		wg.Add(1)
		go func(target *healthTarget) {
			defer wg.Done()
			hc.probeTarget(ctx, target)
		}(t)
	}
	wg.Wait()
}

func (hc *HealthChecker) probeDue(ctx context.Context) {
	now := time.Now()
	hc.mu.Lock()
	due := make([]*healthTarget, 0)
	for _, t := range hc.targets {
		if !t.enabled || t.inFlight {
			continue
		}
		if t.lastCheckedAt.IsZero() || now.Sub(t.lastCheckedAt) >= t.interval {
			t.inFlight = true
			due = append(due, t)
		}
	}
	hc.mu.Unlock()

	for _, t := range due {
		hc.wg.Add(1)
		go func(target *healthTarget) {
			defer hc.wg.Done()
			defer func() {
				hc.mu.Lock()
				target.inFlight = false
				hc.mu.Unlock()
			}()
			hc.probeTarget(ctx, target)
		}(t)
	}
}

func (hc *HealthChecker) probeTarget(ctx context.Context, t *healthTarget) {
	hc.mu.RLock()
	backend := t.backend
	mode := t.mode
	timeout := t.timeout
	outbounds := append([]string(nil), t.outbounds...)
	strategy := t.outboundStrategy
	resolveSRV := t.resolveSRV
	dnsTTL := t.dnsTTL
	hc.mu.RUnlock()

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialAddr, targetHost, targetPort := lite.DefaultDNSCache().ResolveBackend(probeCtx, backend, resolveSRV, dnsTTL)

	t0 := time.Now()
	var (
		conn net.Conn
		err  error
	)
	if hc.outbounds != nil && len(outbounds) > 0 {
		conn, _, _, err = hc.outbounds.DialCandidates(probeCtx, outbounds, strategy, dialAddr, timeout)
	} else {
		var d net.Dialer
		conn, err = d.DialContext(probeCtx, "tcp", dialAddr)
	}
	latencyMs := round1(float64(time.Since(t0).Microseconds()) / 1000.0)

	if err == nil {
		if mode == config.HealthCheckModeSLP {
			_, slpMs, slpErr := probeMinecraftSLP(conn, targetHost, targetPort)
			if slpErr != nil {
				err = slpErr
			} else {
				latencyMs = round1(slpMs)
			}
		}
		_ = conn.Close()
	}

	now := time.Now()
	hc.mu.Lock()
	defer hc.mu.Unlock()

	t.lastCheckedAt = now
	if err != nil {
		t.consecutiveFailures++
		t.consecutiveSuccesses = 0
		t.lastError = err.Error()
		t.latencyMs = nil
		if t.consecutiveFailures >= t.unhealthyThreshold {
			t.healthy = false
			t.status = "offline"
		} else {
			t.status = "degraded"
		}
	} else {
		t.consecutiveSuccesses++
		t.consecutiveFailures = 0
		t.lastError = ""
		lat := latencyMs
		t.latencyMs = &lat
		if !t.healthy {
			if t.consecutiveSuccesses >= t.healthyThreshold {
				t.healthy = true
				t.status = "online"
			} else {
				t.status = "degraded"
			}
		} else {
			if lat > 200 {
				t.status = "degraded"
			} else {
				t.status = "online"
			}
		}
	}
	hc.rebuildByAddrLocked()
}

// IsHealthy reports whether backend is considered healthy.
// Unmonitored backends return true so passive routes are unaffected.
func (hc *HealthChecker) IsHealthy(backend string) bool {
	if hc == nil {
		return true
	}
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	k := strings.ToLower(strings.TrimSpace(backend))
	if healthy, exists := hc.byAddr[k]; exists {
		return healthy
	}
	// Also try normalized host:port
	if h, p, err := net.SplitHostPort(k); err == nil {
		if healthy, exists := hc.byAddr[net.JoinHostPort(h, p)]; exists {
			return healthy
		}
	} else {
		if healthy, exists := hc.byAddr[net.JoinHostPort(k, strconv.Itoa(25565))]; exists {
			return healthy
		}
	}
	return true
}

// Snapshot returns the current health status of all configured listener backends.
func (hc *HealthChecker) Snapshot() ExtraBackendsHealthResponse {
	hc.mu.RLock()
	defer hc.mu.RUnlock()

	items := make([]ExtraBackendHealthItem, 0, len(hc.targets))
	for _, t := range hc.targets {
		lastChecked := ""
		if !t.lastCheckedAt.IsZero() {
			lastChecked = t.lastCheckedAt.UTC().Format(time.RFC3339)
		}
		items = append(items, ExtraBackendHealthItem{
			ListenerID:           t.listenerID,
			Backend:              t.backend,
			Role:                 t.role,
			Weight:               t.weight,
			Healthy:              t.healthy,
			Status:               t.status,
			Mode:                 string(t.mode),
			LatencyMs:            t.latencyMs,
			ConsecutiveFailures:  t.consecutiveFailures,
			ConsecutiveSuccesses: t.consecutiveSuccesses,
			LastCheckedAt:        lastChecked,
			LastError:            t.lastError,
		})
	}
	slices.SortFunc(items, func(a, b ExtraBackendHealthItem) int {
		if a.ListenerID != b.ListenerID {
			return strings.Compare(a.ListenerID, b.ListenerID)
		}
		if a.Role != b.Role {
			if a.Role == "primary" {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Backend, b.Backend)
	})

	return ExtraBackendsHealthResponse{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Backends:  items,
	}
}
