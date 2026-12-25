package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/edition/java/lite"
	liteconfig "go.minekube.com/gate/pkg/edition/java/lite/config"
	connectiontelemetry "go.minekube.com/gate/pkg/telemetry/connection"
	"go.minekube.com/gate/pkg/util/errs"
	"go.minekube.com/gate/pkg/version"
)

// DrainStateResponse is served by GET/POST /extra/v1/draining.
type DrainStateResponse struct {
	Draining          bool    `json:"draining"`
	StartedAt         *string `json:"startedAt"`
	TimeoutSeconds    int     `json:"timeoutSeconds"`
	ActiveConnections int64   `json:"activeConnections"`
	Reason            string  `json:"reason,omitempty"`
}

// DrainUpdateRequest is accepted by POST /extra/v1/draining.
type DrainUpdateRequest struct {
	Draining       bool   `json:"draining"`
	TimeoutSeconds int    `json:"timeoutSeconds,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

type listenerRouteTable struct {
	routes     []liteconfig.Route
	lines      []config.ListenerConfig
	generation uint64
	hash       string
}

type managedListener struct {
	addr              string
	sharedWithPrimary bool
	ln                net.Listener
	cancel            context.CancelFunc
	done              chan struct{}
	table             atomic.Pointer[listenerRouteTable]
	activeConns       atomic.Int64
	lastErr           atomic.Pointer[string]
}

// ListenerManager manages multiple independent TCP proxy listeners, single-port
// multi-domain VirtualHost routing, outbounds, active backend health checks,
// live network insights, connection draining, maintenance mode, and security guard.
type ListenerManager struct {
	proxy *Proxy

	mu          sync.Mutex
	ctx         context.Context
	started     bool
	primaryAddr string
	initial     []config.ListenerConfig
	extraCfg    config.ExtraConfig
	listeners   map[string]*managedListener
	generation  atomic.Uint64
	lastReload  config.ListenerReloadDiff

	primaryTable atomic.Pointer[listenerRouteTable]

	outbounds     *lite.OutboundManager
	insights      *InsightsTracker
	healthChecker *HealthChecker
	securityGuard *SecurityGuard

	drainMu      sync.RWMutex
	draining     bool
	drainStart   *time.Time
	drainTimeout time.Duration
	drainReason  string
}

// NewListenerManager creates a ListenerManager bound to p.
func NewListenerManager(p *Proxy) *ListenerManager {
	om := lite.NewOutboundManager(nil)
	hc := NewHealthChecker(om)
	it := NewInsightsTracker()
	sg := NewSecurityGuard(nil)

	lm := &ListenerManager{
		proxy:         p,
		listeners:     make(map[string]*managedListener),
		outbounds:     om,
		insights:      it,
		healthChecker: hc,
		securityGuard: sg,
		drainTimeout:  30 * time.Second,
	}

	it.SetStatusProvider(func() (draining bool, maintenance bool, secBlocked int64, anomalies int64) {
		draining = lm.IsDraining()
		maintenance = lm.IsMaintenanceActive()
		if lm.securityGuard != nil {
			secBlocked, anomalies = lm.securityGuard.Stats()
		}
		return draining, maintenance, secBlocked, anomalies
	})

	lm.wireLiteHooks()
	return lm
}

func (lm *ListenerManager) wireLiteHooks() {
	if lm.proxy == nil || lm.proxy.Lite() == nil || lm.proxy.Lite().StrategyManager() == nil {
		return
	}
	lm.proxy.Lite().StrategyManager().SetForwardHooks(lite.ForwardHooks{
		Outbounds:         lm.outbounds,
		IsBackendHealthy:  lm.healthChecker.IsHealthy,
		Insights:          lm.insights,
		GlobalMaintenance: lm.globalLiteMaintenance,
		IsDraining:        lm.IsDraining,
	})
}

func (lm *ListenerManager) globalLiteMaintenance() *liteconfig.MaintenanceConfig {
	lm.mu.Lock()
	m := lm.extraCfg.Maintenance
	lm.mu.Unlock()
	if m == nil || !m.Enabled {
		return nil
	}
	return &liteconfig.MaintenanceConfig{
		Enabled:           m.Enabled,
		MOTD:              m.MOTD,
		VersionName:       m.VersionName,
		Favicon:           m.Favicon,
		DisconnectMessage: m.DisconnectMessage,
	}
}

// OutboundManager returns the managed outbound dialer registry.
func (lm *ListenerManager) OutboundManager() *lite.OutboundManager {
	return lm.outbounds
}

// HealthChecker returns the active backend health checker.
func (lm *ListenerManager) HealthChecker() *HealthChecker {
	return lm.healthChecker
}

// InsightsTracker returns the real-time connection insights tracker.
func (lm *ListenerManager) InsightsTracker() *InsightsTracker {
	return lm.insights
}

// SecurityGuard returns the Gate Extra security guard.
func (lm *ListenerManager) SecurityGuard() *SecurityGuard {
	return lm.securityGuard
}

// SecurityEvents returns the current security event summary and recent events.
func (lm *ListenerManager) SecurityEvents() SecurityEventsResponse {
	if lm.securityGuard == nil {
		return SecurityEventsResponse{
			Timestamp:      time.Now().UTC().Format(time.RFC3339),
			ActiveTempBans: []ActiveTempBan{},
			Events:         []SecurityEventEntry{},
		}
	}
	return lm.securityGuard.Events()
}

// APIAuthConfig returns the current Extra API Bearer auth configuration.
func (lm *ListenerManager) APIAuthConfig() config.APIAuthConfig {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	if lm.extraCfg.APIAuth == nil {
		return config.APIAuthConfig{}
	}
	return *lm.extraCfg.APIAuth
}

// InsightsOverview returns real-time overview metrics for GET /extra/v1/insights/overview.
func (lm *ListenerManager) InsightsOverview() InsightsOverviewResponse {
	if lm.insights == nil {
		return InsightsOverviewResponse{
			Timestamp:         time.Now().UTC().Format(time.RFC3339),
			DisconnectReasons: map[string]int64{},
		}
	}
	return lm.insights.Overview()
}

// InsightsConnections returns active connection telemetry for GET /extra/v1/insights/connections.
func (lm *ListenerManager) InsightsConnections() InsightsConnectionsResponse {
	if lm.insights == nil {
		return InsightsConnectionsResponse{
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			Connections: []ActiveConnectionInsight{},
		}
	}
	return lm.insights.Connections()
}

// InsightsHistory returns ring-buffer history for GET /extra/v1/insights/history?range=...
func (lm *ListenerManager) InsightsHistory(rangeStr string) InsightsHistoryResponse {
	if lm.insights == nil {
		return InsightsHistoryResponse{
			Range:           rangeStr,
			IntervalSeconds: 5,
			Points:          []InsightsHistoryPoint{},
		}
	}
	return lm.insights.History(rangeStr)
}

// BackendsHealth returns active health check results for GET /extra/v1/health/backends.
func (lm *ListenerManager) BackendsHealth() ExtraBackendsHealthResponse {
	if lm.healthChecker == nil {
		return ExtraBackendsHealthResponse{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Backends:  []ExtraBackendHealthItem{},
		}
	}
	return lm.healthChecker.Snapshot()
}

// IsDraining reports whether connection draining is currently active.
func (lm *ListenerManager) IsDraining() bool {
	lm.drainMu.RLock()
	defer lm.drainMu.RUnlock()
	return lm.draining
}

// IsMaintenanceActive reports whether global maintenance mode is enabled.
func (lm *ListenerManager) IsMaintenanceActive() bool {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	return lm.extraCfg.Maintenance != nil && lm.extraCfg.Maintenance.Enabled
}

// DrainingState returns the current connection draining state.
func (lm *ListenerManager) DrainingState() DrainStateResponse {
	lm.drainMu.RLock()
	draining := lm.draining
	started := lm.drainStart
	timeoutSec := int(lm.drainTimeout.Seconds())
	reason := lm.drainReason
	lm.drainMu.RUnlock()

	var startedStr *string
	if started != nil {
		s := started.UTC().Format(time.RFC3339)
		startedStr = &s
	}
	return DrainStateResponse{
		Draining:          draining,
		StartedAt:         startedStr,
		TimeoutSeconds:    timeoutSec,
		ActiveConnections: lm.ActiveConnections(),
		Reason:            reason,
	}
}

// SetDraining enables or disables connection draining.
// When draining is enabled, new connections are rejected while existing connections
// continue until they disconnect naturally or the timeout elapses.
func (lm *ListenerManager) SetDraining(req DrainUpdateRequest) DrainStateResponse {
	lm.drainMu.Lock()
	lm.draining = req.Draining
	if req.TimeoutSeconds > 0 {
		lm.drainTimeout = time.Duration(req.TimeoutSeconds) * time.Second
	} else if lm.drainTimeout <= 0 {
		lm.drainTimeout = 30 * time.Second
	}
	if req.Draining {
		now := time.Now()
		lm.drainStart = &now
		lm.drainReason = strings.TrimSpace(req.Reason)
	} else {
		lm.drainStart = nil
		lm.drainReason = ""
	}
	lm.drainMu.Unlock()
	return lm.DrainingState()
}

// SetInitial stores the initial configured listeners prior to Start.
func (lm *ListenerManager) SetInitial(listeners []config.ListenerConfig) {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	cloned, _ := config.CloneListeners(listeners)
	lm.initial = cloned
	lm.extraCfg.Listeners = cloned
}

// SetInitialConfig stores the full initial ExtraConfig prior to Start.
func (lm *ListenerManager) SetInitialConfig(cfg config.ExtraConfig) {
	cloned, err := cfg.Clone()
	if err != nil {
		cloned = cfg
	}
	lm.mu.Lock()
	lm.extraCfg = cloned
	lm.initial = cloned.Listeners
	lm.mu.Unlock()

	lm.applyNonListenerSubsystems(cloned)
}

func (lm *ListenerManager) applyNonListenerSubsystems(cfg config.ExtraConfig) {
	if lm.outbounds != nil {
		specs := make([]lite.OutboundSpec, 0, len(cfg.Outbounds))
		for _, ob := range cfg.Outbounds {
			specs = append(specs, lite.OutboundSpec{
				Name:          ob.Name,
				Type:          string(ob.Type),
				Address:       ob.Address,
				Username:      ob.Username,
				Password:      ob.Password,
				BindAddress:   ob.BindAddress,
				BindInterface: ob.BindInterface,
				IPFamily:      string(ob.IPFamily),
				DialTimeout:   time.Duration(ob.DialTimeout),
				Priority:      ob.Priority,
			})
		}
		lm.outbounds.Update(specs)
	}
	if lm.healthChecker != nil {
		lm.healthChecker.UpdateConfig(cfg.HealthCheck, cfg.Listeners)
	}
	if lm.securityGuard != nil {
		lm.securityGuard.UpdateConfig(cfg.Security)
	}
	lm.drainMu.Lock()
	lm.drainTimeout = cfg.EffectiveDrainTimeout()
	lm.drainMu.Unlock()
}

// ApplyExtraConfig atomically reconciles all extra.* sections (listeners, outbounds,
// healthCheck, maintenance, drainTimeout, security, apiAuth). If listener reconciliation
// fails (e.g. port bind conflict), no subsystem state is mutated.
func (lm *ListenerManager) ApplyExtraConfig(cfg config.ExtraConfig) (config.ListenerReloadDiff, error) {
	cloned, err := cfg.Clone()
	if err != nil {
		return config.ListenerReloadDiff{}, err
	}

	diff, err := lm.Reconcile(cloned.Listeners)
	if err != nil {
		return config.ListenerReloadDiff{}, err
	}

	lm.mu.Lock()
	lm.extraCfg = cloned
	lm.mu.Unlock()

	lm.applyNonListenerSubsystems(cloned)
	lm.wireLiteHooks()
	return diff, nil
}

// Start binds all initial enabled extra listeners and starts their accept loops,
// insights sampling, and active health checks.
func (lm *ListenerManager) Start(ctx context.Context, primaryBind string) error {
	lm.mu.Lock()
	if lm.started {
		lm.mu.Unlock()
		return nil
	}
	normPrimary, _, _, err := config.NormalizeListenAddr(primaryBind)
	if err == nil {
		lm.primaryAddr = normPrimary
	} else {
		lm.primaryAddr = strings.TrimSpace(primaryBind)
	}
	lm.ctx = ctx
	lm.started = true
	initial := lm.initial
	extraCfg := lm.extraCfg
	lm.mu.Unlock()

	lm.wireLiteHooks()
	lm.applyNonListenerSubsystems(extraCfg)

	if lm.insights != nil {
		lm.insights.Start(ctx)
	}
	if lm.healthChecker != nil {
		lm.healthChecker.Start(ctx)
	}

	if len(initial) == 0 {
		return nil
	}
	if _, err = lm.Reconcile(initial); err != nil {
		lm.Stop()
		return err
	}
	return nil
}

// Stop stops all dedicated extra listeners, health checker, and insights tracker.
func (lm *ListenerManager) Stop() {
	if lm.healthChecker != nil {
		lm.healthChecker.Stop()
	}
	if lm.insights != nil {
		lm.insights.Stop()
	}

	lm.mu.Lock()
	toStop := make([]*managedListener, 0, len(lm.listeners))
	for addr, ml := range lm.listeners {
		if !ml.sharedWithPrimary {
			toStop = append(toStop, ml)
		}
		delete(lm.listeners, addr)
	}
	lm.primaryTable.Store(nil)
	lm.started = false
	lm.mu.Unlock()

	for _, ml := range toStop {
		if ml.cancel != nil {
			ml.cancel()
		}
		if ml.ln != nil {
			_ = ml.ln.Close()
		}
	}
	for _, ml := range toStop {
		if ml.done != nil {
			<-ml.done
		}
	}
}

// PrimaryTable returns the active extra-listener route table sharing the primary
// proxy bind address, or nil when no enabled extra line targets the primary bind.
func (lm *ListenerManager) PrimaryTable() *listenerRouteTable {
	return lm.primaryTable.Load()
}

// ActiveConnections returns the total active connections across all dedicated
// extra listener sockets.
func (lm *ListenerManager) ActiveConnections() int64 {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	var total int64
	for _, ml := range lm.listeners {
		total += ml.activeConns.Load()
	}
	return total
}

// Reconcile incrementally reconciles the running TCP listeners against desiredListeners.
//
// Guarantees:
//   - New non-primary listen addresses are pre-bound BEFORE any existing listener is modified.
//     If any new bind fails (e.g. port already occupied by another OS process), all newly bound
//     sockets in this batch are closed and an error is returned with zero impact on running listeners.
//   - Existing listeners whose route table changed receive an atomic in-place pointer swap
//     without closing or rebinding their TCP socket and without interrupting active connections.
//   - Only listeners whose listen address was removed or has zero remaining enabled lines are stopped.
//   - Unaffected listeners are completely untouched.
func (lm *ListenerManager) Reconcile(desiredListeners []config.ListenerConfig) (config.ListenerReloadDiff, error) {
	desiredTables, err := buildDesiredRouteTables(desiredListeners)
	if err != nil {
		return config.ListenerReloadDiff{}, err
	}

	lm.mu.Lock()
	defer lm.mu.Unlock()

	if !lm.started {
		cloned, _ := config.CloneListeners(desiredListeners)
		lm.initial = cloned
		lm.extraCfg.Listeners = cloned
		return config.ListenerReloadDiff{}, nil
	}

	var (
		toAdd     []string
		toUpdate  []string
		toRemove  []string
		unchanged []string
		diff      = config.ListenerReloadDiff{
			Started:    []string{},
			Stopped:    []string{},
			Updated:    []string{},
			Affected:   []string{},
			Unaffected: []string{},
		}
	)

	for addr, desired := range desiredTables {
		existing, exists := lm.listeners[addr]
		if !exists {
			toAdd = append(toAdd, addr)
			continue
		}
		cur := existing.table.Load()
		if cur == nil || cur.hash != desired.hash {
			toUpdate = append(toUpdate, addr)
		} else {
			unchanged = append(unchanged, addr)
		}
	}
	for addr := range lm.listeners {
		if _, keep := desiredTables[addr]; !keep {
			toRemove = append(toRemove, addr)
		}
	}

	slices.Sort(toAdd)
	slices.Sort(toUpdate)
	slices.Sort(toRemove)
	slices.Sort(unchanged)

	// Phase 1: pre-bind every newly requested non-primary TCP socket before mutating state.
	lc := net.ListenConfig{
		KeepAlive: 30 * time.Second,
	}
	boundSockets := make(map[string]net.Listener, len(toAdd))
	for _, addr := range toAdd {
		if addr == lm.primaryAddr {
			continue
		}
		ln, bindErr := lc.Listen(lm.ctx, "tcp", addr)
		if bindErr != nil {
			for _, opened := range boundSockets {
				_ = opened.Close()
			}
			return config.ListenerReloadDiff{}, fmt.Errorf("failed to bind extra listener %s: %w", addr, bindErr)
		}
		boundSockets[addr] = ln
	}

	// Phase 2: commit additions.
	routesChanged := false
	for _, addr := range toAdd {
		table := desiredTables[addr]
		table.generation = lm.generation.Add(1)
		routesChanged = true

		if addr == lm.primaryAddr {
			ml := &managedListener{
				addr:              addr,
				sharedWithPrimary: true,
			}
			ml.table.Store(table)
			lm.listeners[addr] = ml
			lm.primaryTable.Store(table)
			diff.Updated = append(diff.Updated, addr)
			diff.Affected = append(diff.Affected, addr)
			lm.proxy.log.Info("attached extra multi-domain routes to primary listener",
				"addr", addr, "routes", len(table.routes))
			continue
		}

		ln := boundSockets[addr]
		mlCtx, cancel := context.WithCancel(lm.ctx)
		ml := &managedListener{
			addr:   addr,
			ln:     ln,
			cancel: cancel,
			done:   make(chan struct{}),
		}
		ml.table.Store(table)
		lm.listeners[addr] = ml
		go lm.serveListener(mlCtx, ml)

		diff.Started = append(diff.Started, addr)
		diff.Affected = append(diff.Affected, addr)
	}

	// Phase 3: atomic in-place route table updates (no socket restart).
	for _, addr := range toUpdate {
		ml := lm.listeners[addr]
		table := desiredTables[addr]
		table.generation = lm.generation.Add(1)
		ml.table.Store(table)
		if ml.sharedWithPrimary {
			lm.primaryTable.Store(table)
		}
		routesChanged = true
		diff.Updated = append(diff.Updated, addr)
		diff.Affected = append(diff.Affected, addr)
		lm.proxy.log.Info("hot-reloaded extra listener route table in-place",
			"addr", addr, "routes", len(table.routes), "generation", table.generation)
	}

	// Phase 4: stop only removed/disabled listeners.
	stoppedListeners := make([]*managedListener, 0, len(toRemove))
	for _, addr := range toRemove {
		ml := lm.listeners[addr]
		delete(lm.listeners, addr)
		routesChanged = true
		if ml.sharedWithPrimary {
			lm.primaryTable.Store(nil)
			diff.Updated = append(diff.Updated, addr)
			diff.Affected = append(diff.Affected, addr)
			lm.proxy.log.Info("detached extra routes from primary listener", "addr", addr)
			continue
		}
		if ml.cancel != nil {
			ml.cancel()
		}
		if ml.ln != nil {
			_ = ml.ln.Close()
		}
		stoppedListeners = append(stoppedListeners, ml)
		diff.Stopped = append(diff.Stopped, addr)
		diff.Affected = append(diff.Affected, addr)
	}

	diff.Unaffected = append(diff.Unaffected, unchanged...)
	slices.Sort(diff.Affected)
	slices.Sort(diff.Unaffected)

	lm.lastReload = diff
	if routesChanged {
		lite.ResetPingCache()
	}

	// Wait for stopped listener accept loops to finish so freed TCP ports can be rebound immediately.
	for _, ml := range stoppedListeners {
		if ml.done != nil {
			<-ml.done
		}
	}

	return diff, nil
}

func tableWantsProxyProtocolReceive(table *listenerRouteTable) bool {
	if table == nil {
		return false
	}
	for i := range table.routes {
		if table.routes[i].ShouldReceiveProxyProtocol() {
			return true
		}
	}
	return false
}

func (lm *ListenerManager) serveListener(ctx context.Context, ml *managedListener) {
	defer close(ml.done)
	defer func() { _ = ml.ln.Close() }()

	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = ml.ln.Close()
		case <-doneWatch:
		}
	}()

	lm.proxy.log.Info("extra listener listening for connections", "addr", ml.addr)
	defer lm.proxy.log.Info("extra listener stopped listening", "addr", ml.addr)

	for {
		conn, err := ml.ln.Accept()
		if err != nil {
			var opErr *net.OpError
			if errors.As(err, &opErr) && errs.IsConnClosedErr(opErr.Err) {
				return
			}
			if ctx.Err() != nil {
				return
			}
			errStr := err.Error()
			ml.lastErr.Store(&errStr)
			lm.proxy.log.Error(err, "extra listener accept error", "addr", ml.addr)
			return
		}

		if lm.IsDraining() {
			_ = conn.Close()
			if lm.insights != nil {
				lm.insights.RecordDisconnectReason("draining_rejected")
			}
			continue
		}

		// Security guard enforcement (CIDR allow/deny, max conns per IP, rate limit, temp-ban)
		var releaseSec func()
		if lm.securityGuard != nil {
			remoteAddr := ""
			if conn.RemoteAddr() != nil {
				remoteAddr = conn.RemoteAddr().String()
			}
			rel, secErr := lm.securityGuard.AcquireConnection(remoteAddr, ml.addr)
			if secErr != nil {
				_ = conn.Close()
				if lm.insights != nil {
					lm.insights.RecordDisconnectReason("security_blocked")
				}
				continue
			}
			releaseSec = rel
			if hsTimeout := lm.securityGuard.HandshakeTimeout(); hsTimeout > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(hsTimeout))
			}
		}

		if lm.proxy.config().ProxyProtocol || tableWantsProxyProtocolReceive(ml.table.Load()) {
			wire := connectiontelemetry.Wrap(conn)
			conn = telemetryWireConn{Conn: lm.proxy.proxyProtocol.Load().wrapConn(wire), wire: wire}
		}

		ml.activeConns.Add(1)
		go func(c net.Conn, release func()) {
			defer ml.activeConns.Add(-1)
			if release != nil {
				defer release()
			}
			lm.proxy.handleConnWithListener(context.Background(), c, ml)
		}(conn, releaseSec)
	}
}

// Snapshot returns a JSON-serializable runtime summary of all managed listeners.
func (lm *ListenerManager) Snapshot() config.ExtraListenersSnapshot {
	lm.mu.Lock()
	defer lm.mu.Unlock()

	addrs := make([]string, 0, len(lm.listeners))
	for addr := range lm.listeners {
		addrs = append(addrs, addr)
	}
	slices.Sort(addrs)

	statuses := make([]config.ListenerRuntimeStatus, 0, len(addrs))
	for _, addr := range addrs {
		ml := lm.listeners[addr]
		table := ml.table.Load()
		var (
			gen        uint64
			routeCount int
			lines      []config.ListenerLineStatus
		)
		if table != nil {
			gen = table.generation
			routeCount = len(table.routes)
			lines = make([]config.ListenerLineStatus, 0, len(table.lines))
			for _, l := range table.lines {
				lines = append(lines, config.ListenerLineStatus{
					ID:                  l.ID,
					Name:                l.Name,
					Enabled:             l.Enabled,
					Hosts:               l.EffectiveHosts(),
					Backend:             l.Backend.Copy(),
					HypixelOptimization: l.HypixelOptimization,
				})
			}
		}
		var errStr string
		if p := ml.lastErr.Load(); p != nil {
			errStr = *p
		}
		statuses = append(statuses, config.ListenerRuntimeStatus{
			Listen:            addr,
			SharedWithPrimary: ml.sharedWithPrimary,
			Active:            errStr == "",
			ActiveConnections: ml.activeConns.Load(),
			Generation:        gen,
			RouteCount:        routeCount,
			Error:             errStr,
			Lines:             lines,
		})
	}

	ingress, egress := lite.TrafficCounters()
	return config.ExtraListenersSnapshot{
		Engine:             "gate_extra",
		Version:            version.String(),
		HotReloadSupported: true,
		PrimaryBind:        lm.primaryAddr,
		Listeners:          statuses,
		LastReload:         lm.lastReload,
		TotalIngressBytes:  ingress,
		TotalEgressBytes:   egress,
	}
}

// buildDesiredRouteTables groups enabled ListenerConfigs by normalized listen address
// and produces specificity-sorted Lite routes for each listener socket.
func buildDesiredRouteTables(listeners []config.ListenerConfig) (map[string]*listenerRouteTable, error) {
	grouped := make(map[string][]config.ListenerConfig)
	for _, l := range listeners {
		if !l.Enabled {
			continue
		}
		normAddr, _, _, err := config.NormalizeListenAddr(l.Listen)
		if err != nil {
			return nil, err
		}
		grouped[normAddr] = append(grouped[normAddr], l)
	}

	tables := make(map[string]*listenerRouteTable, len(grouped))
	for addr, lines := range grouped {
		clonedLines, err := config.CloneListeners(lines)
		if err != nil {
			return nil, err
		}
		routes := buildSortedLiteRoutes(clonedLines)
		hash, err := hashRoutes(routes)
		if err != nil {
			return nil, err
		}
		tables[addr] = &listenerRouteTable{
			routes: routes,
			lines:  clonedLines,
			hash:   hash,
		}
	}
	return tables, nil
}

type scoredRoute struct {
	route     liteconfig.Route
	tier      int // 0 = exact, 1 = partial wildcard, 2 = catch-all "*"
	staticLen int
	order     int
}

// buildSortedLiteRoutes expands each line's hosts into individual Lite routes
// and sorts them by specificity (exact match > partial wildcard > catch-all "*"),
// preserving original configuration order as a tie-breaker.
func buildSortedLiteRoutes(lines []config.ListenerConfig) []liteconfig.Route {
	scored := make([]scoredRoute, 0, len(lines))
	order := 0
	for i := range lines {
		base := lines[i].ToLiteRoute()
		for _, host := range base.Host {
			r := base
			r.Host = []string{host}
			tier, staticLen := hostSpecificity(host)
			scored = append(scored, scoredRoute{
				route:     r,
				tier:      tier,
				staticLen: staticLen,
				order:     order,
			})
			order++
		}
	}

	slices.SortStableFunc(scored, func(a, b scoredRoute) int {
		if a.tier != b.tier {
			return a.tier - b.tier
		}
		if a.staticLen != b.staticLen {
			return b.staticLen - a.staticLen // more static characters = higher specificity
		}
		return a.order - b.order
	})

	routes := make([]liteconfig.Route, len(scored))
	for i, sr := range scored {
		routes[i] = sr.route
	}
	return routes
}

func hostSpecificity(pattern string) (tier int, staticLen int) {
	p := strings.TrimSpace(pattern)
	if p == "*" {
		return 2, 0
	}
	hasWildcard := false
	for _, ch := range p {
		if ch == '*' || ch == '?' {
			hasWildcard = true
		} else {
			staticLen++
		}
	}
	if !hasWildcard {
		return 0, staticLen
	}
	return 1, staticLen
}

func hashRoutes(routes []liteconfig.Route) (string, error) {
	encoded, err := json.Marshal(routes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}
