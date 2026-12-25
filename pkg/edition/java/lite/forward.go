package lite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"github.com/jellydator/ttlcache/v3"
	"go.minekube.com/gate/pkg/edition/java/lite/config"
	"go.minekube.com/gate/pkg/edition/java/netmc"
	"go.minekube.com/gate/pkg/edition/java/proto/codec"
	"go.minekube.com/gate/pkg/edition/java/proto/packet"
	"go.minekube.com/gate/pkg/edition/java/proto/state"
	"go.minekube.com/gate/pkg/edition/java/proto/util"
	"go.minekube.com/gate/pkg/gate/proto"
	connectiontelemetry "go.minekube.com/gate/pkg/telemetry/connection"
	"go.minekube.com/gate/pkg/util/errs"
	"go.minekube.com/gate/pkg/util/netutil"
	"golang.org/x/sync/singleflight"
)

// TrackedConnectionHandle updates live telemetry for a single forwarded connection.
type TrackedConnectionHandle interface {
	SetBackend(backendAddr, outbound string, dialLatency time.Duration, backendConn net.Conn)
	AddTraffic(ingressDelta, egressDelta int64)
	Close(reason string)
}

// ConnectionInsightsRecorder records live per-connection network insights.
type ConnectionInsightsRecorder interface {
	TrackConnection(listenerID, listenAddr, clientAddr, virtualHost string, protocol int, clientConn net.Conn) TrackedConnectionHandle
}

// IsConnectionRefused returns true if err indicates a connection refused error.
// These errors are common when backends are down and should use debug logging.
func IsConnectionRefused(err error) bool {
	return err != nil && (errors.Is(err, syscall.ECONNREFUSED) ||
		strings.Contains(strings.ToLower(err.Error()), "connection refused"))
}

// Forward forwards a client connection to a matching backend route.
func Forward(
	dialTimeout time.Duration,
	routes []config.Route,
	log logr.Logger,
	client netmc.MinecraftConn,
	handshake *packet.Handshake,
	pc *proto.PacketContext,
	strategyManager *StrategyManager,
) {
	defer func() { _ = client.Close() }()
	observation, observed := connectiontelemetry.FromContext(client.Context())

	log, src, route, routeHost, nextBackend, err := findRoute(routes, log, client, handshake, strategyManager)
	if err != nil {
		if observed {
			observation.Observe(client.Context(), connectiontelemetry.BackendStage, connectiontelemetry.BackendFailed)
		}
		// A player connection that matches no route is silently dropped, so log it at
		// the default verbosity: it is always an operator-actionable misconfiguration,
		// unlike the status pings that findRoute marks as debug-only.
		log.Info("failed to find route", "error", err)
		return
	}

	hooks := strategyManager.ForwardHooks()

	// Check global or per-route maintenance mode before dialing any backend.
	var globalMaint *config.MaintenanceConfig
	if hooks.GlobalMaintenance != nil {
		globalMaint = hooks.GlobalMaintenance()
	}
	if EffectiveMaintenance(globalMaint, route.Maintenance) != nil {
		msg := MaintenanceDisconnectMessage(globalMaint, route.Maintenance)
		sendLoginDisconnect(src, msg)
		return
	}

	// Reject new login connections when draining is active.
	if hooks.IsDraining != nil && hooks.IsDraining() {
		sendLoginDisconnect(src, "Proxy is currently draining for maintenance. Please reconnect shortly.")
		return
	}

	var connHandle TrackedConnectionHandle
	disconnectReason := "normal_eof"
	if hooks.Insights != nil {
		listenAddr := ""
		if src.LocalAddr() != nil {
			listenAddr = src.LocalAddr().String()
		}
		clientAddr := ""
		if src.RemoteAddr() != nil {
			clientAddr = src.RemoteAddr().String()
		}
		connHandle = hooks.Insights.TrackConnection(routeHost, listenAddr, clientAddr, ClearVirtualHost(handshake.ServerAddress), handshake.ProtocolVersion, src)
		defer func() {
			connHandle.Close(disconnectReason)
		}()
	}

	// Find a backend to dial successfully.
	if observed {
		observation.Observe(client.Context(), connectiontelemetry.BackendStage, connectiontelemetry.OutcomeUnknown)
	}
	var chosenOutbound string
	var dialLatency time.Duration
	backendAddr, log, dst, err := tryBackends(nextBackend, func(log logr.Logger, backendAddr string) (logr.Logger, net.Conn, error) {
		conn, ob, dur, err := dialRouteWithOutbound(client.Context(), dialTimeout, src.RemoteAddr(), route, backendAddr, handshake, pc, false, hooks.Outbounds)
		if err == nil {
			chosenOutbound = ob
			dialLatency = dur
		}
		return log, conn, err
	})
	if err != nil {
		disconnectReason = "backend_dial_failed"
		if observed {
			observation.Observe(client.Context(), connectiontelemetry.BackendStage, connectiontelemetry.BackendFailed)
		}
		return
	}
	defer func() { _ = dst.Close() }()

	if connHandle != nil {
		connHandle.SetBackend(backendAddr, chosenOutbound, dialLatency, dst)
	}

	if err = emptyReadBuff(client, dst); err != nil {
		disconnectReason = "client_buffer_error"
		if observed {
			observation.Observe(client.Context(), connectiontelemetry.Closed, connectiontelemetry.Failed)
		}
		errs.V(log, err).Info("failed to empty client buffer", "error", err)
		return
	}

	// Track connection for all strategies (used by status API and least-connections strategy)
	decrementConnection := strategyManager.TrackConnection(routeHost, backendAddr)
	defer decrementConnection()

	log.Info("forwarding connection", "backendAddr", backendAddr, "outbound", chosenOutbound)
	if observed {
		observation.SetKind(connectiontelemetry.Gameplay)
		observation.Observe(client.Context(), connectiontelemetry.Play, connectiontelemetry.Success)
	}
	disconnectReason = pipeWithHandle(log, src, dst, connHandle)
}

func sendLoginDisconnect(dst net.Conn, reason string) {
	if dst == nil {
		return
	}
	jsonReason, err := json.Marshal(map[string]string{"text": reason})
	if err != nil {
		return
	}
	var payload bytes.Buffer
	_ = util.WriteVarInt(&payload, 0x00) // Login Disconnect packet ID
	_ = util.WriteVarInt(&payload, len(jsonReason))
	payload.Write(jsonReason)

	var lenBuf [5]byte
	n := encodeVarInt(lenBuf[:], payload.Len())
	bufs := net.Buffers{lenBuf[:n], payload.Bytes()}
	_, _ = bufs.WriteTo(dst)
}

// errAllBackendsFailed is returned when all backends failed to dial.
var errAllBackendsFailed = errors.New("all backends failed")

// tryBackends tries backends until one succeeds or all fail.
func tryBackends[T any](next nextBackendFunc, try func(log logr.Logger, backendAddr string) (logr.Logger, T, error)) (string, logr.Logger, T, error) {
	for {
		backendAddr, log, ok := next()
		if !ok {
			var zero T
			return backendAddr, log, zero, errAllBackendsFailed
		}

		log, t, err := try(log, backendAddr)
		if err != nil {
			errs.V(log, err).Info("failed to try backend", "error", err)
			continue
		}
		return backendAddr, log, t, nil
	}
}

func emptyReadBuff(src netmc.MinecraftConn, dst net.Conn) error {
	buf, ok := src.(interface{ ReadBuffered() ([]byte, error) })
	if ok {
		b, err := buf.ReadBuffered()
		if err != nil {
			return fmt.Errorf("failed to read buffered bytes: %w", err)
		}
		if len(b) != 0 {
			_, err = dst.Write(b)
			if err != nil {
				return fmt.Errorf("failed to write buffered bytes: %w", err)
			}
		}
	}
	return nil
}

// Traffic counters across all Lite / Gate Extra forwarded streams.
var (
	totalIngressBytes atomic.Int64 // client -> backend bytes
	totalEgressBytes  atomic.Int64 // backend -> client bytes
)

// TrafficCounters returns cumulative client->backend (ingress) and backend->client (egress) bytes.
func TrafficCounters() (ingress, egress int64) {
	return totalIngressBytes.Load(), totalEgressBytes.Load()
}

// Pooled 32 KiB buffers used by pipe() on non-Linux or non-direct-TCP transports
// to avoid allocating 64 KiB per connection. On Linux with direct *net.TCPConn
// pairs, io.Copy is called directly so Go's TCPConn.ReadFrom uses splice(2).
// Buffer-pooling & Linux splice dispatch pattern inspired by ZBProxy (Apache-2.0,
// https://github.com/layou233/ZBProxy).
var pipeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func isDirectTCPPair(to, from net.Conn) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, toTCP := to.(*net.TCPConn)
	_, fromTCP := from.(*net.TCPConn)
	return toTCP && fromTCP
}

func copyConnStream(to, from net.Conn) (int64, error) {
	if isDirectTCPPair(to, from) {
		return io.Copy(to, from)
	}
	bufPtr := pipeBufPool.Get().(*[]byte)
	defer pipeBufPool.Put(bufPtr)
	return io.CopyBuffer(to, from, *bufPtr)
}

// halfCloseDrainTimeout bounds how long pipeWithHandle waits for the second
// direction to finish after propagating a TCP half-close (FIN). A well-behaved
// peer finishes draining within milliseconds; a stuck or dropped peer that
// ignores FIN will be closed after this grace period so neither goroutines nor
// file descriptors leak.
var halfCloseDrainTimeout = 10 * time.Second

func pipe(log logr.Logger, src, dst net.Conn) {
	pipeWithHandle(log, src, dst, nil)
}

func pipeWithHandle(log logr.Logger, src, dst net.Conn, handle TrackedConnectionHandle) string {
	// disable deadlines
	var zero time.Time
	_ = src.SetDeadline(zero)
	_ = dst.SetDeadline(zero)

	type copyResult struct {
		direction string
		err       error
		bytes     int64
	}
	results := make(chan copyResult, 2)
	copyOne := func(direction string, to, from net.Conn, counter *atomic.Int64, isIngress bool) {
		n, err := copyConnStream(to, from)
		if n > 0 {
			if counter != nil {
				counter.Add(n)
			}
			if handle != nil {
				if isIngress {
					handle.AddTraffic(n, 0)
				} else {
					handle.AddTraffic(0, n)
				}
			}
		}
		if log.Enabled() {
			log.V(1).Info("done copying "+direction, "bytes", n, "error", err)
		}
		results <- copyResult{direction: direction, bytes: n, err: err}
	}
	go copyOne("client -> backend", dst, src, &totalIngressBytes, true)
	go copyOne("backend -> client", src, dst, &totalEgressBytes, false)

	first := <-results
	reason := "normal_eof"
	if first.err != nil {
		if first.direction == "client -> backend" {
			reason = "client_io_error"
		} else {
			reason = "backend_io_error"
		}
	} else if first.direction == "client -> backend" {
		reason = "client_closed"
	} else {
		reason = "backend_closed"
	}
	// EOF is a TCP half-close, not an instruction to discard bytes travelling in
	// the other direction. Propagate it with CloseWrite when supported, then
	// join both copy workers within a bounded grace window. An actual copy error
	// makes the tunnel unusable, so close both ends immediately to unblock its peer.
	var halfClosed bool
	if first.err == nil {
		if first.direction == "client -> backend" {
			halfClosed = closeWrite(dst)
		} else {
			halfClosed = closeWrite(src)
		}
		// net.Pipe and other non-TCP transports cannot half-close. Their only
		// safe completion policy is a full close so the peer copy can join.
		if !halfClosed {
			_ = src.Close()
			_ = dst.Close()
		}
	} else {
		_ = src.Close()
		_ = dst.Close()
	}
	var second copyResult
	if halfClosed && halfCloseDrainTimeout > 0 {
		timer := time.NewTimer(halfCloseDrainTimeout)
		select {
		case second = <-results:
			timer.Stop()
		case <-timer.C:
			_ = src.Close()
			_ = dst.Close()
			second = <-results
		}
	} else {
		second = <-results
	}
	if second.err != nil {
		_ = src.Close()
		_ = dst.Close()
	}
	// A successful half-close has now propagated in both directions. Closing
	// releases transports which do not implement CloseWrite and guarantees no
	// worker survives this function.
	_ = src.Close()
	_ = dst.Close()
	return reason
}

func closeWrite(conn net.Conn) bool {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite() == nil
	}
	return false
}

type nextBackendFunc func() (backendAddr string, log logr.Logger, ok bool)

// substituteBackendParams replaces $1, $2, etc. in the backend address template with captured groups.
// If a parameter index is out of range or missing, it leaves the parameter as-is (e.g., "$99" stays "$99").
func substituteBackendParams(template string, groups []string) string {
	if len(groups) == 0 {
		return template
	}

	result := template
	// Replace $1, $2, etc. with captured groups
	// We need to handle this carefully to avoid replacing $10 when we mean $1
	// Process from highest index to lowest to avoid partial replacements
	for i := len(groups); i >= 1; i-- {
		param := fmt.Sprintf("$%d", i)
		if i-1 < len(groups) {
			result = strings.ReplaceAll(result, param, groups[i-1])
		}
	}
	return result
}

func findRoute(
	routes []config.Route,
	log logr.Logger,
	client netmc.MinecraftConn,
	handshake *packet.Handshake,
	strategyManager *StrategyManager,
) (
	newLog logr.Logger,
	src net.Conn,
	route *config.Route,
	routeHost string,
	nextBackend nextBackendFunc,
	err error,
) {
	srcConn, ok := netmc.Assert[interface{ Conn() net.Conn }](client)
	if !ok {
		return log, src, nil, "", nil, errors.New("failed to assert connection as net.Conn")
	}
	src = srcConn.Conn()

	clearedHost := ClearVirtualHost(handshake.ServerAddress)
	log = log.WithName("lite").WithValues(
		"clientAddr", netutil.Host(src.RemoteAddr()),
		"virtualHost", clearedHost,
		"protocol", proto.Protocol(handshake.ProtocolVersion).String(),
	)

	host, route, groups := FindRouteWithGroups(clearedHost, routes...)
	if route == nil {
		// Status pings hit unknown hosts constantly, so they keep this out of the
		// default log via errs.V. Forward logs it unconditionally for players.
		return log, src, nil, "", nil, &errs.VerbosityError{
			Err:       fmt.Errorf("no route configured for host %s", clearedHost),
			Verbosity: 1,
		}
	}
	log = log.WithValues("route", host)

	if len(route.Backend) == 0 {
		return log, src, route, host, nil, errors.New("no backend configured for route")
	}

	// Build tiered candidate pools for HA failover:
	// 1. Healthy primary backends
	// 2. Healthy backup backends
	// 3. Unhealthy primary backends (last-resort fallback if health checks lag)
	// 4. Unhealthy backup backends
	primaries := route.Backend.Copy()
	for i := range primaries {
		primaries[i] = substituteBackendParams(primaries[i], groups)
	}
	backups := route.BackupBackends.Copy()
	for i := range backups {
		backups[i] = substituteBackendParams(backups[i], groups)
	}

	var healthyPrimary, unhealthyPrimary []string
	for _, b := range primaries {
		if strategyManager.IsBackendHealthy(b) {
			healthyPrimary = append(healthyPrimary, b)
		} else {
			unhealthyPrimary = append(unhealthyPrimary, b)
		}
	}
	var healthyBackup, unhealthyBackup []string
	for _, b := range backups {
		if strategyManager.IsBackendHealthy(b) {
			healthyBackup = append(healthyBackup, b)
		} else {
			unhealthyBackup = append(unhealthyBackup, b)
		}
	}

	tiers := [][]string{healthyPrimary, healthyBackup, unhealthyPrimary, unhealthyBackup}
	tierIdx := 0

	removeSelected := func(pool []string, backendAddr string) []string {
		for i, backend := range pool {
			normalizedBackend, err := netutil.Parse(backend, src.RemoteAddr().Network())
			if err != nil {
				if backend == backendAddr {
					return append(pool[:i], pool[i+1:]...)
				}
				continue
			}
			normalizedAddr := normalizedBackend.String()
			if _, port := netutil.HostPort(normalizedBackend); port == 0 {
				normalizedAddr = net.JoinHostPort(normalizedBackend.String(), "25565")
			}

			normalizedSelected, err := netutil.Parse(backendAddr, src.RemoteAddr().Network())
			if err != nil {
				continue
			}
			selectedAddr := normalizedSelected.String()
			if _, port := netutil.HostPort(normalizedSelected); port == 0 {
				selectedAddr = net.JoinHostPort(normalizedSelected.String(), "25565")
			}

			if normalizedAddr == selectedAddr {
				return append(pool[:i], pool[i+1:]...)
			}
		}
		if len(pool) > 0 {
			return pool[1:]
		}
		return pool
	}

	nextBackend = func() (string, logr.Logger, bool) {
		for tierIdx < len(tiers) && len(tiers[tierIdx]) == 0 {
			tierIdx++
		}
		if tierIdx >= len(tiers) {
			return "", log, false
		}

		// Always use strategy manager (it handles empty strategy as sequential default)
		backendAddr, newLog, ok := strategyManager.GetNextBackend(log, route, host, tiers[tierIdx])
		if !ok {
			return "", log, false
		}

		tiers[tierIdx] = removeSelected(tiers[tierIdx], backendAddr)
		return backendAddr, newLog.WithValues("backendAddr", backendAddr), true
	}

	return log, src, route, host, nextBackend, nil
}

// resolveBackendDialAddr resolves Minecraft _minecraft._tcp SRV records using
// the shared DNSCache when SRV resolution is enabled and backendAddr uses a domain name.
func resolveBackendDialAddr(ctx context.Context, backendAddr string, resolveSRV bool, dnsTTL time.Duration) (dialAddr string, targetHost string, targetPort int) {
	return defaultDNSCache.ResolveBackend(ctx, backendAddr, resolveSRV, dnsTTL)
}

func routeOutboundCandidates(route *config.Route) []string {
	if route == nil {
		return nil
	}
	if len(route.Outbounds) > 0 {
		out := make([]string, 0, len(route.Outbounds))
		for _, name := range route.Outbounds {
			if trimmed := strings.TrimSpace(name); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if trimmed := strings.TrimSpace(route.Outbound); trimmed != "" {
		return []string{trimmed}
	}
	return nil
}

func dialRoute(
	ctx context.Context,
	dialTimeout time.Duration,
	srcAddr net.Addr,
	route *config.Route,
	backendAddr string,
	handshake *packet.Handshake,
	handshakeCtx *proto.PacketContext,
	forceUpdatePacketContext bool,
) (dst net.Conn, err error) {
	dst, _, _, err = dialRouteWithOutbound(ctx, dialTimeout, srcAddr, route, backendAddr, handshake, handshakeCtx, forceUpdatePacketContext, nil)
	return dst, err
}

func dialRouteWithOutbound(
	ctx context.Context,
	dialTimeout time.Duration,
	srcAddr net.Addr,
	route *config.Route,
	backendAddr string,
	handshake *packet.Handshake,
	handshakeCtx *proto.PacketContext,
	forceUpdatePacketContext bool,
	outbounds *OutboundManager,
) (dst net.Conn, chosenOutbound string, dialDuration time.Duration, err error) {
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	dialAddr, targetHost, targetPort := resolveBackendDialAddr(dialCtx, backendAddr, route.GetResolveSRV(), time.Duration(route.DNSTTL))
	candidates := routeOutboundCandidates(route)

	t0 := time.Now()
	if outbounds != nil && len(candidates) > 0 {
		dst, chosenOutbound, dialDuration, err = outbounds.DialCandidates(dialCtx, candidates, route.OutboundStrategy, dialAddr, dialTimeout)
	} else {
		chosenOutbound = "direct"
		dialer := net.Dialer{
			KeepAlive: 30 * time.Second,
		}
		dst, err = dialer.DialContext(dialCtx, "tcp", dialAddr)
		dialDuration = time.Since(t0)
	}
	if err != nil {
		v := 0
		if dialCtx.Err() != nil {
			v++
		}
		// Treat connection refused as debug level to reduce spam
		// These are common when backends are down and should not flood logs
		if IsConnectionRefused(err) {
			v = 1
		}
		return nil, chosenOutbound, dialDuration, &errs.VerbosityError{
			Verbosity: v,
			Err:       fmt.Errorf("failed to connect to backend %s: %w", backendAddr, err),
		}
	}
	dstConn := dst
	defer func() {
		if err != nil {
			_ = dstConn.Close()
		}
	}()

	if err = WriteProxyProtocolHeader(dst, srcAddr, route.EffectiveProxyProtocolMode(), route.HypixelOptimization); err != nil {
		return dst, chosenOutbound, dialDuration, err
	}

	if targetHost == "" {
		targetHost = netutil.HostStr(backendAddr)
	}
	if RewriteHandshakeForRoute(handshake, route, targetHost, targetPort, srcAddr) {
		forceUpdatePacketContext = true
	}
	if forceUpdatePacketContext {
		update(handshakeCtx, handshake)
	}

	// Forward handshake packet in a single vectorized writev syscall.
	if err = writePacket(dst, handshakeCtx); err != nil {
		return dst, chosenOutbound, dialDuration, fmt.Errorf("failed to write handshake packet to backend: %w", err)
	}

	return dst, chosenOutbound, dialDuration, nil
}

func writePacket(dst net.Conn, pc *proto.PacketContext) error {
	var lenBuf [5]byte
	n := encodeVarInt(lenBuf[:], len(pc.Payload))
	bufs := net.Buffers{lenBuf[:n], pc.Payload}
	if _, err := bufs.WriteTo(dst); err != nil {
		return fmt.Errorf("failed to write packet: %w", err)
	}
	return nil
}

func encodeVarInt(dst []byte, value int) int {
	u := uint32(value)
	i := 0
	for {
		if (u &^ 0x7F) == 0 {
			dst[i] = byte(u)
			return i + 1
		}
		dst[i] = byte((u & 0x7F) | 0x80)
		u >>= 7
		i++
	}
}

func update(pc *proto.PacketContext, h *packet.Handshake) {
	payload := new(bytes.Buffer)
	_ = util.WriteVarInt(payload, int(pc.PacketID))
	_ = h.Encode(pc, payload)
	pc.Payload = payload.Bytes()
}

// ResolveStatusResponse resolves the status response for the matching route and caches it for a short time.
func ResolveStatusResponse(
	dialTimeout time.Duration,
	routes []config.Route,
	log logr.Logger,
	client netmc.MinecraftConn,
	handshake *packet.Handshake,
	handshakeCtx *proto.PacketContext,
	statusRequestCtx *proto.PacketContext,
	strategyManager *StrategyManager,
) (logr.Logger, *packet.StatusResponse, error) {
	return ResolveStatusResponseWithGeneration(dialTimeout, 0, routes, log, client, handshake, handshakeCtx, statusRequestCtx, strategyManager)
}

// ResolveStatusResponseWithGeneration resolves a status response with a route snapshot generation.
func ResolveStatusResponseWithGeneration(
	dialTimeout time.Duration,
	routeGeneration uint64,
	routes []config.Route,
	log logr.Logger,
	client netmc.MinecraftConn,
	handshake *packet.Handshake,
	handshakeCtx *proto.PacketContext,
	statusRequestCtx *proto.PacketContext,
	strategyManager *StrategyManager,
) (logr.Logger, *packet.StatusResponse, error) {
	log, src, route, _, nextBackend, err := findRoute(routes, log, client, handshake, strategyManager)
	if err != nil {
		return log, nil, err
	}

	hooks := strategyManager.ForwardHooks()
	var globalMaint *config.MaintenanceConfig
	if hooks.GlobalMaintenance != nil {
		globalMaint = hooks.GlobalMaintenance()
	}
	if maintResp, maintErr := BuildMaintenanceStatusResponse(globalMaint, route.Maintenance, handshakeCtx.Protocol); maintErr == nil && maintResp != nil {
		return log, maintResp, nil
	}
	if overrideResp, ovErr := BuildStatusOverrideResponse(route.StatusOverride, handshakeCtx.Protocol); ovErr == nil && overrideResp != nil {
		return log, overrideResp, nil
	}

	_, log, res, err := tryBackends(nextBackend, func(log logr.Logger, backendAddr string) (logr.Logger, *packet.StatusResponse, error) {
		// Measure status response time for latency tracking (better than dial time)
		start := time.Now()
		newLog, response, respErr := resolveStatusResponse(src, dialTimeout, routeGeneration, backendAddr, route, log, client, handshake, handshakeCtx, statusRequestCtx, hooks.Outbounds)
		statusLatency := time.Since(start)

		// Record latency for lowest-latency strategy (only on success)
		if respErr == nil {
			strategyManager.RecordLatency(backendAddr, statusLatency)
		}

		return newLog, response, respErr
	})

	// Handle fallback if all backends failed
	if err != nil {
		fallbackResp, fallbackLog := handleFallbackResponse(log, route, handshakeCtx.Protocol, err)
		if fallbackResp != nil {
			return fallbackLog, fallbackResp, nil
		}
	}

	return log, res, err
}

// handleFallbackResponse handles the fallback response when all backends fail.
// This is extracted for better testability.
func handleFallbackResponse(log logr.Logger, route *config.Route, protocol proto.Protocol, backendErr error) (*packet.StatusResponse, logr.Logger) {
	if route == nil || route.Fallback == nil {
		return nil, log
	}

	log.Info("failed to resolve status response, will use fallback status response", "error", backendErr)

	// Fallback status response if configured
	fallbackPong, err := route.Fallback.Response(protocol)
	if err != nil {
		log.Info("failed to get fallback status response", "error", err)
		return nil, log
	}

	if fallbackPong != nil {
		status, err2 := json.Marshal(fallbackPong)
		if err2 != nil {
			log.Error(err2, "failed to marshal fallback status response")
			return nil, log
		}
		if log.V(1).Enabled() {
			log.V(1).Info("using fallback status response", "status", string(status))
		}
		return &packet.StatusResponse{Status: string(status)}, log
	}

	return nil, log
}

var pingCache = newPingStatusCache(time.Now, new(singleflight.Group))

// ResetPingCache clears cached ping results and prevents in-flight loads from repopulating them.
func ResetPingCache() {
	pingCache.reset()
	compiledRegexCache.DeleteAll()
}

func init() {
	go pingCache.cache.Start() // start ttl eviction once
}

type pingKey struct {
	backendAddr     string
	protocol        proto.Protocol
	routeGeneration uint64
}

type pingResult struct {
	res *packet.StatusResponse
	err error
}

type flightGroup interface {
	DoChan(string, func() (any, error)) <-chan singleflight.Result
}

type pingStatusCache struct {
	mu         sync.Mutex
	cache      *ttlcache.Cache[pingKey, *pingResult]
	group      flightGroup
	now        func() time.Time
	generation uint64
}

func newPingStatusCache(now func() time.Time, group flightGroup) *pingStatusCache {
	return &pingStatusCache{
		cache: ttlcache.New[pingKey, *pingResult](ttlcache.WithDisableTouchOnHit[pingKey, *pingResult]()),
		group: group,
		now:   now,
	}
}

func (c *pingStatusCache) get(key pingKey) *pingResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.getLocked(key)
}

func (c *pingStatusCache) getLocked(key pingKey) *pingResult {
	item := c.cache.Get(key)
	if item == nil {
		return nil
	}
	expiresAt := item.ExpiresAt()
	if !expiresAt.IsZero() && !c.now().Before(expiresAt) {
		c.cache.Delete(key)
		return nil
	}
	return item.Value()
}

func (c *pingStatusCache) load(key pingKey, ttl time.Duration, load func() *pingResult) *pingResult {
	c.mu.Lock()
	generation := c.generation
	if result := c.getLocked(key); result != nil {
		c.mu.Unlock()
		return result
	}
	c.mu.Unlock()

	flightKey := fmt.Sprintf("%d:%d:%s:%d", generation, key.routeGeneration, key.backendAddr, key.protocol)
	result := <-c.group.DoChan(flightKey, func() (any, error) {
		c.mu.Lock()
		if generation == c.generation {
			if cached := c.getLocked(key); cached != nil {
				c.mu.Unlock()
				return cached, nil
			}
		}
		c.mu.Unlock()

		loaded := load()
		c.mu.Lock()
		if generation == c.generation {
			c.cache.Set(key, loaded, ttl)
		}
		c.mu.Unlock()
		return loaded, nil
	})
	return result.Val.(*pingResult)
}

func (c *pingStatusCache) reset() {
	c.mu.Lock()
	c.generation++
	c.cache.DeleteAll()
	c.mu.Unlock()
}

func resolveStatusResponse(
	src net.Conn,
	dialTimeout time.Duration,
	routeGeneration uint64,
	backendAddr string,
	route *config.Route,
	log logr.Logger,
	client netmc.MinecraftConn,
	handshake *packet.Handshake,
	handshakeCtx *proto.PacketContext,
	statusRequestCtx *proto.PacketContext,
	outbounds *OutboundManager,
) (logr.Logger, *packet.StatusResponse, error) {
	key := pingKey{backendAddr, proto.Protocol(handshake.ProtocolVersion), routeGeneration}

	// fast path: use cache without loader
	if route.CachePingEnabled() {
		val := pingCache.get(key)
		if val != nil {
			log.V(1).Info("returning cached status result")
			return log, val.res, val.err
		}
	}

	// slow path: load cache, block many requests to same route
	//
	// resolve ping of remote backend, cache and return it.
	// if more ping requests arrive at slow path for the same route
	// the ping result of the first original request is returned to
	// ensure a single connection per route for fetching the status
	// while allowing many ping requests

	load := func(ctx context.Context) (*packet.StatusResponse, error) {
		log.V(1).Info("resolving status")

		ctx = logr.NewContext(ctx, log)
		dst, _, _, err := dialRouteWithOutbound(ctx, dialTimeout, src.RemoteAddr(), route, backendAddr, handshake, handshakeCtx, route.CachePingEnabled(), outbounds)
		if err != nil {
			return nil, fmt.Errorf("failed to dial route: %w", err)
		}
		defer func() { _ = dst.Close() }()

		log = log.WithValues("backendAddr", netutil.Host(dst.RemoteAddr()))
		return fetchStatus(log, dst, handshakeCtx.Protocol, statusRequestCtx)
	}

	if !route.CachePingEnabled() {
		res, err := load(client.Context())
		return log, res, err
	}

	loadResult := func() *pingResult {
		res, err := load(context.Background())
		return &pingResult{res: res, err: err}
	}

	resultChan := make(chan *pingResult, 1)
	go func() { resultChan <- pingCache.load(key, route.GetCachePingTTL(), loadResult) }()

	select {
	case result := <-resultChan:
		return log, result.res, result.err
	case <-client.Context().Done():
		return log, nil, &errs.VerbosityError{
			Err:       context.Cause(client.Context()),
			Verbosity: 1,
		}
	}
}

func fetchStatus(
	log logr.Logger,
	conn net.Conn,
	protocol proto.Protocol,
	statusRequestCtx *proto.PacketContext,
) (*packet.StatusResponse, error) {
	if err := writePacket(conn, statusRequestCtx); err != nil {
		return nil, fmt.Errorf("failed to write status request packet to backend: %w", err)
	}

	dec := codec.NewDecoder(conn, proto.ClientBound, log.V(2))
	dec.SetProtocol(protocol)
	dec.SetState(state.Status)

	return decodeStatusResponse(dec)
}

// statusDecoder interface for decoding status responses (allows mocking in tests)
type statusDecoder interface {
	Decode() (*proto.PacketContext, error)
}

// decodeStatusResponse decodes a status response from the decoder, handling the
// ErrDecoderLeftBytes error that can occur when mods like BetterCompatibilityChecker
// add extra data to the status response packet.
func decodeStatusResponse(dec statusDecoder) (*packet.StatusResponse, error) {
	pongCtx, err := dec.Decode()
	if err != nil && !errors.Is(err, proto.ErrDecoderLeftBytes) {
		return nil, fmt.Errorf("failed to decode status response: %w", err)
	}
	// If we got ErrDecoderLeftBytes, pongCtx should still be valid
	if pongCtx == nil {
		return nil, fmt.Errorf("failed to decode status response: got nil packet context")
	}

	res, ok := pongCtx.Packet.(*packet.StatusResponse)
	if !ok {
		return nil, fmt.Errorf("received unexpected response: %s, expected %T", pongCtx, res)
	}

	return res, nil
}
