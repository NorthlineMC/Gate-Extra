package proxy

import (
	"context"
	"fmt"
	"math"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"go.minekube.com/gate/pkg/edition/java/lite"
)

// TcpSegmentMetrics holds kernel TCP metrics for one connection leg (client->proxy or proxy->backend).
type TcpSegmentMetrics struct {
	KernelSupported   bool     `json:"kernelSupported"`
	RttMs             *float64 `json:"rttMs"`
	RttVarMs          *float64 `json:"rttVarMs"`
	Retransmits       *int64   `json:"retransmits"`
	TotalRetrans      *int64   `json:"totalRetrans"`
	RetransmitRatePct *float64 `json:"retransmitRatePct"`
	SendQueueBytes    *int64   `json:"sendQueueBytes"`
	RecvQueueBytes    *int64   `json:"recvQueueBytes"`
	SndCwnd           *int64   `json:"sndCwnd"`
	SndMss            *int64   `json:"sndMss,omitempty"`
}

// InsightsOverviewResponse is served by GET /extra/v1/insights/overview.
type InsightsOverviewResponse struct {
	Timestamp            string           `json:"timestamp"`
	UptimeSeconds        int64            `json:"uptimeSeconds"`
	ActiveConnections    int64            `json:"activeConnections"`
	TotalConnections     int64            `json:"totalConnections"`
	IngressBytesPerSec   float64          `json:"ingressBytesPerSec"`
	EgressBytesPerSec    float64          `json:"egressBytesPerSec"`
	TotalIngressBytes    int64            `json:"totalIngressBytes"`
	TotalEgressBytes     int64            `json:"totalEgressBytes"`
	AvgDialLatencyMs     *float64         `json:"avgDialLatencyMs"`
	AvgClientRttMs       *float64         `json:"avgClientRttMs"`
	AvgBackendRttMs      *float64         `json:"avgBackendRttMs"`
	AvgJitterMs          *float64         `json:"avgJitterMs"`
	RetransmitRatePct    *float64         `json:"retransmitRatePct"`
	DisconnectReasons    map[string]int64 `json:"disconnectReasons"`
	Draining             bool             `json:"draining"`
	Maintenance          bool             `json:"maintenance"`
	SecurityBlockedTotal int64            `json:"securityBlockedTotal"`
	AnomalyCount         int64            `json:"anomalyCount"`
}

// ActiveConnectionInsight describes one live proxied connection.
type ActiveConnectionInsight struct {
	ID               string            `json:"id"`
	ListenerID       string            `json:"listenerId"`
	ListenAddr       string            `json:"listenAddr"`
	ClientAddr       string            `json:"clientAddr"`
	VirtualHost      string            `json:"virtualHost"`
	BackendAddr      string            `json:"backendAddr"`
	Outbound         string            `json:"outbound"`
	Protocol         int               `json:"protocol"`
	State            string            `json:"state"` // handshaking | forwarding | closing
	ConnectedAt      string            `json:"connectedAt"`
	DurationMs       int64             `json:"durationMs"`
	DialLatencyMs    *float64          `json:"dialLatencyMs"`
	IngressBytes     int64             `json:"ingressBytes"`
	EgressBytes      int64             `json:"egressBytes"`
	ClientTCP        TcpSegmentMetrics `json:"clientTcp"`
	BackendTCP       TcpSegmentMetrics `json:"backendTcp"`
	DisconnectReason string            `json:"disconnectReason,omitempty"`
}

// InsightsConnectionsResponse is served by GET /extra/v1/insights/connections.
type InsightsConnectionsResponse struct {
	Timestamp   string                    `json:"timestamp"`
	Total       int                       `json:"total"`
	Connections []ActiveConnectionInsight `json:"connections"`
}

// InsightsHistoryPoint is one time-series point in the insights ring buffer.
type InsightsHistoryPoint struct {
	Timestamp            string   `json:"timestamp"`
	ActiveConnections    int64    `json:"activeConnections"`
	IngressBytesPerSec   float64  `json:"ingressBytesPerSec"`
	EgressBytesPerSec    float64  `json:"egressBytesPerSec"`
	AvgClientRttMs       *float64 `json:"avgClientRttMs"`
	AvgBackendRttMs      *float64 `json:"avgBackendRttMs"`
	AvgDialLatencyMs     *float64 `json:"avgDialLatencyMs"`
	RetransmitRatePct    *float64 `json:"retransmitRatePct"`
	SecurityBlockedDelta int64    `json:"securityBlockedDelta"`
}

// InsightsHistoryResponse is served by GET /extra/v1/insights/history?range=...
type InsightsHistoryResponse struct {
	Range           string                 `json:"range"`
	IntervalSeconds int                    `json:"intervalSeconds"`
	Points          []InsightsHistoryPoint `json:"points"`
}

type trackedConn struct {
	id          string
	listenerID  string
	listenAddr  string
	clientAddr  string
	virtualHost string
	protocol    int
	connectedAt time.Time
	clientConn  net.Conn

	mu          sync.RWMutex
	backendAddr string
	outbound    string
	backendConn net.Conn
	state       string
	dialMs      *float64
	reason      string

	ingressBytes atomic.Int64
	egressBytes  atomic.Int64
}

type historyRing struct {
	mu     sync.RWMutex
	buf    []InsightsHistoryPoint
	head   int
	count  int
	maxLen int
}

func newHistoryRing(capacity int) *historyRing {
	return &historyRing{
		buf:    make([]InsightsHistoryPoint, capacity),
		maxLen: capacity,
	}
}

func (r *historyRing) push(pt InsightsHistoryPoint) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf[r.head] = pt
	r.head = (r.head + 1) % r.maxLen
	if r.count < r.maxLen {
		r.count++
	}
}

func (r *historyRing) recent(n int) []InsightsHistoryPoint {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.count == 0 {
		return []InsightsHistoryPoint{}
	}
	if n <= 0 || n > r.count {
		n = r.count
	}
	out := make([]InsightsHistoryPoint, n)
	start := (r.head - n + r.maxLen) % r.maxLen
	for i := 0; i < n; i++ {
		out[i] = r.buf[(start+i)%r.maxLen]
	}
	return out
}

// InsightsTracker tracks live per-connection network telemetry, throughput rates,
// disconnect reasons, and bounded ring-buffer history (1m..24h).
type InsightsTracker struct {
	startedAt time.Time
	seq       atomic.Uint64

	totalConns atomic.Int64

	connsMu sync.RWMutex
	conns   map[string]*trackedConn

	reasonsMu sync.Mutex
	reasons   map[string]int64

	// Rolling dial latency ring (last 256 dials)
	dialMu    sync.Mutex
	dialRing  [256]float64
	dialHead  int
	dialCount int

	// Throughput rate state
	rateMu            sync.Mutex
	lastSampleTime    time.Time
	lastIngressBytes  int64
	lastEgressBytes   int64
	lastSecBlocked    int64
	curIngressBps     float64
	curEgressBps      float64
	secTickCounter    int

	shortRing *historyRing // 1s granularity, 900 pts (15m)
	longRing  *historyRing // 60s granularity, 1440 pts (24h)

	// Optional callbacks supplied by ListenerManager
	statusProviderMu sync.RWMutex
	statusProvider   func() (draining bool, maintenance bool, secBlocked int64, anomalies int64)

	runMu    sync.Mutex
	started  bool
	stopped  bool
	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewInsightsTracker creates a new InsightsTracker.
func NewInsightsTracker() *InsightsTracker {
	now := time.Now()
	inBytes, outBytes := lite.TrafficCounters()
	return &InsightsTracker{
		startedAt:        now,
		conns:            make(map[string]*trackedConn),
		reasons:          make(map[string]int64),
		lastSampleTime:   now,
		lastIngressBytes: inBytes,
		lastEgressBytes:  outBytes,
		shortRing:        newHistoryRing(900),
		longRing:         newHistoryRing(1440),
		stopCh:           make(chan struct{}),
	}
}

// SetStatusProvider registers a callback to enrich overview/history snapshots with HA & security counters.
func (t *InsightsTracker) SetStatusProvider(fn func() (draining bool, maintenance bool, secBlocked int64, anomalies int64)) {
	t.statusProviderMu.Lock()
	t.statusProvider = fn
	t.statusProviderMu.Unlock()
}

func (t *InsightsTracker) getStatusProvider() func() (draining bool, maintenance bool, secBlocked int64, anomalies int64) {
	t.statusProviderMu.RLock()
	fn := t.statusProvider
	t.statusProviderMu.RUnlock()
	return fn
}

// Start begins the 1-second background telemetry sampling loop.
func (t *InsightsTracker) Start(ctx context.Context) {
	t.runMu.Lock()
	if t.started || t.stopped {
		t.runMu.Unlock()
		return
	}
	t.started = true
	t.wg.Add(1)
	t.runMu.Unlock()

	go func() {
		defer t.wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.stopCh:
				return
			case <-ticker.C:
				t.SampleNow()
			}
		}
	}()
}

// Stop stops the background sampler and waits for it to exit cleanly.
func (t *InsightsTracker) Stop() {
	t.runMu.Lock()
	t.stopped = true
	t.runMu.Unlock()

	t.stopOnce.Do(func() {
		close(t.stopCh)
	})
	t.wg.Wait()
}

// TrackConnection registers a new active connection and returns a handle for updates & cleanup.
// Satisfies lite.ConnectionInsightsRecorder.
func (t *InsightsTracker) TrackConnection(listenerID, listenAddr, clientAddr, virtualHost string, protocol int, clientConn net.Conn) lite.TrackedConnectionHandle {
	id := fmt.Sprintf("conn-%d", t.seq.Add(1))
	tc := &trackedConn{
		id:          id,
		listenerID:  listenerID,
		listenAddr:  listenAddr,
		clientAddr:  clientAddr,
		virtualHost: virtualHost,
		protocol:    protocol,
		connectedAt: time.Now(),
		clientConn:  clientConn,
		outbound:    "direct",
		state:       "handshaking",
	}
	t.totalConns.Add(1)
	t.connsMu.Lock()
	t.conns[id] = tc
	t.connsMu.Unlock()
	return &trackedConnHandle{tracker: t, tc: tc}
}

type trackedConnHandle struct {
	tracker *InsightsTracker
	tc      *trackedConn
	closed  atomic.Bool
}

func (h *trackedConnHandle) SetBackend(backendAddr, outbound string, dialLatency time.Duration, backendConn net.Conn) {
	if outbound == "" {
		outbound = "direct"
	}
	ms := round1(float64(dialLatency.Microseconds()) / 1000.0)
	h.tc.mu.Lock()
	h.tc.backendAddr = backendAddr
	h.tc.outbound = outbound
	h.tc.backendConn = backendConn
	h.tc.dialMs = &ms
	h.tc.state = "forwarding"
	h.tc.mu.Unlock()

	h.tracker.recordDialLatency(ms)
}

func (h *trackedConnHandle) AddTraffic(ingressDelta, egressDelta int64) {
	if ingressDelta > 0 {
		h.tc.ingressBytes.Add(ingressDelta)
	}
	if egressDelta > 0 {
		h.tc.egressBytes.Add(egressDelta)
	}
}

func (h *trackedConnHandle) Close(reason string) {
	if !h.closed.CompareAndSwap(false, true) {
		return
	}
	if reason == "" {
		reason = "normal_eof"
	}
	h.tc.mu.Lock()
	h.tc.state = "closing"
	h.tc.reason = reason
	h.tc.mu.Unlock()

	h.tracker.connsMu.Lock()
	delete(h.tracker.conns, h.tc.id)
	h.tracker.connsMu.Unlock()

	h.tracker.RecordDisconnectReason(reason)
}

// RecordDisconnectReason increments a disconnect reason counter.
func (t *InsightsTracker) RecordDisconnectReason(reason string) {
	if reason == "" {
		reason = "unknown"
	}
	t.reasonsMu.Lock()
	t.reasons[reason]++
	t.reasonsMu.Unlock()
}

func (t *InsightsTracker) recordDialLatency(ms float64) {
	t.dialMu.Lock()
	t.dialRing[t.dialHead] = ms
	t.dialHead = (t.dialHead + 1) % len(t.dialRing)
	if t.dialCount < len(t.dialRing) {
		t.dialCount++
	}
	t.dialMu.Unlock()
}

func (t *InsightsTracker) avgDialLatency() *float64 {
	t.dialMu.Lock()
	defer t.dialMu.Unlock()
	if t.dialCount == 0 {
		return nil
	}
	sum := 0.0
	for i := 0; i < t.dialCount; i++ {
		sum += t.dialRing[i]
	}
	v := round1(sum / float64(t.dialCount))
	return &v
}

// SampleNow computes current rates and appends a point to the bounded history ring buffers.
func (t *InsightsTracker) SampleNow() {
	now := time.Now()
	inBytes, outBytes := lite.TrafficCounters()

	var secBlocked int64
	if fn := t.getStatusProvider(); fn != nil {
		_, _, secBlocked, _ = fn()
	}

	t.rateMu.Lock()
	dt := now.Sub(t.lastSampleTime).Seconds()
	if dt <= 0 {
		dt = 1.0
	}
	inDelta := inBytes - t.lastIngressBytes
	if inDelta < 0 {
		inDelta = 0
	}
	outDelta := outBytes - t.lastEgressBytes
	if outDelta < 0 {
		outDelta = 0
	}
	secDelta := secBlocked - t.lastSecBlocked
	if secDelta < 0 {
		secDelta = 0
	}
	t.curIngressBps = round1(float64(inDelta) / dt)
	t.curEgressBps = round1(float64(outDelta) / dt)
	t.lastIngressBytes = inBytes
	t.lastEgressBytes = outBytes
	t.lastSecBlocked = secBlocked
	t.lastSampleTime = now
	inBps := t.curIngressBps
	outBps := t.curEgressBps
	t.secTickCounter++
	pushLong := t.secTickCounter%60 == 0
	t.rateMu.Unlock()

	activeCount, avgClientRtt, avgBackendRtt, _, avgRetrans := t.aggregateActiveTCP()
	pt := InsightsHistoryPoint{
		Timestamp:            now.UTC().Format(time.RFC3339),
		ActiveConnections:    activeCount,
		IngressBytesPerSec:   inBps,
		EgressBytesPerSec:    outBps,
		AvgClientRttMs:       avgClientRtt,
		AvgBackendRttMs:      avgBackendRtt,
		AvgDialLatencyMs:     t.avgDialLatency(),
		RetransmitRatePct:    avgRetrans,
		SecurityBlockedDelta: secDelta,
	}
	t.shortRing.push(pt)
	if pushLong {
		t.longRing.push(pt)
	}
}

func (t *InsightsTracker) aggregateActiveTCP() (activeCount int64, avgClientRtt, avgBackendRtt, avgJitter, avgRetrans *float64) {
	t.connsMu.RLock()
	list := make([]*trackedConn, 0, len(t.conns))
	for _, tc := range t.conns {
		list = append(list, tc)
	}
	t.connsMu.RUnlock()

	activeCount = int64(len(list))
	if activeCount == 0 {
		return 0, nil, nil, nil, nil
	}

	var (
		cRttSum, bRttSum, jitSum, retSum float64
		cRttN, bRttN, jitN, retN         int
	)
	for _, tc := range list {
		cTcp := inspectSegmentTCP(tc.clientConn)
		if cTcp.KernelSupported {
			if cTcp.RttMs != nil {
				cRttSum += *cTcp.RttMs
				cRttN++
			}
			if cTcp.RttVarMs != nil {
				jitSum += *cTcp.RttVarMs
				jitN++
			}
			if cTcp.RetransmitRatePct != nil {
				retSum += *cTcp.RetransmitRatePct
				retN++
			}
		}

		tc.mu.RLock()
		bConn := tc.backendConn
		tc.mu.RUnlock()
		if bConn != nil {
			bTcp := inspectSegmentTCP(bConn)
			if bTcp.KernelSupported {
				if bTcp.RttMs != nil {
					bRttSum += *bTcp.RttMs
					bRttN++
				}
				if bTcp.RttVarMs != nil {
					jitSum += *bTcp.RttVarMs
					jitN++
				}
				if bTcp.RetransmitRatePct != nil {
					retSum += *bTcp.RetransmitRatePct
					retN++
				}
			}
		}
	}

	if cRttN > 0 {
		v := round1(cRttSum / float64(cRttN))
		avgClientRtt = &v
	}
	if bRttN > 0 {
		v := round1(bRttSum / float64(bRttN))
		avgBackendRtt = &v
	}
	if jitN > 0 {
		v := round1(jitSum / float64(jitN))
		avgJitter = &v
	}
	if retN > 0 {
		v := math.Round((retSum/float64(retN))*100) / 100
		avgRetrans = &v
	}
	return activeCount, avgClientRtt, avgBackendRtt, avgJitter, avgRetrans
}

// Overview returns the real-time aggregated InsightsOverviewResponse.
func (t *InsightsTracker) Overview() InsightsOverviewResponse {
	inBytes, outBytes := lite.TrafficCounters()
	activeCount, avgClientRtt, avgBackendRtt, avgJitter, avgRetrans := t.aggregateActiveTCP()

	t.rateMu.Lock()
	inBps := t.curIngressBps
	outBps := t.curEgressBps
	t.rateMu.Unlock()

	t.reasonsMu.Lock()
	reasonsCopy := make(map[string]int64, len(t.reasons))
	for k, v := range t.reasons {
		reasonsCopy[k] = v
	}
	t.reasonsMu.Unlock()

	var draining, maintenance bool
	var secBlocked, anomalies int64
	if fn := t.getStatusProvider(); fn != nil {
		draining, maintenance, secBlocked, anomalies = fn()
	}

	return InsightsOverviewResponse{
		Timestamp:            time.Now().UTC().Format(time.RFC3339),
		UptimeSeconds:        int64(time.Since(t.startedAt).Seconds()),
		ActiveConnections:    activeCount,
		TotalConnections:     t.totalConns.Load(),
		IngressBytesPerSec:   inBps,
		EgressBytesPerSec:    outBps,
		TotalIngressBytes:    inBytes,
		TotalEgressBytes:     outBytes,
		AvgDialLatencyMs:     t.avgDialLatency(),
		AvgClientRttMs:       avgClientRtt,
		AvgBackendRttMs:      avgBackendRtt,
		AvgJitterMs:          avgJitter,
		RetransmitRatePct:    avgRetrans,
		DisconnectReasons:    reasonsCopy,
		Draining:             draining,
		Maintenance:          maintenance,
		SecurityBlockedTotal: secBlocked,
		AnomalyCount:         anomalies,
	}
}

// Connections returns live per-connection telemetry for all active forwarded connections.
func (t *InsightsTracker) Connections() InsightsConnectionsResponse {
	now := time.Now()
	t.connsMu.RLock()
	list := make([]*trackedConn, 0, len(t.conns))
	for _, tc := range t.conns {
		list = append(list, tc)
	}
	t.connsMu.RUnlock()

	out := make([]ActiveConnectionInsight, 0, len(list))
	for _, tc := range list {
		tc.mu.RLock()
		backendAddr := tc.backendAddr
		outbound := tc.outbound
		backendConn := tc.backendConn
		state := tc.state
		dialMs := tc.dialMs
		reason := tc.reason
		tc.mu.RUnlock()

		var bTcp TcpSegmentMetrics
		if backendConn != nil {
			bTcp = inspectSegmentTCP(backendConn)
		} else {
			bTcp = TcpSegmentMetrics{KernelSupported: false}
		}

		out = append(out, ActiveConnectionInsight{
			ID:               tc.id,
			ListenerID:       tc.listenerID,
			ListenAddr:       tc.listenAddr,
			ClientAddr:       tc.clientAddr,
			VirtualHost:      tc.virtualHost,
			BackendAddr:      backendAddr,
			Outbound:         outbound,
			Protocol:         tc.protocol,
			State:            state,
			ConnectedAt:      tc.connectedAt.UTC().Format(time.RFC3339),
			DurationMs:       now.Sub(tc.connectedAt).Milliseconds(),
			DialLatencyMs:    dialMs,
			IngressBytes:     tc.ingressBytes.Load(),
			EgressBytes:      tc.egressBytes.Load(),
			ClientTCP:        inspectSegmentTCP(tc.clientConn),
			BackendTCP:       bTcp,
			DisconnectReason: reason,
		})
	}
	slices.SortFunc(out, func(a, b ActiveConnectionInsight) int {
		if a.ConnectedAt < b.ConnectedAt {
			return -1
		}
		if a.ConnectedAt > b.ConnectedAt {
			return 1
		}
		return 0
	})

	return InsightsConnectionsResponse{
		Timestamp:   now.UTC().Format(time.RFC3339),
		Total:       len(out),
		Connections: out,
	}
}

// History returns time-series points for rangeStr ("1m", "5m", "15m", "1h", "6h", "24h").
func (t *InsightsTracker) History(rangeStr string) InsightsHistoryResponse {
	switch rangeStr {
	case "1m":
		return InsightsHistoryResponse{
			Range:           "1m",
			IntervalSeconds: 1,
			Points:          t.shortRing.recent(60),
		}
	case "5m":
		return InsightsHistoryResponse{
			Range:           "5m",
			IntervalSeconds: 5,
			Points:          downsampleHistory(t.shortRing.recent(300), 5),
		}
	case "15m":
		return InsightsHistoryResponse{
			Range:           "15m",
			IntervalSeconds: 15,
			Points:          downsampleHistory(t.shortRing.recent(900), 15),
		}
	case "1h":
		pts := t.longRing.recent(60)
		if len(pts) == 0 {
			pts = downsampleHistory(t.shortRing.recent(900), 60)
		}
		return InsightsHistoryResponse{
			Range:           "1h",
			IntervalSeconds: 60,
			Points:          pts,
		}
	case "6h":
		pts := t.longRing.recent(360)
		if len(pts) == 0 {
			pts = downsampleHistory(t.shortRing.recent(900), 60)
		}
		return InsightsHistoryResponse{
			Range:           "6h",
			IntervalSeconds: 300,
			Points:          downsampleHistory(pts, 5),
		}
	case "24h":
		pts := t.longRing.recent(1440)
		if len(pts) == 0 {
			pts = downsampleHistory(t.shortRing.recent(900), 60)
		}
		return InsightsHistoryResponse{
			Range:           "24h",
			IntervalSeconds: 900,
			Points:          downsampleHistory(pts, 15),
		}
	default:
		return InsightsHistoryResponse{
			Range:           "5m",
			IntervalSeconds: 5,
			Points:          downsampleHistory(t.shortRing.recent(300), 5),
		}
	}
}

func downsampleHistory(points []InsightsHistoryPoint, factor int) []InsightsHistoryPoint {
	if factor <= 1 || len(points) <= 1 {
		return points
	}
	out := make([]InsightsHistoryPoint, 0, (len(points)+factor-1)/factor)
	for i := 0; i < len(points); i += factor {
		end := i + factor
		if end > len(points) {
			end = len(points)
		}
		chunk := points[i:end]
		var (
			activeSum      int64
			inSum, outSum  float64
			cRttSum        float64
			cRttN          int
			bRttSum        float64
			bRttN          int
			dialSum        float64
			dialN          int
			retSum         float64
			retN           int
			secBlockedSum  int64
		)
		for _, p := range chunk {
			activeSum += p.ActiveConnections
			inSum += p.IngressBytesPerSec
			outSum += p.EgressBytesPerSec
			secBlockedSum += p.SecurityBlockedDelta
			if p.AvgClientRttMs != nil {
				cRttSum += *p.AvgClientRttMs
				cRttN++
			}
			if p.AvgBackendRttMs != nil {
				bRttSum += *p.AvgBackendRttMs
				bRttN++
			}
			if p.AvgDialLatencyMs != nil {
				dialSum += *p.AvgDialLatencyMs
				dialN++
			}
			if p.RetransmitRatePct != nil {
				retSum += *p.RetransmitRatePct
				retN++
			}
		}
		n := float64(len(chunk))
		pt := InsightsHistoryPoint{
			Timestamp:            chunk[len(chunk)-1].Timestamp,
			ActiveConnections:    activeSum / int64(len(chunk)),
			IngressBytesPerSec:   round1(inSum / n),
			EgressBytesPerSec:    round1(outSum / n),
			SecurityBlockedDelta: secBlockedSum,
		}
		if cRttN > 0 {
			v := round1(cRttSum / float64(cRttN))
			pt.AvgClientRttMs = &v
		}
		if bRttN > 0 {
			v := round1(bRttSum / float64(bRttN))
			pt.AvgBackendRttMs = &v
		}
		if dialN > 0 {
			v := round1(dialSum / float64(dialN))
			pt.AvgDialLatencyMs = &v
		}
		if retN > 0 {
			v := math.Round((retSum/float64(retN))*100) / 100
			pt.RetransmitRatePct = &v
		}
		out = append(out, pt)
	}
	return out
}
