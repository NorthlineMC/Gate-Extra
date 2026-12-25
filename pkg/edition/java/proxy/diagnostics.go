package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"

	"go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/edition/java/lite"
	"go.minekube.com/gate/pkg/edition/java/proto/util"
)

// DiagnosticRequest configures an on-demand segmented network diagnostic probe
// executed from the Gate Extra proxy node.
type DiagnosticRequest struct {
	Target              string `json:"target"`
	Listen              string `json:"listen,omitempty"`
	VirtualHost         string `json:"virtualHost,omitempty"`
	HypixelOptimization bool   `json:"hypixelOptimization,omitempty"`
	Samples             int    `json:"samples,omitempty"`
}

// DNSDiagnostic reports DNS A/AAAA and _minecraft._tcp SRV lookup measurements.
type DNSDiagnostic struct {
	Host        string   `json:"host"`
	ResolvedIPs []string `json:"resolvedIps"`
	LookupMs    *float64 `json:"lookupMs"`
	SRVRecord   string   `json:"srvRecord,omitempty"`
	SRVMs       *float64 `json:"srvMs,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// ProxySegmentDiagnostic describes the client -> Gate Extra listener segment.
type ProxySegmentDiagnostic struct {
	ListenAddr        string   `json:"listenAddr"`
	Active            bool     `json:"active"`
	ActiveConnections int64    `json:"activeConnections"`
	RttMs             *float64 `json:"rttMs"`
	Status            string   `json:"status"` // healthy | degraded | unreachable | stopped
	Detail            string   `json:"detail,omitempty"`
}

// TargetSegmentDiagnostic describes the Gate Extra -> source server segment.
type TargetSegmentDiagnostic struct {
	TargetAddr    string   `json:"targetAddr"`
	DialedAddr    string   `json:"dialedAddr"`
	Samples       int      `json:"samples"`
	Succeeded     int      `json:"succeeded"`
	Failed        int      `json:"failed"`
	LossPercent   float64  `json:"lossPercent"`
	TCPMinMs      *float64 `json:"tcpMinMs"`
	TCPAvgMs      *float64 `json:"tcpAvgMs"`
	TCPMaxMs      *float64 `json:"tcpMaxMs"`
	JitterMs      *float64 `json:"jitterMs"`
	SLPAvgMs      *float64 `json:"slpAvgMs"`
	ServerVersion string   `json:"serverVersion,omitempty"`
	ServerBrand   string   `json:"serverBrand,omitempty"`
	Protocol      *int     `json:"protocol,omitempty"`
	OnlinePlayers *int     `json:"onlinePlayers,omitempty"`
	MaxPlayers    *int     `json:"maxPlayers,omitempty"`
	MOTD          string   `json:"motd,omitempty"`
	Status        string   `json:"status"` // healthy | degraded | congested | unreachable
	Error         string   `json:"error,omitempty"`
}

// TCPKernelInfo reports real Linux TCP_INFO socket telemetry when running on Linux.
type TCPKernelInfo struct {
	Supported         bool     `json:"supported"`
	KernelRttMs       *float64 `json:"kernelRttMs,omitempty"`
	KernelRttVarMs    *float64 `json:"kernelRttVarMs,omitempty"`
	Retransmits       *int64   `json:"retransmits,omitempty"`
	TotalRetrans      *int64   `json:"totalRetrans,omitempty"`
	RetransmitRatePct *float64 `json:"retransmitRatePct,omitempty"`
	SndCwnd           *int64   `json:"sndCwnd,omitempty"`
	SndMss            *int64   `json:"sndMss,omitempty"`
	SendQueueBytes    *int64   `json:"sendQueueBytes,omitempty"`
	RecvQueueBytes    *int64   `json:"recvQueueBytes,omitempty"`
}

// TrafficDiagnostic reports cumulative forwarded bytes on Gate Extra.
type TrafficDiagnostic struct {
	TotalIngressBytes int64 `json:"totalIngressBytes"`
	TotalEgressBytes  int64 `json:"totalEgressBytes"`
}

// DiagnosticFact is a single objective, directly measured datum.
type DiagnosticFact struct {
	ID         string `json:"id"`
	Category   string `json:"category"` // dns | proxy | target | tcp | slp | traffic
	Metric     string `json:"metric"`
	Value      any    `json:"value"`
	Unit       string `json:"unit,omitempty"`
	MeasuredAt string `json:"measuredAt"`
	Source     string `json:"source"` // always "measured"
}

// DiagnosticConclusion is an inferred diagnostic finding explicitly tied to measured facts.
type DiagnosticConclusion struct {
	ID             string   `json:"id"`
	Severity       string   `json:"severity"`   // info | warn | error
	Confidence     string   `json:"confidence"` // high | medium | low
	Summary        string   `json:"summary"`
	BasisFactIDs   []string `json:"basisFactIds"`
	Recommendation string   `json:"recommendation,omitempty"`
}

// DiagnosticReport is the complete response returned by POST /extra/v1/diagnostics.
type DiagnosticReport struct {
	Source          string                  `json:"source"`
	OS              string                  `json:"os"`
	CheckedAt       string                  `json:"checkedAt"`
	DurationMs      int64                   `json:"durationMs"`
	DNS             DNSDiagnostic           `json:"dns"`
	ProxySegment    ProxySegmentDiagnostic  `json:"proxySegment"`
	TargetSegment   TargetSegmentDiagnostic `json:"targetSegment"`
	TCPInfo         TCPKernelInfo           `json:"tcpInfo"`
	Traffic         TrafficDiagnostic       `json:"traffic"`
	Verdict         string                  `json:"verdict"` // healthy | degraded | congested | unreachable
	Recommendations []string                `json:"recommendations"`
	Facts           []DiagnosticFact        `json:"facts,omitempty"`
	Conclusions     []DiagnosticConclusion  `json:"conclusions,omitempty"`
}

// RunNetworkDiagnostics executes a real multi-sample DNS, SRV, TCP, and Minecraft SLP
// diagnostic from this Gate Extra proxy node.
func (lm *ListenerManager) RunNetworkDiagnostics(ctx context.Context, req DiagnosticRequest) DiagnosticReport {
	startTotal := time.Now()
	samples := req.Samples
	if samples <= 0 {
		samples = 4
	}
	if samples > 6 {
		samples = 6
	}

	targetAddr := strings.TrimSpace(req.Target)
	targetHost, targetPortStr, splitErr := net.SplitHostPort(targetAddr)
	targetPort := 25565
	if splitErr != nil {
		targetHost = targetAddr
		targetAddr = net.JoinHostPort(targetHost, "25565")
	} else if p, err := strconv.Atoi(targetPortStr); err == nil && p >= 1 && p <= 65535 {
		targetPort = p
	}
	targetHost = strings.TrimSuffix(strings.TrimSpace(targetHost), ".")

	// 1. DNS + SRV Resolution
	dnsDiag := DNSDiagnostic{
		Host:        targetHost,
		ResolvedIPs: []string{},
	}
	dialAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))

	if ip := net.ParseIP(targetHost); ip != nil {
		dnsDiag.ResolvedIPs = []string{ip.String()}
		zero := 0.0
		dnsDiag.LookupMs = &zero
	} else if targetHost != "" {
		dnsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		t0 := time.Now()
		ips, err := net.DefaultResolver.LookupHost(dnsCtx, targetHost)
		elapsed := round1(float64(time.Since(t0).Microseconds()) / 1000.0)
		cancel()
		dnsDiag.LookupMs = &elapsed
		if err != nil {
			dnsDiag.Error = err.Error()
		} else {
			dnsDiag.ResolvedIPs = ips
		}

		// Also probe _minecraft._tcp SRV record
		srvCtx, srvCancel := context.WithTimeout(ctx, 2*time.Second)
		tSrv := time.Now()
		_, srvs, srvErr := net.DefaultResolver.LookupSRV(srvCtx, "minecraft", "tcp", targetHost)
		srvElapsed := round1(float64(time.Since(tSrv).Microseconds()) / 1000.0)
		srvCancel()
		if srvErr == nil && len(srvs) > 0 {
			srvHost := strings.TrimSuffix(srvs[0].Target, ".")
			if srvHost != "" && srvs[0].Port > 0 {
				dnsDiag.SRVRecord = net.JoinHostPort(srvHost, strconv.Itoa(int(srvs[0].Port)))
				dnsDiag.SRVMs = &srvElapsed
				if req.HypixelOptimization {
					dialAddr = dnsDiag.SRVRecord
				}
			}
		}
	}

	// 2. Proxy Listener Segment Check
	proxySeg := lm.checkProxySegment(ctx, req.Listen)

	// 3. Proxy -> Source Server Multi-Sample TCP + Minecraft SLP Probe
	targetSeg := TargetSegmentDiagnostic{
		TargetAddr: targetAddr,
		DialedAddr: dialAddr,
		Samples:    samples,
		Status:     "unreachable",
	}
	tcpKernel := &TCPKernelInfo{Supported: false}

	var tcpRtts []float64
	var slpRtts []float64
	var lastErr string

	slpHost := targetHost
	if req.VirtualHost != "" && req.VirtualHost != "*" && !req.HypixelOptimization {
		slpHost = req.VirtualHost
	}

	for i := 0; i < samples; i++ {
		dialCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		t0 := time.Now()
		var d net.Dialer
		conn, err := d.DialContext(dialCtx, "tcp", dialAddr)
		tcpMs := float64(time.Since(t0).Microseconds()) / 1000.0
		cancel()
		if err != nil {
			targetSeg.Failed++
			lastErr = err.Error()
			continue
		}

		targetSeg.Succeeded++
		tcpRtts = append(tcpRtts, tcpMs)

		// Perform Minecraft SLP status + ping on sample 0 (and ping latency on subsequent samples)
		slpRes, slpMs, slpErr := probeMinecraftSLP(conn, slpHost, targetPort)
		if slpErr == nil {
			slpRtts = append(slpRtts, slpMs)
			if targetSeg.ServerVersion == "" && slpRes != nil {
				targetSeg.ServerVersion = slpRes.Version.Name
				targetSeg.ServerBrand = detectServerBrand(slpRes.Version.Name, slpRes.ModInfo)
				protoNum := slpRes.Version.Protocol
				targetSeg.Protocol = &protoNum
				online := slpRes.Players.Online
				maxP := slpRes.Players.Max
				targetSeg.OnlinePlayers = &online
				targetSeg.MaxPlayers = &maxP
				targetSeg.MOTD = flattenDescription(slpRes.Description)
			}
		} else if lastErr == "" {
			lastErr = slpErr.Error()
		}

		// Capture real Linux kernel TCP_INFO on the last successful socket before closing
		if i == samples-1 || !tcpKernel.Supported {
			if info := inspectTCPInfo(conn); info != nil && info.Supported {
				tcpKernel = info
			}
		}
		_ = conn.Close()
	}

	if targetSeg.Samples > 0 {
		targetSeg.LossPercent = round1(float64(targetSeg.Failed) / float64(targetSeg.Samples) * 100.0)
	}
	if len(tcpRtts) > 0 {
		minV, maxV, sumV := tcpRtts[0], tcpRtts[0], 0.0
		for _, v := range tcpRtts {
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
			sumV += v
		}
		avgV := sumV / float64(len(tcpRtts))
		minR, avgR, maxR := round1(minV), round1(avgV), round1(maxV)
		targetSeg.TCPMinMs = &minR
		targetSeg.TCPAvgMs = &avgR
		targetSeg.TCPMaxMs = &maxR

		// Compute jitter (mean absolute deviation from mean)
		if len(tcpRtts) > 1 {
			devSum := 0.0
			for _, v := range tcpRtts {
				devSum += math.Abs(v - avgV)
			}
			jit := round1(devSum / float64(len(tcpRtts)))
			targetSeg.JitterMs = &jit
		} else {
			zero := 0.0
			targetSeg.JitterMs = &zero
		}
	}
	if len(slpRtts) > 0 {
		sum := 0.0
		for _, v := range slpRtts {
			sum += v
		}
		avg := round1(sum / float64(len(slpRtts)))
		targetSeg.SLPAvgMs = &avg
	}
	if lastErr != "" && targetSeg.Succeeded < targetSeg.Samples {
		targetSeg.Error = lastErr
	} else if lastErr != "" && len(slpRtts) == 0 {
		targetSeg.Error = lastErr
	}

	// Classify target segment health
	if targetSeg.Succeeded == 0 {
		targetSeg.Status = "unreachable"
	} else {
		avgMs := *targetSeg.TCPAvgMs
		jitMs := 0.0
		if targetSeg.JitterMs != nil {
			jitMs = *targetSeg.JitterMs
		}
		retransHigh := tcpKernel.Supported && tcpKernel.RetransmitRatePct != nil && *tcpKernel.RetransmitRatePct > 1.0
		if targetSeg.LossPercent > 0 || avgMs > 150 || jitMs > 35 || retransHigh {
			targetSeg.Status = "congested"
		} else if avgMs > 80 || jitMs > 15 || len(slpRtts) == 0 {
			targetSeg.Status = "degraded"
		} else {
			targetSeg.Status = "healthy"
		}
	}

	// Compute overall verdict, actionable recommendations, and structured facts vs conclusions
	checkedAt := time.Now().UTC().Format(time.RFC3339)
	verdict, recs := evaluateDiagnostics(&dnsDiag, &proxySeg, &targetSeg, tcpKernel, req.HypixelOptimization)
	inBytes, outBytes := lite.TrafficCounters()
	traffic := TrafficDiagnostic{TotalIngressBytes: inBytes, TotalEgressBytes: outBytes}
	facts, conclusions := buildDoctorAnalysis(checkedAt, &dnsDiag, &proxySeg, &targetSeg, tcpKernel, traffic, req.HypixelOptimization)

	return DiagnosticReport{
		Source:          "gate_extra",
		OS:              runtime.GOOS + "/" + runtime.GOARCH,
		CheckedAt:       checkedAt,
		DurationMs:      time.Since(startTotal).Milliseconds(),
		DNS:             dnsDiag,
		ProxySegment:    proxySeg,
		TargetSegment:   targetSeg,
		TCPInfo:         *tcpKernel,
		Traffic:         traffic,
		Verdict:         verdict,
		Recommendations: recs,
		Facts:           facts,
		Conclusions:     conclusions,
	}
}

func (lm *ListenerManager) checkProxySegment(ctx context.Context, listenAddr string) ProxySegmentDiagnostic {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" {
		return ProxySegmentDiagnostic{
			ListenAddr: lm.primaryAddr,
			Active:     lm.started,
			Status:     ternaryStr(lm.started, "healthy", "stopped"),
			Detail:     "Primary proxy listener",
		}
	}

	norm, host, port, err := config.NormalizeListenAddr(trimmed)
	if err != nil {
		return ProxySegmentDiagnostic{
			ListenAddr: trimmed,
			Active:     false,
			Status:     "unreachable",
			Detail:     err.Error(),
		}
	}

	lm.mu.Lock()
	ml, exists := lm.listeners[norm]
	var activeConns int64
	var lastErr string
	if exists && ml != nil {
		activeConns = ml.activeConns.Load()
		if p := ml.lastErr.Load(); p != nil {
			lastErr = *p
		}
	}
	lm.mu.Unlock()

	if !exists {
		return ProxySegmentDiagnostic{
			ListenAddr: norm,
			Active:     false,
			Status:     "stopped",
			Detail:     "Listener is not currently active",
		}
	}
	if lastErr != "" {
		return ProxySegmentDiagnostic{
			ListenAddr:        norm,
			Active:            false,
			ActiveConnections: activeConns,
			Status:            "unreachable",
			Detail:            lastErr,
		}
	}

	// Probe local accept RTT to verify the listener socket responds promptly
	probeHost := host
	if probeHost == "0.0.0.0" || probeHost == "::" || probeHost == "" {
		probeHost = "127.0.0.1"
	}
	dialCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	t0 := time.Now()
	var d net.Dialer
	c, dialErr := d.DialContext(dialCtx, "tcp", net.JoinHostPort(probeHost, strconv.Itoa(port)))
	rtt := round1(float64(time.Since(t0).Microseconds()) / 1000.0)
	cancel()
	if dialErr != nil {
		return ProxySegmentDiagnostic{
			ListenAddr:        norm,
			Active:            false,
			ActiveConnections: activeConns,
			Status:            "unreachable",
			Detail:            dialErr.Error(),
		}
	}
	_ = c.Close()

	status := "healthy"
	if rtt > 20 {
		status = "degraded"
	}
	return ProxySegmentDiagnostic{
		ListenAddr:        norm,
		Active:            true,
		ActiveConnections: activeConns,
		RttMs:             &rtt,
		Status:            status,
	}
}

type slpStatusJSON struct {
	Version struct {
		Name     string `json:"name"`
		Protocol int    `json:"protocol"`
	} `json:"version"`
	Players struct {
		Max    int `json:"max"`
		Online int `json:"online"`
	} `json:"players"`
	Description any            `json:"description"`
	ModInfo     map[string]any `json:"modinfo"`
}

func probeMinecraftSLP(conn net.Conn, host string, port int) (*slpStatusJSON, float64, error) {
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	// Build Handshake (packet 0x00, nextState=1) + Status Request (packet 0x00)
	var hsPayload bytes.Buffer
	_ = util.WriteVarInt(&hsPayload, 0)   // packet ID
	_ = util.WriteVarInt(&hsPayload, 765) // protocol 1.20.4
	_ = util.WriteVarInt(&hsPayload, len(host))
	hsPayload.WriteString(host)
	_ = binary.Write(&hsPayload, binary.BigEndian, uint16(port))
	_ = util.WriteVarInt(&hsPayload, 1) // Status

	var frame bytes.Buffer
	_ = util.WriteVarInt(&frame, hsPayload.Len())
	frame.Write(hsPayload.Bytes())
	// Status Request: len=1, id=0
	frame.Write([]byte{1, 0})

	t0 := time.Now()
	if _, err := conn.Write(frame.Bytes()); err != nil {
		return nil, 0, err
	}

	pktLen, err := util.ReadVarInt(conn)
	if err != nil {
		return nil, 0, err
	}
	if pktLen <= 0 || pktLen > 1024*1024 {
		return nil, 0, fmt.Errorf("invalid SLP packet length: %d", pktLen)
	}
	body := make([]byte, pktLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, 0, err
	}
	slpMs := float64(time.Since(t0).Microseconds()) / 1000.0

	r := bytes.NewReader(body)
	pid, err := util.ReadVarInt(r)
	if err != nil || pid != 0 {
		return nil, slpMs, fmt.Errorf("unexpected SLP packet ID: %d", pid)
	}
	strLen, err := util.ReadVarInt(r)
	if err != nil || strLen < 0 || strLen > r.Len() {
		return nil, slpMs, fmt.Errorf("invalid SLP JSON length")
	}
	jsonBytes := make([]byte, strLen)
	if _, err := io.ReadFull(r, jsonBytes); err != nil {
		return nil, slpMs, err
	}
	var parsed slpStatusJSON
	if err := json.Unmarshal(jsonBytes, &parsed); err != nil {
		return nil, slpMs, err
	}
	return &parsed, slpMs, nil
}

func detectServerBrand(versionName string, modInfo map[string]any) string {
	lower := strings.ToLower(versionName)
	switch {
	case strings.Contains(lower, "neoforge"):
		return "NeoForge"
	case strings.Contains(lower, "forge") || len(modInfo) > 0:
		return "Forge"
	case strings.Contains(lower, "purpur"):
		return "Purpur"
	case strings.Contains(lower, "paper"):
		return "Paper"
	case strings.Contains(lower, "fabric"):
		return "Fabric"
	case strings.Contains(lower, "spigot"):
		return "Spigot"
	case strings.Contains(lower, "velocity"):
		return "Velocity"
	case strings.Contains(lower, "gate"):
		return "Gate"
	case strings.Contains(lower, "bungee"):
		return "BungeeCord"
	case versionName != "":
		return versionName
	default:
		return ""
	}
}

func flattenDescription(desc any) string {
	switch v := desc.(type) {
	case string:
		return v
	case map[string]any:
		var b strings.Builder
		if txt, ok := v["text"].(string); ok {
			b.WriteString(txt)
		}
		if extra, ok := v["extra"].([]any); ok {
			for _, item := range extra {
				b.WriteString(flattenDescription(item))
			}
		}
		return b.String()
	default:
		return ""
	}
}

func evaluateDiagnostics(
	dns *DNSDiagnostic,
	proxySeg *ProxySegmentDiagnostic,
	target *TargetSegmentDiagnostic,
	tcp *TCPKernelInfo,
	hypixelOpt bool,
) (string, []string) {
	recs := []string{}
	if dns.Error != "" {
		recs = append(recs, "DNS resolution failed for target host; verify domain spelling and upstream DNS.")
	} else if dns.LookupMs != nil && *dns.LookupMs > 80 {
		recs = append(recs, fmt.Sprintf("DNS lookup took %.1f ms; consider using an IP address or faster local resolver.", *dns.LookupMs))
	}
	if proxySeg.Status == "unreachable" || proxySeg.Status == "stopped" {
		recs = append(recs, "Proxy listener is not active; ensure Gate Extra is running and the forwarding rule is enabled.")
	}
	if target.Status == "unreachable" {
		recs = append(recs, "Cannot establish TCP connection to source server; check target host/port, firewall rules, and whether the Minecraft server is running.")
	} else {
		if target.LossPercent > 0 {
			recs = append(recs, fmt.Sprintf("%.1f%% of TCP probes failed between Gate Extra and the source server — check network stability or rate limits.", target.LossPercent))
		}
		if target.TCPAvgMs != nil && *target.TCPAvgMs > 150 {
			recs = append(recs, fmt.Sprintf("High average RTT (%.1f ms) between Gate Extra and source server — possible cross-region latency or congestion.", *target.TCPAvgMs))
		}
		if target.JitterMs != nil && *target.JitterMs > 35 {
			recs = append(recs, fmt.Sprintf("High latency jitter (%.1f ms) detected on proxy-to-source link — possible route congestion.", *target.JitterMs))
		}
		if target.SLPAvgMs == nil {
			recs = append(recs, "TCP connected but Minecraft Server List Ping did not respond; verify the target port is a Minecraft Java server and PROXY Protocol settings match.")
		}
		if tcp.Supported && tcp.RetransmitRatePct != nil && *tcp.RetransmitRatePct > 1.0 {
			recs = append(recs, fmt.Sprintf("Elevated Linux TCP retransmit rate (%.2f%%) detected on backend socket.", *tcp.RetransmitRatePct))
		}
		if strings.Contains(strings.ToLower(dns.Host), "hypixel") && !hypixelOpt {
			recs = append(recs, "Target appears to be Hypixel; enable Hypixel Optimization on this route for handshake host/port rewrite and SRV resolution.")
		}
	}

	verdict := "healthy"
	if target.Status == "unreachable" || proxySeg.Status == "unreachable" {
		verdict = "unreachable"
	} else if target.Status == "congested" {
		verdict = "congested"
	} else if target.Status == "degraded" || proxySeg.Status == "degraded" || proxySeg.Status == "stopped" {
		verdict = "degraded"
	}
	return verdict, recs
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func ternaryStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// buildDoctorAnalysis separates directly measured facts from inferred conclusions.
// Invariant: throughput counters alone NEVER produce a bandwidth-throttling conclusion;
// bandwidth/queue/congestion conclusions require corroborating RTT/jitter/retrans/queue facts.
func buildDoctorAnalysis(
	measuredAt string,
	dns *DNSDiagnostic,
	proxySeg *ProxySegmentDiagnostic,
	target *TargetSegmentDiagnostic,
	tcp *TCPKernelInfo,
	traffic TrafficDiagnostic,
	hypixelOpt bool,
) ([]DiagnosticFact, []DiagnosticConclusion) {
	facts := make([]DiagnosticFact, 0, 16)
	addFact := func(id, category, metric string, val any, unit string) {
		facts = append(facts, DiagnosticFact{
			ID:         id,
			Category:   category,
			Metric:     metric,
			Value:      val,
			Unit:       unit,
			MeasuredAt: measuredAt,
			Source:     "measured",
		})
	}

	// DNS facts
	if dns.LookupMs != nil {
		addFact("dns.lookup_ms", "dns", "dns_lookup_latency", *dns.LookupMs, "ms")
	}
	addFact("dns.resolved_count", "dns", "dns_resolved_ip_count", len(dns.ResolvedIPs), "count")
	if dns.Error != "" {
		addFact("dns.error", "dns", "dns_error", dns.Error, "")
	}
	if dns.SRVRecord != "" {
		addFact("dns.srv_record", "dns", "minecraft_srv_record", dns.SRVRecord, "")
	}

	// Proxy segment (client -> proxy) facts
	addFact("proxy.status", "proxy", "listener_status", proxySeg.Status, "")
	addFact("proxy.active_conns", "proxy", "listener_active_connections", proxySeg.ActiveConnections, "count")
	if proxySeg.RttMs != nil {
		addFact("proxy.rtt_ms", "proxy", "listener_local_rtt", *proxySeg.RttMs, "ms")
	}

	// Target segment (proxy -> backend) facts
	addFact("target.loss_pct", "target", "tcp_probe_loss", target.LossPercent, "%")
	addFact("target.succeeded", "target", "tcp_probe_succeeded", target.Succeeded, "count")
	if target.TCPAvgMs != nil {
		addFact("target.tcp_avg_ms", "target", "backend_tcp_rtt_avg", *target.TCPAvgMs, "ms")
	}
	if target.JitterMs != nil {
		addFact("target.jitter_ms", "target", "backend_tcp_jitter", *target.JitterMs, "ms")
	}
	if target.SLPAvgMs != nil {
		addFact("slp.avg_ms", "slp", "minecraft_slp_latency", *target.SLPAvgMs, "ms")
	} else {
		addFact("slp.responded", "slp", "minecraft_slp_responded", false, "")
	}

	// Kernel TCP_INFO facts
	addFact("tcp.kernel_supported", "tcp", "kernel_tcp_info_supported", tcp.Supported, "")
	if tcp.Supported {
		if tcp.KernelRttMs != nil {
			addFact("tcp.kernel_rtt_ms", "tcp", "kernel_tcp_rtt", *tcp.KernelRttMs, "ms")
		}
		if tcp.RetransmitRatePct != nil {
			addFact("tcp.retrans_rate_pct", "tcp", "kernel_retransmit_rate", *tcp.RetransmitRatePct, "%")
		}
		if tcp.SendQueueBytes != nil {
			addFact("tcp.send_queue_bytes", "tcp", "kernel_send_queue_bytes", *tcp.SendQueueBytes, "bytes")
		}
		if tcp.SndCwnd != nil {
			addFact("tcp.snd_cwnd", "tcp", "kernel_snd_cwnd", *tcp.SndCwnd, "packets")
		}
	}

	// Traffic facts (informational measured counters only)
	addFact("traffic.ingress_bytes", "traffic", "total_ingress_bytes", traffic.TotalIngressBytes, "bytes")
	addFact("traffic.egress_bytes", "traffic", "total_egress_bytes", traffic.TotalEgressBytes, "bytes")

	conclusions := make([]DiagnosticConclusion, 0, 8)
	addConclusion := func(id, severity, confidence, summary string, basis []string, rec string) {
		conclusions = append(conclusions, DiagnosticConclusion{
			ID:             id,
			Severity:       severity,
			Confidence:     confidence,
			Summary:        summary,
			BasisFactIDs:   basis,
			Recommendation: rec,
		})
	}

	// 1. DNS anomaly
	if dns.Error != "" {
		addConclusion(
			"dns_resolution_failed",
			"error",
			"high",
			fmt.Sprintf("DNS resolution failed for %s: %s", dns.Host, dns.Error),
			[]string{"dns.error", "dns.resolved_count"},
			"Verify the backend domain name, upstream DNS resolver reachability, or use an IP address.",
		)
	} else if dns.LookupMs != nil && *dns.LookupMs > 80 {
		addConclusion(
			"dns_slow_lookup",
			"warn",
			"high",
			fmt.Sprintf("DNS lookup latency is elevated (%.1f ms).", *dns.LookupMs),
			[]string{"dns.lookup_ms"},
			"Enable DNS caching (dnsTTL) or configure a faster local DNS resolver.",
		)
	}

	// 2. Client -> Proxy segment issue
	if proxySeg.Status == "unreachable" || proxySeg.Status == "stopped" {
		addConclusion(
			"proxy_listener_unavailable",
			"error",
			"high",
			fmt.Sprintf("Client-to-proxy listener %s is %s.", proxySeg.ListenAddr, proxySeg.Status),
			[]string{"proxy.status"},
			"Verify the listener is enabled and not blocked by local port conflicts or firewall rules.",
		)
	} else if proxySeg.RttMs != nil && *proxySeg.RttMs > 20 {
		addConclusion(
			"proxy_segment_slow_accept",
			"warn",
			"medium",
			fmt.Sprintf("Local proxy accept latency is elevated (%.1f ms); host CPU or socket backlog may be under pressure.", *proxySeg.RttMs),
			[]string{"proxy.rtt_ms", "proxy.active_conns"},
			"Check proxy host CPU saturation and OS file-descriptor / somaxconn limits.",
		)
	}

	// 3. Proxy -> Backend unreachable / timeout
	if target.Succeeded == 0 {
		basis := []string{"target.succeeded", "target.loss_pct"}
		if strings.Contains(strings.ToLower(target.Error), "timeout") || strings.Contains(strings.ToLower(target.Error), "deadline") {
			addConclusion(
				"backend_timeout",
				"error",
				"high",
				"All TCP dial probes to the backend timed out.",
				basis,
				"Check firewall rules, routing/outbound reachability, and backend availability.",
			)
		} else {
			addConclusion(
				"backend_unreachable",
				"error",
				"high",
				"Backend is unreachable from Gate Extra.",
				basis,
				"Verify target host/port, backend process state, and outbound proxy connectivity.",
			)
		}
		return facts, conclusions
	}

	// 4. Retransmit anomaly (Linux TCP_INFO)
	retransHigh := tcp.Supported && tcp.RetransmitRatePct != nil && *tcp.RetransmitRatePct > 1.0
	if retransHigh {
		addConclusion(
			"tcp_retransmit_anomaly",
			"warn",
			"high",
			fmt.Sprintf("Elevated TCP retransmission rate (%.2f%%) measured on the proxy-to-backend socket.", *tcp.RetransmitRatePct),
			[]string{"tcp.kernel_supported", "tcp.retrans_rate_pct"},
			"Indicates packet loss or route instability between Gate Extra and the backend; benchmark alternate outbounds.",
		)
	}

	// 5. Send-queue backlog (Linux TIOCOUTQ / unacked)
	sendQueueHigh := tcp.Supported && tcp.SendQueueBytes != nil && *tcp.SendQueueBytes > 65536
	if sendQueueHigh {
		basis := []string{"tcp.kernel_supported", "tcp.send_queue_bytes"}
		if tcp.SndCwnd != nil {
			basis = append(basis, "tcp.snd_cwnd")
		}
		addConclusion(
			"tcp_send_queue_backlog",
			"warn",
			"high",
			fmt.Sprintf("Kernel TCP send queue backlog detected (%d bytes queued).", *tcp.SendQueueBytes),
			basis,
			"Backend receive pace or uplink bandwidth is constraining socket drain; inspect backend tick rate and uplink utilization.",
		)
	}

	// 6. Proxy -> Backend congestion / bandwidth bottleneck (requires corroborated latency/loss/retrans/queue evidence)
	highRTT := target.TCPAvgMs != nil && *target.TCPAvgMs > 150
	highJitter := target.JitterMs != nil && *target.JitterMs > 35
	if target.LossPercent > 0 || (highRTT && highJitter) || (retransHigh && (highRTT || sendQueueHigh)) {
		basis := []string{"target.loss_pct"}
		if target.TCPAvgMs != nil {
			basis = append(basis, "target.tcp_avg_ms")
		}
		if target.JitterMs != nil {
			basis = append(basis, "target.jitter_ms")
		}
		if retransHigh {
			basis = append(basis, "tcp.retrans_rate_pct")
		}
		if sendQueueHigh {
			basis = append(basis, "tcp.send_queue_bytes")
		}
		addConclusion(
			"backend_link_congestion",
			"warn",
			"medium",
			"Measured probe loss, latency jitter, or TCP queue/retransmit signals indicate proxy-to-backend link congestion.",
			basis,
			"Use Route Benchmark to compare alternate outbounds or closer relay regions.",
		)
	}

	// 7. Minecraft SLP failure despite TCP success
	if target.SLPAvgMs == nil {
		addConclusion(
			"minecraft_slp_failed",
			"warn",
			"high",
			"TCP connection succeeded but Minecraft Server List Ping did not return a valid status packet.",
			[]string{"target.succeeded", "slp.responded"},
			"Confirm the target port serves Minecraft Java Edition and that PROXY Protocol settings match the backend.",
		)
	}

	// 8. Healthy baseline conclusion if no warnings/errors were emitted
	if len(conclusions) == 0 {
		basis := []string{"proxy.status", "target.succeeded", "target.loss_pct"}
		if target.TCPAvgMs != nil {
			basis = append(basis, "target.tcp_avg_ms")
		}
		if target.SLPAvgMs != nil {
			basis = append(basis, "slp.avg_ms")
		}
		addConclusion(
			"path_healthy",
			"info",
			"high",
			"Proxy listener and proxy-to-backend Minecraft path are healthy with no measured anomalies.",
			basis,
			"",
		)
	}

	_ = hypixelOpt
	return facts, conclusions
}
