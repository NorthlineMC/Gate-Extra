package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/edition/java/lite"
	"go.minekube.com/gate/pkg/edition/java/proto/util"
	"go.minekube.com/gate/pkg/util/configutil"
)

func startMockSLPServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock slp: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				// Read Handshake frame
				l1, err := util.ReadVarInt(conn)
				if err != nil || l1 <= 0 {
					return
				}
				if _, err := io.CopyN(io.Discard, conn, int64(l1)); err != nil {
					return
				}
				// Read Status Request frame
				l2, err := util.ReadVarInt(conn)
				if err != nil || l2 <= 0 {
					return
				}
				if _, err := io.CopyN(io.Discard, conn, int64(l2)); err != nil {
					return
				}
				// Write Status Response
				statusJSON, _ := json.Marshal(map[string]any{
					"version":     map[string]any{"name": "Paper 1.21.4", "protocol": 769},
					"players":     map[string]any{"max": 100, "online": 5},
					"description": map[string]any{"text": "Mock MC Server"},
				})
				var body bytes.Buffer
				_ = util.WriteVarInt(&body, 0)
				_ = util.WriteVarInt(&body, len(statusJSON))
				body.Write(statusJSON)

				var frame bytes.Buffer
				_ = util.WriteVarInt(&frame, body.Len())
				frame.Write(body.Bytes())
				_, _ = conn.Write(frame.Bytes())
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestInsightsTrackerLifecycleAndHistory(t *testing.T) {
	tr := NewInsightsTracker()
	tr.SetStatusProvider(func() (bool, bool, int64, int64) {
		return true, false, 7, 2
	})

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	h := tr.TrackConnection("line-1", "127.0.0.1:25565", "127.0.0.1:50001", "play.example.com", 765, c1)
	h.SetBackend("127.0.0.1:25566", "direct", 12*time.Millisecond, c2)
	h.AddTraffic(1024, 2048)

	conns := tr.Connections()
	if conns.Total != 1 || len(conns.Connections) != 1 {
		t.Fatalf("expected 1 active connection, got %d", conns.Total)
	}
	if conns.Connections[0].IngressBytes != 1024 || conns.Connections[0].EgressBytes != 2048 {
		t.Fatalf("unexpected traffic bytes: %+v", conns.Connections[0])
	}
	if runtime.GOOS != "linux" && conns.Connections[0].ClientTCP.KernelSupported {
		t.Fatalf("expected honest KernelSupported=false on %s", runtime.GOOS)
	}

	tr.SampleNow()
	tr.SampleNow()
	hist := tr.History("1m")
	if hist.Range != "1m" || len(hist.Points) != 2 {
		t.Fatalf("unexpected history: range=%q len=%d", hist.Range, len(hist.Points))
	}

	h.Close("client_closed")
	ov := tr.Overview()
	if ov.ActiveConnections != 0 || ov.TotalConnections != 1 {
		t.Fatalf("unexpected overview counts: active=%d total=%d", ov.ActiveConnections, ov.TotalConnections)
	}
	if ov.DisconnectReasons["client_closed"] != 1 {
		t.Fatalf("expected disconnect reason client_closed=1, got %v", ov.DisconnectReasons)
	}
	if !ov.Draining || ov.SecurityBlockedTotal != 7 || ov.AnomalyCount != 2 {
		t.Fatalf("unexpected overview status flags: %+v", ov)
	}
}

func TestHealthCheckerTCPAndSLPThresholds(t *testing.T) {
	slpAddr, stopSLP := startMockSLPServer(t)
	defer stopSLP()

	// Find a closed port for unhealthy backend
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tmp: %v", err)
	}
	deadAddr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	hc := NewHealthChecker(lite.NewOutboundManager(nil))
	hc.UpdateConfig(&config.HealthCheckConfig{
		Enabled:            true,
		Mode:               config.HealthCheckModeSLP,
		Interval:           configutil.Duration(time.Second),
		Timeout:            configutil.Duration(500 * time.Millisecond),
		UnhealthyThreshold: 2,
		HealthyThreshold:   1,
	}, []config.ListenerConfig{
		{
			ID:             "ha-line",
			Enabled:        true,
			Listen:         "127.0.0.1:25590",
			Backend:        []string{deadAddr},
			BackupBackends: []string{slpAddr},
		},
	})

	hc.ProbeAllNow(context.Background())
	// After 1 failure (< threshold 2), deadAddr is degraded but still healthy
	if !hc.IsHealthy(deadAddr) {
		t.Fatalf("expected deadAddr still healthy after 1 failure (threshold=2)")
	}
	hc.ProbeAllNow(context.Background())
	// After 2 failures, deadAddr must be unhealthy, while slpAddr is healthy
	if hc.IsHealthy(deadAddr) {
		t.Fatalf("expected deadAddr unhealthy after 2 failures")
	}
	if !hc.IsHealthy(slpAddr) {
		t.Fatalf("expected slpAddr healthy")
	}

	snap := hc.Snapshot()
	if len(snap.Backends) != 2 {
		t.Fatalf("expected 2 backends in snapshot, got %d", len(snap.Backends))
	}
}

func TestRouteBenchmarkRecommendsReachableOutbound(t *testing.T) {
	slpAddr, stopSLP := startMockSLPServer(t)
	defer stopSLP()

	lm := NewListenerManager(nil)
	lm.OutboundManager().Update([]lite.OutboundSpec{
		{Name: "broken-proxy", Type: "socks5", Address: "127.0.0.1:1", DialTimeout: 200 * time.Millisecond},
	})

	res := lm.RunRouteBenchmark(context.Background(), RouteBenchmarkRequest{
		Target:    slpAddr,
		Outbounds: []string{"broken-proxy", "direct"},
		Samples:   2,
	})
	if res.RecommendedOutbound == nil || *res.RecommendedOutbound != "direct" {
		t.Fatalf("expected recommendedOutbound=direct, got %v (candidates=%+v)", res.RecommendedOutbound, res.Candidates)
	}
	if len(res.Candidates) != 2 || !res.Candidates[0].Reachable || res.Candidates[0].SLPAvgMs == nil {
		t.Fatalf("unexpected benchmark candidates: %+v", res.Candidates)
	}
}

func TestDoctorFactsVsConclusionsNoFalseThrottling(t *testing.T) {
	// High throughput with healthy RTT/loss must NOT claim throttling
	avg := 15.0
	jit := 2.0
	slp := 18.0
	facts, conclusions := buildDoctorAnalysis(
		time.Now().UTC().Format(time.RFC3339),
		&DNSDiagnostic{Host: "127.0.0.1", ResolvedIPs: []string{"127.0.0.1"}},
		&ProxySegmentDiagnostic{ListenAddr: "127.0.0.1:25565", Active: true, Status: "healthy"},
		&TargetSegmentDiagnostic{Samples: 4, Succeeded: 4, Failed: 0, LossPercent: 0, TCPAvgMs: &avg, JitterMs: &jit, SLPAvgMs: &slp, Status: "healthy"},
		&TCPKernelInfo{Supported: false},
		TrafficDiagnostic{TotalIngressBytes: 999999999, TotalEgressBytes: 999999999},
		false,
	)
	if len(facts) == 0 {
		t.Fatalf("expected measured facts")
	}
	for _, f := range facts {
		if f.Source != "measured" {
			t.Fatalf("fact %s has non-measured source %q", f.ID, f.Source)
		}
	}
	if len(conclusions) != 1 || conclusions[0].ID != "path_healthy" {
		t.Fatalf("expected only path_healthy conclusion, got %+v", conclusions)
	}

	// Elevated retransmits + send queue backlog must emit specific conclusions with basisFactIds
	retrans := 3.5
	sq := int64(131072)
	_, badConclusions := buildDoctorAnalysis(
		time.Now().UTC().Format(time.RFC3339),
		&DNSDiagnostic{Host: "127.0.0.1", ResolvedIPs: []string{"127.0.0.1"}},
		&ProxySegmentDiagnostic{ListenAddr: "127.0.0.1:25565", Active: true, Status: "healthy"},
		&TargetSegmentDiagnostic{Samples: 4, Succeeded: 4, Failed: 0, LossPercent: 0, TCPAvgMs: &avg, JitterMs: &jit, SLPAvgMs: &slp, Status: "congested"},
		&TCPKernelInfo{Supported: true, RetransmitRatePct: &retrans, SendQueueBytes: &sq},
		TrafficDiagnostic{},
		false,
	)
	foundRetrans := false
	foundQueue := false
	for _, c := range badConclusions {
		if c.ID == "tcp_retransmit_anomaly" && len(c.BasisFactIDs) > 0 {
			foundRetrans = true
		}
		if c.ID == "tcp_send_queue_backlog" && len(c.BasisFactIDs) > 0 {
			foundQueue = true
		}
	}
	if !foundRetrans || !foundQueue {
		t.Fatalf("expected retransmit and send-queue conclusions, got %+v", badConclusions)
	}
}

func TestListenerManagerDrainingAndAtomicConfigApply(t *testing.T) {
	lm := NewListenerManager(nil)

	st := lm.DrainingState()
	if st.Draining || st.StartedAt != nil {
		t.Fatalf("expected draining initially off: %+v", st)
	}
	st = lm.SetDraining(DrainUpdateRequest{Draining: true, TimeoutSeconds: 45, Reason: "upgrade"})
	if !st.Draining || st.StartedAt == nil || st.TimeoutSeconds != 45 || st.Reason != "upgrade" {
		t.Fatalf("unexpected draining enabled state: %+v", st)
	}
	st = lm.SetDraining(DrainUpdateRequest{Draining: false})
	if st.Draining || st.StartedAt != nil {
		t.Fatalf("expected draining disabled: %+v", st)
	}

	// ApplyExtraConfig updates outbounds, maintenance, and APIAuth cleanly
	_, err := lm.ApplyExtraConfig(config.ExtraConfig{
		Outbounds: []config.OutboundConfig{
			{Name: "relay-1", Type: config.OutboundTypeDirect, IPFamily: config.IPFamilyIPv4},
		},
		Maintenance: &config.MaintenanceConfig{Enabled: true, MOTD: "Maintenance"},
		APIAuth:     &config.APIAuthConfig{Enabled: true, Token: "secret-token"},
	})
	if err != nil {
		t.Fatalf("ApplyExtraConfig failed: %v", err)
	}
	if !lm.IsMaintenanceActive() {
		t.Fatalf("expected maintenance active")
	}
	if lm.APIAuthConfig().Token != "secret-token" {
		t.Fatalf("expected APIAuth token updated")
	}
	if _, ok := lm.OutboundManager().Get("relay-1"); !ok {
		t.Fatalf("expected relay-1 outbound registered")
	}
}
