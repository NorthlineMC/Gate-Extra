//go:build linux

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/robinbraemer/event"
	"github.com/stretchr/testify/require"

	"go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/edition/java/lite"
	"go.minekube.com/gate/pkg/edition/java/proto/util"
	"go.minekube.com/gate/pkg/internal/connwrap"
	connectiontelemetry "go.minekube.com/gate/pkg/telemetry/connection"
)

func dialLoopbackTCPPair(t *testing.T) (client *net.TCPConn, server *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan net.Conn, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr == nil {
			accepted <- c
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	var s net.Conn
	select {
	case s = <-accepted:
		t.Cleanup(func() { _ = s.Close() })
	case <-time.After(3 * time.Second):
		t.Fatal("timed out accepting loopback tcp pair")
	}

	// Exchange a small payload so the kernel initializes TCP_INFO RTT & cwnd fields.
	_, err = c.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(s, buf)
	require.NoError(t, err)
	_, err = s.Write([]byte("pong"))
	require.NoError(t, err)
	_, err = io.ReadFull(c, buf)
	require.NoError(t, err)

	return c.(*net.TCPConn), s.(*net.TCPConn)
}

func assertKernelSegmentMetrics(t *testing.T, label string, m TcpSegmentMetrics) {
	t.Helper()
	require.True(t, m.KernelSupported, "%s: expected kernelSupported=true on Linux", label)
	require.NotNil(t, m.RttMs, "%s: expected non-nil rttMs", label)
	require.GreaterOrEqual(t, *m.RttMs, 0.0, "%s: rttMs must be >= 0", label)
	require.NotNil(t, m.SndCwnd, "%s: expected non-nil sndCwnd", label)
	require.Greater(t, *m.SndCwnd, int64(0), "%s: sndCwnd must be > 0", label)
	require.NotNil(t, m.SndMss, "%s: expected non-nil sndMss", label)
	require.Greater(t, *m.SndMss, int64(0), "%s: sndMss must be > 0", label)
	require.NotNil(t, m.SendQueueBytes, "%s: expected non-nil sendQueueBytes", label)
	require.GreaterOrEqual(t, *m.SendQueueBytes, int64(0), "%s: sendQueueBytes must be >= 0", label)
	require.NotNil(t, m.RecvQueueBytes, "%s: expected non-nil recvQueueBytes", label)
	require.GreaterOrEqual(t, *m.RecvQueueBytes, int64(0), "%s: recvQueueBytes must be >= 0", label)
}

func assertTCPKernelInfo(t *testing.T, label string, info *TCPKernelInfo) {
	t.Helper()
	require.NotNil(t, info, "%s: expected non-nil TCPKernelInfo", label)
	require.True(t, info.Supported, "%s: expected supported=true on Linux", label)
	require.NotNil(t, info.KernelRttMs, "%s: expected non-nil kernelRttMs", label)
	require.GreaterOrEqual(t, *info.KernelRttMs, 0.0, "%s: kernelRttMs must be >= 0", label)
	require.NotNil(t, info.SndCwnd, "%s: expected non-nil sndCwnd", label)
	require.Greater(t, *info.SndCwnd, int64(0), "%s: sndCwnd must be > 0", label)
	require.NotNil(t, info.SndMss, "%s: expected non-nil sndMss", label)
	require.Greater(t, *info.SndMss, int64(0), "%s: sndMss must be > 0", label)
	require.NotNil(t, info.SendQueueBytes, "%s: expected non-nil sendQueueBytes", label)
	require.GreaterOrEqual(t, *info.SendQueueBytes, int64(0), "%s: sendQueueBytes must be >= 0", label)
	require.NotNil(t, info.RecvQueueBytes, "%s: expected non-nil recvQueueBytes", label)
	require.GreaterOrEqual(t, *info.RecvQueueBytes, int64(0), "%s: recvQueueBytes must be >= 0", label)
}

func TestLinuxKernelTCPInfo_WrappedAndRawConnections(t *testing.T) {
	clientRaw, _ := dialLoopbackTCPPair(t)
	backendRaw, _ := dialLoopbackTCPPair(t)

	// Build the full production wrapper stack:
	// connwrap.Conn -> telemetryWireConn -> proxyproto.Conn -> TrackedConn -> *net.TCPConn
	trackedClient := connectiontelemetry.Wrap(clientRaw)
	ppConn := proxyproto.NewConn(trackedClient)
	wireCarrier := telemetryWireConn{Conn: ppConn, wire: trackedClient}
	wrappedClient := &connwrap.Conn{Conn: wireCarrier}

	trackedBackend := connectiontelemetry.Wrap(backendRaw)

	// 1. Verify inspectTCPInfo works across every wrapper layer.
	for name, conn := range map[string]net.Conn{
		"raw":           clientRaw,
		"tracked":       trackedClient,
		"proxyproto":    ppConn,
		"telemetryWire": wireCarrier,
		"connwrap":      wrappedClient,
	} {
		assertTCPKernelInfo(t, "inspectTCPInfo/"+name, inspectTCPInfo(conn))
		assertKernelSegmentMetrics(t, "inspectSegmentTCP/"+name, inspectSegmentTCP(conn))
	}

	// 2. Verify InsightsTracker reports live Linux kernel metrics on wrapped proxy conns.
	tracker := NewInsightsTracker()
	ctx, cancel := context.WithCancel(context.Background())
	tracker.Start(ctx)
	t.Cleanup(func() {
		cancel()
		tracker.Stop()
	})

	handle := tracker.TrackConnection("test-listener", "127.0.0.1:25565", clientRaw.RemoteAddr().String(), "play.example.test", 765, wrappedClient)
	handle.SetBackend(backendRaw.RemoteAddr().String(), "direct", 2*time.Millisecond, trackedBackend)

	connsResp := tracker.Connections()
	require.Equal(t, 1, connsResp.Total)
	assertKernelSegmentMetrics(t, "insights.clientTcp", connsResp.Connections[0].ClientTCP)
	assertKernelSegmentMetrics(t, "insights.backendTcp", connsResp.Connections[0].BackendTCP)

	overview := tracker.Overview()
	require.Equal(t, int64(1), overview.ActiveConnections)
	require.NotNil(t, overview.AvgClientRttMs)
	require.NotNil(t, overview.AvgBackendRttMs)

	handle.Close("normal_eof")
	require.Equal(t, int64(0), tracker.Overview().ActiveConnections)
}

func TestLinuxKernelRunNetworkDiagnostics_RealLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				hsLen, err := util.ReadVarInt(c)
				if err != nil || hsLen <= 0 {
					return
				}
				hs := make([]byte, hsLen)
				if _, err := io.ReadFull(c, hs); err != nil {
					return
				}
				reqLen, err := util.ReadVarInt(c)
				if err != nil || reqLen <= 0 {
					return
				}
				req := make([]byte, reqLen)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				respJSON, _ := json.Marshal(map[string]any{
					"version":     map[string]any{"name": "Paper 1.21.1", "protocol": 767},
					"players":     map[string]any{"max": 100, "online": 3},
					"description": map[string]any{"text": "Linux Kernel Diagnostics"},
				})
				var payload bytes.Buffer
				_ = util.WriteVarInt(&payload, 0)
				_ = util.WriteVarInt(&payload, len(respJSON))
				payload.Write(respJSON)
				var pkt bytes.Buffer
				_ = util.WriteVarInt(&pkt, payload.Len())
				pkt.Write(payload.Bytes())
				_, _ = c.Write(pkt.Bytes())
			}(conn)
		}
	}()

	lm := NewListenerManager(nil)
	report := lm.RunNetworkDiagnostics(context.Background(), DiagnosticRequest{
		Target:  ln.Addr().String(),
		Samples: 3,
	})

	require.Equal(t, 3, report.TargetSegment.Succeeded)
	require.Equal(t, 0, report.TargetSegment.Failed)
	assertTCPKernelInfo(t, "RunNetworkDiagnostics", &report.TCPInfo)
}

func TestLinuxListenerManager_MultiPortHotReloadAndCleanShutdown(t *testing.T) {
	lite.ResetPingCache()
	t.Cleanup(lite.ResetPingCache)

	portA := reserveTCPAddress(t)
	portB := reserveTCPAddress(t)
	portC := reserveTCPAddress(t)

	backendA := newEchoBackend(t)
	backendB := newEchoBackend(t)
	backendC := newEchoBackend(t)

	cfg := config.DefaultConfig
	cfg.Bind = reserveTCPAddress(t)
	cfg.Quota.Connections.Enabled = false
	cfg.PacketLimiter.PacketsPerSecond = -1
	cfg.PacketLimiter.BytesPerSecond = -1

	events := event.New(event.WithRecoverPanic(false))
	ready := make(chan struct{})
	unsub := event.Subscribe(events, 0, func(*ReadyEvent) {
		select {
		case <-ready:
		default:
			close(ready)
		}
	})
	t.Cleanup(unsub)

	p, err := New(Options{Config: &cfg, EventMgr: events})
	require.NoError(t, err)
	p.SetInitialExtraListeners([]config.ListenerConfig{
		{
			ID:      "line-a",
			Name:    "Line A",
			Enabled: true,
			Listen:  portA,
			Hosts:   []string{"a.example.test"},
			Backend: []string{backendA.Addr()},
		},
		{
			ID:      "line-b",
			Name:    "Line B",
			Enabled: true,
			Listen:  portB,
			Hosts:   []string{"b.example.test"},
			Backend: []string{backendB.Addr()},
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Start(ctx) }()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("proxy exited prematurely: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("proxy did not become ready")
	}

	// Verify both initial ports are bound and accepting connections.
	for _, addr := range []string{portA, portB} {
		conn, dialErr := net.DialTimeout("tcp", addr, 2*time.Second)
		require.NoError(t, dialErr, "expected listener %s to accept", addr)
		_ = conn.Close()
	}

	// Hot-reload: keep portA (updated backend), stop portB, start portC.
	diff, err := p.ApplyExtraListeners([]config.ListenerConfig{
		{
			ID:      "line-a",
			Name:    "Line A Updated",
			Enabled: true,
			Listen:  portA,
			Hosts:   []string{"a.example.test"},
			Backend: []string{backendC.Addr()},
		},
		{
			ID:      "line-c",
			Name:    "Line C",
			Enabled: true,
			Listen:  portC,
			Hosts:   []string{"c.example.test"},
			Backend: []string{backendC.Addr()},
		},
	})
	require.NoError(t, err)
	require.Contains(t, diff.Started, portC)
	require.Contains(t, diff.Stopped, portB)
	require.Contains(t, diff.Updated, portA)

	// Verify portB is immediately released (0 leaked sockets).
	reboundB, err := net.Listen("tcp", portB)
	require.NoError(t, err, "portB must be released immediately after hot-reload removal")
	_ = reboundB.Close()

	// Verify portC is active.
	connC, err := net.DialTimeout("tcp", portC, 2*time.Second)
	require.NoError(t, err, "expected newly hot-reloaded listener portC to accept")
	_ = connC.Close()

	// Trigger clean shutdown (equivalent to SIGTERM/SIGINT cancelling root ctx).
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not shut down cleanly")
	}

	// Verify all remaining ports (portA, portC, primary bind) are cleanly released (0 leaked ports).
	for _, addr := range []string{portA, portC, cfg.Bind} {
		ln, bindErr := net.Listen("tcp", addr)
		require.NoError(t, bindErr, "port %s must be released cleanly on shutdown", addr)
		_ = ln.Close()
	}
}
