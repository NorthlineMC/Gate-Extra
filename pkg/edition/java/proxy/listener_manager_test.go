package proxy

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/robinbraemer/event"
	"github.com/stretchr/testify/require"
	"go.minekube.com/common/minecraft/component"
	"go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/edition/java/lite"
	liteconfig "go.minekube.com/gate/pkg/edition/java/lite/config"
	"go.minekube.com/gate/pkg/edition/java/ping"
	"go.minekube.com/gate/pkg/util/configutil"
)

func startTestProxyWithExtra(t *testing.T, initialExtra []config.ListenerConfig) (*Proxy, string) {
	t.Helper()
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
	p.SetInitialExtraListeners(initialExtra)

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

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("proxy did not stop cleanly")
		}
	})

	return p, cfg.Bind
}

func TestMultiPortAndSinglePortMultiDomainForwarding(t *testing.T) {
	lite.ResetPingCache()
	t.Cleanup(lite.ResetPingCache)

	// Two independent listen ports:
	// - portA handles single-port multi-domain routing (exact, wildcard, catch-all)
	// - portB handles independent direct port forwarding + status/SLP + fallback
	portA := reserveTCPAddress(t)
	portB := reserveTCPAddress(t)

	backendExact := newEchoBackend(t)
	backendWildcard := newEchoBackend(t)
	backendDefault := newEchoBackend(t)
	backendPortB := newEchoBackend(t)
	statusBackend := newStatusBackend(t)
	defer statusBackend.Close()

	// Intentionally put "*" first in config to verify specificity sorting
	// (exact > partial wildcard > "*").
	initial := []config.ListenerConfig{
		{
			ID:      "port-a-default",
			Name:    "Default Catchall",
			Enabled: true,
			Listen:  portA,
			Hosts:   []string{"*"},
			Backend: []string{backendDefault.Addr()},
		},
		{
			ID:      "port-a-wildcard",
			Name:    "Wildcard Example",
			Enabled: true,
			Listen:  portA,
			Hosts:   []string{"*.example.test"},
			Backend: []string{backendWildcard.Addr()},
		},
		{
			ID:      "port-a-exact",
			Name:    "Exact Survival",
			Enabled: true,
			Listen:  portA,
			Hosts:   []string{"survival.example.test"},
			Backend: []string{backendExact.Addr()},
		},
		{
			ID:      "port-a-status",
			Name:    "Status Domain",
			Enabled: true,
			Listen:  portA,
			Hosts:   []string{"status.example.test"},
			Backend: []string{statusBackend.Addr()},
		},
		{
			ID:      "port-b-direct",
			Name:    "Port B Direct",
			Enabled: true,
			Listen:  portB,
			Hosts:   []string{"*"},
			Backend: []string{backendPortB.Addr()},
			Fallback: &liteconfig.Status{
				MOTD:    &configutil.Component{Value: &component.Text{Content: "PortB Fallback"}},
				Version: ping.Version{Name: "Gate Extra", Protocol: 765},
			},
		},
	}

	p, _ := startTestProxyWithExtra(t, initial)

	// 1. Single-port multi-domain on portA:
	cExact := openLitePipe(t, portA, "survival.example.test")
	defer cExact.Close()
	backendExact.WaitAccepted(t)
	requireEcho(t, cExact, "hello-exact")

	cWild := openLitePipe(t, portA, "creative.example.test")
	defer cWild.Close()
	backendWildcard.WaitAccepted(t)
	requireEcho(t, cWild, "hello-wildcard")

	cDef := openLitePipe(t, portA, "other.domain.net")
	defer cDef.Close()
	backendDefault.WaitAccepted(t)
	requireEcho(t, cDef, "hello-default")

	// 2. SLP status ping on portA -> statusBackend:
	statusJSON, err := statusPing(portA, "status.example.test", 765)
	require.NoError(t, err)
	require.Contains(t, statusJSON, "765")

	// 3. Independent portB forwarding simultaneously:
	cPortB := openLitePipe(t, portB, "any.host.local")
	defer cPortB.Close()
	backendPortB.WaitAccepted(t)
	requireEcho(t, cPortB, "hello-port-b")

	// Verify runtime snapshot shows both sockets cleanly.
	snap := p.ListenerManager().Snapshot()
	require.Equal(t, "gate_extra", snap.Engine)
	require.True(t, snap.HotReloadSupported)
	require.Len(t, snap.Listeners, 2)
}

func TestIncrementalHotReloadPreservesUnaffectedListenersAndSwapsRoutesInPlace(t *testing.T) {
	lite.ResetPingCache()
	t.Cleanup(lite.ResetPingCache)

	portA := reserveTCPAddress(t)
	portB := reserveTCPAddress(t)
	portC := reserveTCPAddress(t)

	backendA := newEchoBackend(t)
	backendB1 := newEchoBackend(t)
	backendB2 := newEchoBackend(t)
	backendC := newEchoBackend(t)

	initial := []config.ListenerConfig{
		{
			ID:      "line-a",
			Name:    "Port A",
			Enabled: true,
			Listen:  portA,
			Hosts:   []string{"*"},
			Backend: []string{backendA.Addr()},
		},
		{
			ID:      "line-b",
			Name:    "Port B",
			Enabled: true,
			Listen:  portB,
			Hosts:   []string{"b.example.test"},
			Backend: []string{backendB1.Addr()},
		},
	}

	p, _ := startTestProxyWithExtra(t, initial)

	// Open persistent sessions on both portA and portB before hot-reloads.
	liveA := openLitePipe(t, portA, "a.example.test")
	defer liveA.Close()
	backendA.WaitAccepted(t)
	requireEcho(t, liveA, "a-initial")

	liveB := openLitePipe(t, portB, "b.example.test")
	defer liveB.Close()
	backendB1.WaitAccepted(t)
	requireEcho(t, liveB, "b-initial")

	// Step 1: Add portC without touching portA or portB.
	step1 := append(append([]config.ListenerConfig(nil), initial...), config.ListenerConfig{
		ID:      "line-c",
		Name:    "Port C",
		Enabled: true,
		Listen:  portC,
		Hosts:   []string{"*"},
		Backend: []string{backendC.Addr()},
	})
	diff1, err := p.ApplyExtraListeners(step1)
	require.NoError(t, err)
	require.Equal(t, []string{portC}, diff1.Started)
	require.Empty(t, diff1.Stopped)
	require.Empty(t, diff1.Updated)
	require.ElementsMatch(t, []string{portA, portB}, diff1.Unaffected)

	// Existing sessions on portA and portB stay alive; portC works immediately.
	requireEcho(t, liveA, "a-after-add-c")
	requireEcho(t, liveB, "b-after-add-c")
	connC := openLitePipe(t, portC, "c.example.test")
	defer connC.Close()
	backendC.WaitAccepted(t)
	requireEcho(t, connC, "c-live")

	// Step 2: Update portB's backend in-place (atomic route swap, NO socket restart).
	step2 := make([]config.ListenerConfig, len(step1))
	copy(step2, step1)
	step2[1].Backend = []string{backendB2.Addr()}
	diff2, err := p.ApplyExtraListeners(step2)
	require.NoError(t, err)
	require.Empty(t, diff2.Started)
	require.Empty(t, diff2.Stopped)
	require.Equal(t, []string{portB}, diff2.Updated)
	require.ElementsMatch(t, []string{portA, portC}, diff2.Unaffected)

	// Old session on portB (to backendB1) stays alive; NEW session on portB routes to backendB2!
	requireEcho(t, liveB, "b-old-session-still-alive")
	newB := openLitePipe(t, portB, "b.example.test")
	defer newB.Close()
	backendB2.WaitAccepted(t)
	requireEcho(t, newB, "b-new-backend")

	// Step 3: Disable portC -> ONLY portC stops; portA and portB stay completely unaffected.
	step3 := make([]config.ListenerConfig, len(step2))
	copy(step3, step2)
	step3[2].Enabled = false
	diff3, err := p.ApplyExtraListeners(step3)
	require.NoError(t, err)
	require.Empty(t, diff3.Started)
	require.Equal(t, []string{portC}, diff3.Stopped)
	require.ElementsMatch(t, []string{portA, portB}, diff3.Unaffected)

	// portC is now closed (dial fails), while portA and portB remain live.
	_, dialErr := net.DialTimeout("tcp", portC, 300*time.Millisecond)
	require.Error(t, dialErr, "disabled portC should no longer accept connections")
	requireEcho(t, liveA, "a-after-stop-c")
	requireEcho(t, newB, "b-after-stop-c")

	// Step 4: Attempting to bind an already-occupied port fails cleanly with zero impact on portA/portB.
	occupier, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer occupier.Close()

	step4 := append(append([]config.ListenerConfig(nil), step3...), config.ListenerConfig{
		ID:      "line-conflict",
		Name:    "Occupied Port",
		Enabled: true,
		Listen:  occupier.Addr().String(),
		Hosts:   []string{"*"},
		Backend: []string{backendC.Addr()},
	})
	_, err = p.ApplyExtraListeners(step4)
	require.Error(t, err)
	requireEcho(t, liveA, "a-after-failed-bind")
	requireEcho(t, newB, "b-after-failed-bind")
}
