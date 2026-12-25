package lite

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"

	"go.minekube.com/gate/pkg/edition/java/lite/config"
	"go.minekube.com/gate/pkg/edition/java/proto/packet"
	"go.minekube.com/gate/pkg/util/netutil"
)

func TestProxyProtocolMode_EffectiveAndBackwardsCompat(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }

	rOff := &config.Route{}
	if rOff.EffectiveProxyProtocolMode() != config.ProxyProtocolOff || rOff.ShouldSendProxyProtocol() || rOff.ShouldReceiveProxyProtocol() {
		t.Fatalf("expected off by default, got mode=%q", rOff.EffectiveProxyProtocolMode())
	}

	rLegacy := &config.Route{ProxyProtocol: true}
	if rLegacy.EffectiveProxyProtocolMode() != config.ProxyProtocolSend || !rLegacy.ShouldSendProxyProtocol() || rLegacy.ShouldReceiveProxyProtocol() {
		t.Fatalf("expected legacy ProxyProtocol=true to map to send, got mode=%q", rLegacy.EffectiveProxyProtocolMode())
	}

	rBoth := &config.Route{ProxyProtocolMode: config.ProxyProtocolBoth}
	if !rBoth.ShouldSendProxyProtocol() || !rBoth.ShouldReceiveProxyProtocol() {
		t.Fatalf("expected both send and receive for mode=both")
	}

	rHypixelBoth := &config.Route{ProxyProtocolMode: config.ProxyProtocolBoth, HypixelOptimization: true}
	if rHypixelBoth.ShouldSendProxyProtocol() {
		t.Fatalf("expected HypixelOptimization to suppress outbound PROXY protocol send")
	}
	if !rHypixelBoth.ShouldReceiveProxyProtocol() {
		t.Fatalf("expected HypixelOptimization to still allow inbound PROXY protocol receive when mode=both")
	}

	if !rOff.GetPreserveHandshakeSuffix() {
		t.Fatalf("expected PreserveHandshakeSuffix to default to true")
	}
	rStrip := &config.Route{PreserveHandshakeSuffix: boolPtr(false)}
	if rStrip.GetPreserveHandshakeSuffix() {
		t.Fatalf("expected explicit PreserveHandshakeSuffix=false to return false")
	}
}

func TestProxyProtocol_SendAndReceiveRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	trusted, err := netutil.ParseTrustedNetworks([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatalf("parse trusted: %v", err)
	}

	gotRemoteCh := make(chan string, 1)
	gotPayloadCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		wrapped := WrapConnProxyProtocolReceive(conn, config.ProxyProtocolReceive, trusted, 2*time.Second)
		buf := make([]byte, 16)
		n, err := wrapped.Read(buf)
		if err != nil {
			return
		}
		gotRemoteCh <- wrapped.RemoteAddr().String()
		gotPayloadCh <- string(buf[:n])
	}()

	clientConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer clientConn.Close()

	spoofedSrc := &net.TCPAddr{IP: net.ParseIP("203.0.113.42"), Port: 54321}
	if err := WriteProxyProtocolHeader(clientConn, spoofedSrc, config.ProxyProtocolSend, false); err != nil {
		t.Fatalf("WriteProxyProtocolHeader: %v", err)
	}
	if _, err := clientConn.Write([]byte("HELLO")); err != nil {
		t.Fatalf("write payload: %v", err)
	}

	select {
	case gotAddr := <-gotRemoteCh:
		if gotAddr != "203.0.113.42:54321" {
			t.Fatalf("expected parsed PROXY source addr 203.0.113.42:54321, got %q", gotAddr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for parsed remote addr")
	}
	select {
	case gotPayload := <-gotPayloadCh:
		if gotPayload != "HELLO" {
			t.Fatalf("expected payload HELLO, got %q", gotPayload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for payload")
	}
}

func TestProxyProtocol_UntrustedPeerRejected(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	// Trust only 10.0.0.0/8 so 127.0.0.1 is untrusted.
	trusted, _ := netutil.ParseTrustedNetworks([]string{"10.0.0.0/8"})

	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		wrapped := WrapConnProxyProtocolReceive(conn, config.ProxyProtocolBoth, trusted, 2*time.Second)
		buf := make([]byte, 8)
		_, readErr := wrapped.Read(buf)
		errCh <- readErr
	}()

	clientConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer clientConn.Close()

	hdr := proxyproto.HeaderProxyFromAddrs(1,
		&net.TCPAddr{IP: net.ParseIP("198.51.100.7"), Port: 12345},
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 25565},
	)
	_, _ = hdr.WriteTo(clientConn)
	_, _ = clientConn.Write([]byte("X"))

	select {
	case readErr := <-errCh:
		if readErr == nil {
			t.Fatal("expected error rejecting forged PROXY header from untrusted peer")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for rejection")
	}
}

func TestParseProxyProtocolHeader(t *testing.T) {
	var buf bytes.Buffer
	hdr := proxyproto.HeaderProxyFromAddrs(2,
		&net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 44444},
		&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 25565},
	)
	if _, err := hdr.WriteTo(&buf); err != nil {
		t.Fatalf("write header: %v", err)
	}
	parsed, err := ParseProxyProtocolHeader(bufio.NewReader(&buf))
	if err != nil {
		t.Fatalf("ParseProxyProtocolHeader: %v", err)
	}
	if parsed.SourceAddr.String() != "192.0.2.10:44444" {
		t.Fatalf("unexpected source addr: %s", parsed.SourceAddr.String())
	}
}

func TestSplitAndRewriteHandshakeSuffixPreservation(t *testing.T) {
	cases := []struct {
		name           string
		input          string
		newHost        string
		preserveSuffix bool
		wantHost       string
		wantSuffix     string
		wantRewritten  string
	}{
		{
			name:           "Vanilla plain",
			input:          "play.example.com",
			newHost:        "backend.internal",
			preserveSuffix: true,
			wantHost:       "play.example.com",
			wantSuffix:     "",
			wantRewritten:  "backend.internal",
		},
		{
			name:           "Vanilla trailing dot",
			input:          "play.example.com.",
			newHost:        "backend.internal",
			preserveSuffix: true,
			wantHost:       "play.example.com",
			wantSuffix:     "",
			wantRewritten:  "backend.internal",
		},
		{
			name:           "Forge FML1",
			input:          "play.example.com\x00FML\x00",
			newHost:        "backend.internal",
			preserveSuffix: true,
			wantHost:       "play.example.com",
			wantSuffix:     "\x00FML\x00",
			wantRewritten:  "backend.internal\x00FML\x00",
		},
		{
			name:           "Forge FML2",
			input:          "play.example.com\x00FML2\x00",
			newHost:        "mc.hypixel.net",
			preserveSuffix: true,
			wantHost:       "play.example.com",
			wantSuffix:     "\x00FML2\x00",
			wantRewritten:  "mc.hypixel.net\x00FML2\x00",
		},
		{
			name:           "Forge FML3",
			input:          "play.example.com\x00FML3\x00",
			newHost:        "backend.internal",
			preserveSuffix: true,
			wantHost:       "play.example.com",
			wantSuffix:     "\x00FML3\x00",
			wantRewritten:  "backend.internal\x00FML3\x00",
		},
		{
			name:           "NeoForge token",
			input:          "play.example.com\x00FORGE\x00",
			newHost:        "backend.internal",
			preserveSuffix: true,
			wantHost:       "play.example.com",
			wantSuffix:     "\x00FORGE\x00",
			wantRewritten:  "backend.internal\x00FORGE\x00",
		},
		{
			name:           "Paper/Fabric Bungee forwarding token",
			input:          "play.example.com\x001.2.3.4\x00550e8400e29b41d4a716446655440000",
			newHost:        "backend.internal",
			preserveSuffix: true,
			wantHost:       "play.example.com",
			wantSuffix:     "\x001.2.3.4\x00550e8400e29b41d4a716446655440000",
			wantRewritten:  "backend.internal\x001.2.3.4\x00550e8400e29b41d4a716446655440000",
		},
		{
			name:           "Minecraft 26.4+ query properties",
			input:          "play.example.com?_o=orig.example.com:25565&_id=abc",
			newHost:        "backend.internal",
			preserveSuffix: true,
			wantHost:       "play.example.com",
			wantSuffix:     "?_o=orig.example.com:25565&_id=abc",
			wantRewritten:  "backend.internal?_o=orig.example.com:25565&_id=abc",
		},
		{
			name:           "Strip suffix when preserveSuffix=false",
			input:          "play.example.com\x00FML2\x00",
			newHost:        "backend.internal",
			preserveSuffix: false,
			wantHost:       "play.example.com",
			wantSuffix:     "\x00FML2\x00",
			wantRewritten:  "backend.internal",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotHost, gotSuffix := SplitHandshakeAddress(tc.input)
			if gotHost != tc.wantHost || gotSuffix != tc.wantSuffix {
				t.Fatalf("SplitHandshakeAddress(%q) = (%q, %q), want (%q, %q)",
					tc.input, gotHost, gotSuffix, tc.wantHost, tc.wantSuffix)
			}
			gotRewritten := RewriteHandshakeAddress(tc.input, tc.newHost, tc.preserveSuffix)
			if gotRewritten != tc.wantRewritten {
				t.Fatalf("RewriteHandshakeAddress = %q, want %q", gotRewritten, tc.wantRewritten)
			}
		})
	}
}

func TestRewriteHandshakeForRoute_HypixelAndAuthSafety(t *testing.T) {
	h := &packet.Handshake{
		ProtocolVersion: 767,
		ServerAddress:   "proxy.northline.mc\x00FML2\x00",
		Port:            25599,
		NextStatus:      2,
	}
	route := &config.Route{
		Host:                []string{"*"},
		Backend:             []string{"mc.hypixel.net:25565"},
		HypixelOptimization: true,
		TCPShieldRealIP:     true, // must be ignored under HypixelOptimization
	}
	srcAddr := &net.TCPAddr{IP: net.ParseIP("198.51.100.5"), Port: 50000}

	modified := RewriteHandshakeForRoute(h, route, "mc.hypixel.net", 25565, srcAddr)
	if !modified {
		t.Fatal("expected handshake to be modified")
	}
	if h.ServerAddress != "mc.hypixel.net\x00FML2\x00" {
		t.Fatalf("unexpected ServerAddress: %q", h.ServerAddress)
	}
	if h.Port != 25565 {
		t.Fatalf("expected port 25565, got %d", h.Port)
	}
	if h.ProtocolVersion != 767 || h.NextStatus != 2 {
		t.Fatalf("handshake protocol/nextStatus must never be altered: proto=%d next=%d", h.ProtocolVersion, h.NextStatus)
	}
}

func TestBuildStatusOverrideResponse(t *testing.T) {
	// Disabled returns nil
	resp, err := BuildStatusOverrideResponse(&config.StatusOverrideConfig{Enabled: false}, 767)
	if err != nil || resp != nil {
		t.Fatalf("expected (nil, nil) when disabled, got (%v, %v)", resp, err)
	}

	fav := "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
	resp, err = BuildStatusOverrideResponse(&config.StatusOverrideConfig{
		Enabled:       true,
		MOTD:          "§bNorthlineMC §7Proxy",
		VersionName:   "Gate Extra 1.21",
		Protocol:      0, // inherit client protocol
		MaxPlayers:    500,
		OnlinePlayers: 42,
		Favicon:       fav,
	}, 767)
	if err != nil {
		t.Fatalf("BuildStatusOverrideResponse error: %v", err)
	}
	if resp == nil || resp.Status == "" {
		t.Fatal("expected non-empty status response")
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(resp.Status), &parsed); err != nil {
		t.Fatalf("invalid status JSON: %v", err)
	}
	ver := parsed["version"].(map[string]any)
	if ver["name"] != "Gate Extra 1.21" || int(ver["protocol"].(float64)) != 767 {
		t.Fatalf("unexpected version block: %+v", ver)
	}
	players := parsed["players"].(map[string]any)
	if int(players["online"].(float64)) != 42 || int(players["max"].(float64)) != 500 {
		t.Fatalf("unexpected players block: %+v", players)
	}
	if parsed["favicon"] != fav {
		t.Fatalf("expected favicon to match")
	}
}

func TestBuildMaintenanceStatusResponse(t *testing.T) {
	global := &config.MaintenanceConfig{
		Enabled:           true,
		MOTD:              "§cGlobal Maintenance",
		VersionName:       "Offline",
		DisconnectMessage: "Global maintenance in progress.",
	}
	routeOverride := &config.MaintenanceConfig{
		Enabled:           true,
		MOTD:              "§eRoute Maintenance",
		VersionName:       "Updating",
		DisconnectMessage: "This line is updating.",
	}

	// Route-level takes precedence over global
	resp, err := BuildMaintenanceStatusResponse(global, routeOverride, 767)
	if err != nil {
		t.Fatalf("BuildMaintenanceStatusResponse error: %v", err)
	}
	if resp == nil || !strings.Contains(resp.Status, "Route Maintenance") {
		t.Fatalf("expected route maintenance MOTD, got %+v", resp)
	}
	if !strings.Contains(resp.Status, `"Updating"`) {
		t.Fatalf("expected versionName Updating, got %s", resp.Status)
	}
	if msg := MaintenanceDisconnectMessage(global, routeOverride); msg != "This line is updating." {
		t.Fatalf("unexpected disconnect message: %q", msg)
	}

	// Global fallback when route is disabled
	resp2, err := BuildMaintenanceStatusResponse(global, &config.MaintenanceConfig{Enabled: false}, 767)
	if err != nil || resp2 == nil || !strings.Contains(resp2.Status, "Global Maintenance") {
		t.Fatalf("expected global maintenance MOTD, got (%v, %v)", resp2, err)
	}

	// Neither enabled -> nil
	resp3, err := BuildMaintenanceStatusResponse(nil, nil, 767)
	if err != nil || resp3 != nil {
		t.Fatalf("expected (nil, nil) when maintenance disabled")
	}
}

// Verify WriteProxyProtocolHeader is a no-op when mode=off or hypixelOptimization=true.
func TestWriteProxyProtocolHeader_NoOpModes(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	src := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}
	if err := WriteProxyProtocolHeader(c1, src, config.ProxyProtocolOff, false); err != nil {
		t.Fatalf("off mode should not error: %v", err)
	}
	if err := WriteProxyProtocolHeader(c1, src, config.ProxyProtocolSend, true); err != nil {
		t.Fatalf("hypixel mode should suppress send without error: %v", err)
	}
	_ = c1.Close()
	b, _ := io.ReadAll(c2)
	if len(b) != 0 {
		t.Fatalf("expected 0 bytes written, got %d", len(b))
	}
}
