package lite

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/pires/go-proxyproto"
	"go.minekube.com/common/minecraft/component"

	"go.minekube.com/gate/pkg/edition/java/internal/protoutil"
	"go.minekube.com/gate/pkg/edition/java/lite/config"
	"go.minekube.com/gate/pkg/edition/java/ping"
	"go.minekube.com/gate/pkg/edition/java/proto/packet"
	"go.minekube.com/gate/pkg/gate/proto"
	"go.minekube.com/gate/pkg/util/componentutil"
	"go.minekube.com/gate/pkg/util/favicon"
	"go.minekube.com/gate/pkg/util/netutil"
)

const defaultProxyProtocolReadTimeout = 10 * time.Second

// WrapConnProxyProtocolReceive wraps an incoming client connection to parse an
// inbound PROXY protocol (v1/v2) header when mode is "receive" or "both".
//
// Only peers in trusted are allowed to supply a PROXY header (proxyproto.USE);
// untrusted peers sending forged headers are rejected (proxyproto.REJECT), while
// normal Minecraft clients sending no header pass through unaffected.
// When mode is "off" or "send", conn is returned unchanged.
func WrapConnProxyProtocolReceive(
	conn net.Conn,
	mode config.ProxyProtocolMode,
	trusted netutil.TrustedNetworks,
	readHeaderTimeout time.Duration,
) net.Conn {
	if mode != config.ProxyProtocolReceive && mode != config.ProxyProtocolBoth {
		return conn
	}
	if readHeaderTimeout <= 0 {
		readHeaderTimeout = defaultProxyProtocolReadTimeout
	}
	policy := proxyproto.REJECT
	if trusted != nil && trusted.Contains(conn.RemoteAddr()) {
		policy = proxyproto.USE
	}
	return proxyproto.NewConn(conn,
		proxyproto.WithPolicy(policy),
		proxyproto.SetReadHeaderTimeout(readHeaderTimeout),
	)
}

// WrapConnProxyProtocolReceiveAllowAll wraps conn with proxyproto.USE when mode
// is "receive" or "both". Intended for controlled internal hops or tests where
// every upstream peer is trusted.
func WrapConnProxyProtocolReceiveAllowAll(
	conn net.Conn,
	mode config.ProxyProtocolMode,
	readHeaderTimeout time.Duration,
) net.Conn {
	if mode != config.ProxyProtocolReceive && mode != config.ProxyProtocolBoth {
		return conn
	}
	if readHeaderTimeout <= 0 {
		readHeaderTimeout = defaultProxyProtocolReadTimeout
	}
	return proxyproto.NewConn(conn,
		proxyproto.WithPolicy(proxyproto.USE),
		proxyproto.SetReadHeaderTimeout(readHeaderTimeout),
	)
}

// WriteProxyProtocolHeader writes a PROXY protocol header to dst when mode is
// "send" or "both" and hypixelOptimization is false.
// Hypixel rejects PROXY protocol headers, so hypixelOptimization always suppresses it.
func WriteProxyProtocolHeader(
	dst net.Conn,
	srcAddr net.Addr,
	mode config.ProxyProtocolMode,
	hypixelOptimization bool,
) error {
	if hypixelOptimization {
		return nil
	}
	if mode != config.ProxyProtocolSend && mode != config.ProxyProtocolBoth {
		return nil
	}
	if dst == nil || srcAddr == nil {
		return fmt.Errorf("cannot write proxy protocol header with nil conn or srcAddr")
	}
	header := protoutil.ProxyHeader(srcAddr, dst.RemoteAddr())
	if _, err := header.WriteTo(dst); err != nil {
		return fmt.Errorf("failed to write proxy protocol header to backend: %w", err)
	}
	return nil
}

// ParseProxyProtocolHeader reads and parses a PROXY protocol v1/v2 header from r.
func ParseProxyProtocolHeader(r *bufio.Reader) (*proxyproto.Header, error) {
	if r == nil {
		return nil, fmt.Errorf("nil reader")
	}
	return proxyproto.Read(r)
}

// SplitHandshakeAddress splits a Minecraft handshake ServerAddress into its
// clean hostname (trimmed of trailing DNS root dots) and any trailing protocol
// suffix.
//
// Supported suffixes preserved verbatim:
//   - Forge / NeoForge: "\x00FML\x00", "\x00FML2\x00", "\x00FML3\x00", "\x00FORGE\x00", "\x00NEOFORGE\x00"
//   - BungeeCord / Paper / Fabric IP forwarding tokens: "\x00<ip>\x00<uuid>..."
//   - TCPShield RealIP separator: "///<clientIP>///<timestamp>..."
//   - Minecraft 26.4+ query properties: "?_o=original:port&_id=..."
func SplitHandshakeAddress(serverAddress string) (host string, suffix string) {
	cutIdx := len(serverAddress)

	if idx := strings.Index(serverAddress, forgeSeparator); idx >= 0 && idx < cutIdx {
		cutIdx = idx
	}
	if idx := strings.Index(serverAddress, tcpShieldRealIPSeparator); idx >= 0 && idx < cutIdx {
		cutIdx = idx
	}
	if idx := strings.Index(serverAddress, queryPropertiesSeparator); idx >= 0 && idx < cutIdx {
		cutIdx = idx
	}

	rawHost := serverAddress[:cutIdx]
	suffix = serverAddress[cutIdx:]
	host = strings.Trim(rawHost, ".")
	return host, suffix
}

// RewriteHandshakeAddress replaces the hostname portion of serverAddress with
// newHost. When preserveSuffix is true, all trailing Forge/NeoForge/Fabric/Paper/26.4+
// suffixes are kept intact; when false, the suffix is stripped.
func RewriteHandshakeAddress(serverAddress, newHost string, preserveSuffix bool) string {
	cleanNewHost := strings.Trim(strings.TrimSpace(newHost), ".")
	if cleanNewHost == "" {
		return serverAddress
	}
	_, suffix := SplitHandshakeAddress(serverAddress)
	if preserveSuffix {
		return cleanNewHost + suffix
	}
	return cleanNewHost
}

// RewriteHandshakeForRoute applies route-level handshake mutations (virtual host
// rewriting, suffix preservation, Hypixel target host/port rewrite, and TCPShield
// RealIP) strictly on the initial Handshake packet.
//
// It never alters ProtocolVersion, NextStatus, or any subsequent auth/login/play
// packets. Returns true if the Handshake packet was modified and its raw
// PacketContext payload must be re-encoded.
func RewriteHandshakeForRoute(
	handshake *packet.Handshake,
	route *config.Route,
	targetHost string,
	targetPort int,
	srcAddr net.Addr,
) bool {
	if handshake == nil || route == nil {
		return false
	}

	modified := false
	preserveSuffix := route.GetPreserveHandshakeSuffix()

	if route.ModifyVirtualHost || route.HypixelOptimization {
		currentHost, suffix := SplitHandshakeAddress(handshake.ServerAddress)
		backendHost := strings.Trim(strings.TrimSpace(targetHost), ".")
		if backendHost != "" {
			desired := backendHost
			if preserveSuffix {
				desired = backendHost + suffix
			}
			// Rewrite if host differs (case-insensitive) OR if suffix is being stripped.
			if !strings.EqualFold(currentHost, backendHost) || (!preserveSuffix && suffix != "") {
				handshake.ServerAddress = desired
				modified = true
			}
		}

		// ZBProxy-style Hypixel optimization: Hypixel validates the handshake
		// port as well as ServerAddress; rewrite to the resolved target port
		// without touching login/encryption/game packets.
		if route.HypixelOptimization && targetPort > 0 && handshake.Port != targetPort {
			handshake.Port = targetPort
			modified = true
		}
	}

	// Hypixel rejects TCPShield headers; only apply when HypixelOptimization is off.
	if route.GetTCPShieldRealIP() && !route.HypixelOptimization && srcAddr != nil && IsTCPShieldRealIP(handshake.ServerAddress) {
		handshake.ServerAddress = TCPShieldRealIP(handshake.ServerAddress, srcAddr)
		modified = true
	}

	return modified
}

// UpdateHandshakeContext re-encodes handshake into pc.Payload.
func UpdateHandshakeContext(pc *proto.PacketContext, h *packet.Handshake) {
	update(pc, h)
}

// BuildStatusOverrideResponse constructs a custom Lite Server List Ping
// StatusResponse from StatusOverrideConfig. Returns (nil, nil) when disabled.
func BuildStatusOverrideResponse(
	cfg *config.StatusOverrideConfig,
	clientProtocol proto.Protocol,
) (*packet.StatusResponse, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, nil
	}

	protoNum := clientProtocol
	if cfg.Protocol != 0 {
		protoNum = proto.Protocol(cfg.Protocol)
	}
	versionName := strings.TrimSpace(cfg.VersionName)
	if versionName == "" {
		versionName = "Gate Extra"
	}

	desc := parseMOTDComponent(protoNum, cfg.MOTD, "A Minecraft Server")

	online := cfg.OnlinePlayers
	if online < 0 {
		online = 0
	}
	maxPlayers := cfg.MaxPlayers
	if maxPlayers < 0 {
		maxPlayers = 0
	}

	pong := &ping.ServerPing{
		Version: ping.Version{
			Protocol: protoNum,
			Name:     versionName,
		},
		Players: &ping.Players{
			Online: online,
			Max:    maxPlayers,
		},
		Description: desc,
	}
	if fav := normalizeFavicon(cfg.Favicon); fav != "" {
		pong.Favicon = fav
	}

	encoded, err := json.Marshal(pong)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal statusOverride response: %w", err)
	}
	return &packet.StatusResponse{Status: string(encoded)}, nil
}

// EffectiveMaintenance returns the active MaintenanceConfig if either routeCfg
// or globalCfg is enabled. Route-level maintenance takes precedence when enabled.
func EffectiveMaintenance(globalCfg, routeCfg *config.MaintenanceConfig) *config.MaintenanceConfig {
	if routeCfg != nil && routeCfg.Enabled {
		return routeCfg
	}
	if globalCfg != nil && globalCfg.Enabled {
		return globalCfg
	}
	return nil
}

// BuildMaintenanceStatusResponse builds an offline Maintenance Mode SLP response.
// Returns (nil, nil) when maintenance mode is not active.
func BuildMaintenanceStatusResponse(
	globalCfg, routeCfg *config.MaintenanceConfig,
	clientProtocol proto.Protocol,
) (*packet.StatusResponse, error) {
	active := EffectiveMaintenance(globalCfg, routeCfg)
	if active == nil {
		return nil, nil
	}

	versionName := strings.TrimSpace(active.VersionName)
	if versionName == "" {
		versionName = "Maintenance"
	}

	// Protocol -1 is the standard Minecraft convention for offline/maintenance
	// status so the client displays the custom VersionName badge cleanly.
	desc := parseMOTDComponent(clientProtocol, active.MOTD, "§eServer is currently under maintenance.")

	pong := &ping.ServerPing{
		Version: ping.Version{
			Protocol: -1,
			Name:     versionName,
		},
		Players: &ping.Players{
			Online: 0,
			Max:    0,
		},
		Description: desc,
	}
	if fav := normalizeFavicon(active.Favicon); fav != "" {
		pong.Favicon = fav
	}

	encoded, err := json.Marshal(pong)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal maintenance status response: %w", err)
	}
	return &packet.StatusResponse{Status: string(encoded)}, nil
}

// MaintenanceDisconnectMessage returns the configured disconnect message for
// active maintenance mode, or a sensible default.
func MaintenanceDisconnectMessage(globalCfg, routeCfg *config.MaintenanceConfig) string {
	active := EffectiveMaintenance(globalCfg, routeCfg)
	if active != nil && strings.TrimSpace(active.DisconnectMessage) != "" {
		return active.DisconnectMessage
	}
	return "Server is currently under maintenance. Please try again later."
}

func parseMOTDComponent(protocol proto.Protocol, raw, fallback string) component.Component {
	text := strings.TrimSpace(raw)
	if text == "" {
		text = fallback
	}
	if c, err := componentutil.ParseComponent(protocol, text); err == nil && c != nil {
		return c
	}
	return &component.Text{Content: text}
}

func normalizeFavicon(raw string) favicon.Favicon {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	return favicon.Favicon(trimmed)
}
