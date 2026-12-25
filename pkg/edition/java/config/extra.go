package config

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	liteconfig "go.minekube.com/gate/pkg/edition/java/lite/config"
	"go.minekube.com/gate/pkg/util/configutil"
	"go.minekube.com/gate/pkg/util/netutil"
)

// OutboundType identifies how Gate Extra dials upstream backends.
type OutboundType string

const (
	OutboundTypeDirect      OutboundType = "direct"
	OutboundTypeSOCKS5      OutboundType = "socks5"
	OutboundTypeHTTPConnect OutboundType = "http_connect"
)

// IPFamily controls IPv4/IPv6 selection when dialing outbounds.
type IPFamily string

const (
	IPFamilyAuto      IPFamily = "auto"
	IPFamilyIPv4      IPFamily = "ipv4"
	IPFamilyIPv6      IPFamily = "ipv6"
	IPFamilyDualStack IPFamily = "dual_stack"
)

// OutboundSelectionStrategy selects among multiple candidate outbounds for new connections.
type OutboundSelectionStrategy string

const (
	OutboundStrategySequential     OutboundSelectionStrategy = "sequential"
	OutboundStrategyLowestLatency  OutboundSelectionStrategy = "lowest_latency"
	OutboundStrategyHighestSuccess OutboundSelectionStrategy = "highest_success"
	OutboundStrategyAuto           OutboundSelectionStrategy = "auto"
)

// ProxyProtocolMode controls inbound and outbound PROXY Protocol handling.
type ProxyProtocolMode string

const (
	ProxyProtocolModeOff     ProxyProtocolMode = "off"
	ProxyProtocolModeSend    ProxyProtocolMode = "send"
	ProxyProtocolModeReceive ProxyProtocolMode = "receive"
	ProxyProtocolModeBoth    ProxyProtocolMode = "both"
)

// HealthCheckMode selects active backend probe mode.
type HealthCheckMode string

const (
	HealthCheckModeTCP HealthCheckMode = "tcp"
	HealthCheckModeSLP HealthCheckMode = "slp"
)

// OutboundConfig defines a named outbound dialer (direct, SOCKS5, or HTTP CONNECT).
type OutboundConfig struct {
	Name          string              `json:"name" yaml:"name"`
	Type          OutboundType        `json:"type" yaml:"type"`
	Address       string              `json:"address,omitempty" yaml:"address,omitempty"`
	Username      string              `json:"username,omitempty" yaml:"username,omitempty"`
	Password      string              `json:"password,omitempty" yaml:"password,omitempty"`
	BindAddress   string              `json:"bindAddress,omitempty" yaml:"bindAddress,omitempty"`
	BindInterface string              `json:"bindInterface,omitempty" yaml:"bindInterface,omitempty"`
	IPFamily      IPFamily            `json:"ipFamily,omitempty" yaml:"ipFamily,omitempty"`
	DialTimeout   configutil.Duration `json:"dialTimeout,omitempty" yaml:"dialTimeout,omitempty"`
	Priority      int                 `json:"priority,omitempty" yaml:"priority,omitempty"`
}

// HealthCheckConfig configures active backend health probing.
type HealthCheckConfig struct {
	Enabled            bool                `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Mode               HealthCheckMode     `json:"mode,omitempty" yaml:"mode,omitempty"`
	Interval           configutil.Duration `json:"interval,omitempty" yaml:"interval,omitempty"`
	Timeout            configutil.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	UnhealthyThreshold int                 `json:"unhealthyThreshold,omitempty" yaml:"unhealthyThreshold,omitempty"`
	HealthyThreshold   int                 `json:"healthyThreshold,omitempty" yaml:"healthyThreshold,omitempty"`
}

// MaintenanceConfig configures global or per-listener maintenance mode.
type MaintenanceConfig struct {
	Enabled           bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	MOTD              string `json:"motd,omitempty" yaml:"motd,omitempty"`
	VersionName       string `json:"versionName,omitempty" yaml:"versionName,omitempty"`
	Favicon           string `json:"favicon,omitempty" yaml:"favicon,omitempty"`
	DisconnectMessage string `json:"disconnectMessage,omitempty" yaml:"disconnectMessage,omitempty"`
}

// StatusOverrideConfig overrides Lite mode Server List Ping responses.
type StatusOverrideConfig struct {
	Enabled       bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	MOTD          string `json:"motd,omitempty" yaml:"motd,omitempty"`
	VersionName   string `json:"versionName,omitempty" yaml:"versionName,omitempty"`
	Protocol      int    `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	MaxPlayers    int    `json:"maxPlayers,omitempty" yaml:"maxPlayers,omitempty"`
	OnlinePlayers int    `json:"onlinePlayers,omitempty" yaml:"onlinePlayers,omitempty"`
	Favicon       string `json:"favicon,omitempty" yaml:"favicon,omitempty"`
}

// RateLimitRule configures a per-IP token bucket rate limiter.
type RateLimitRule struct {
	Enabled    bool    `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	RatePerSec float64 `json:"ratePerSec,omitempty" yaml:"ratePerSec,omitempty"`
	Burst      int     `json:"burst,omitempty" yaml:"burst,omitempty"`
}

// AnomalyDetectionConfig configures automatic burst/handshake-failure anomaly detection and temp-banning.
type AnomalyDetectionConfig struct {
	Enabled                bool                `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	BurstThresholdPerSec   float64             `json:"burstThresholdPerSec,omitempty" yaml:"burstThresholdPerSec,omitempty"`
	HandshakeFailThreshold int                 `json:"handshakeFailThreshold,omitempty" yaml:"handshakeFailThreshold,omitempty"`
	AutoBanDuration        configutil.Duration `json:"autoBanDuration,omitempty" yaml:"autoBanDuration,omitempty"`
}

// LoopProtectionConfig protects against proxy forwarding loops.
type LoopProtectionConfig struct {
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	MaxHops int  `json:"maxHops,omitempty" yaml:"maxHops,omitempty"`
}

// SecurityConfig holds Gate Extra connection security & anti-abuse settings.
type SecurityConfig struct {
	AllowList           []string                `json:"allowList,omitempty" yaml:"allowList,omitempty"`
	DenyList            []string                `json:"denyList,omitempty" yaml:"denyList,omitempty"`
	MaxConnectionsPerIP int                     `json:"maxConnectionsPerIP,omitempty" yaml:"maxConnectionsPerIP,omitempty"`
	NewConnRateLimit    *RateLimitRule          `json:"newConnRateLimit,omitempty" yaml:"newConnRateLimit,omitempty"`
	SLPRateLimit        *RateLimitRule          `json:"slpRateLimit,omitempty" yaml:"slpRateLimit,omitempty"`
	HandshakeTimeout    configutil.Duration     `json:"handshakeTimeout,omitempty" yaml:"handshakeTimeout,omitempty"`
	AnomalyDetection    *AnomalyDetectionConfig `json:"anomalyDetection,omitempty" yaml:"anomalyDetection,omitempty"`
	LoopProtection      *LoopProtectionConfig   `json:"loopProtection,omitempty" yaml:"loopProtection,omitempty"`
}

// APIAuthConfig controls Bearer authentication on /extra/v1/* HTTP endpoints.
type APIAuthConfig struct {
	Enabled                  bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Token                    string `json:"token,omitempty" yaml:"token,omitempty"`
	AllowLoopbackWithoutAuth *bool  `json:"allowLoopbackWithoutAuth,omitempty" yaml:"allowLoopbackWithoutAuth,omitempty"`
}

// EffectiveAllowLoopbackWithoutAuth returns true unless explicitly disabled.
func (a APIAuthConfig) EffectiveAllowLoopbackWithoutAuth() bool {
	if a.AllowLoopbackWithoutAuth == nil {
		return true
	}
	return *a.AllowLoopbackWithoutAuth
}

// ExtraConfig holds Gate Extra multi-listener proxy forwarding, advanced routing,
// HA health checks, maintenance, draining, security, and API auth settings.
type ExtraConfig struct {
	Listeners    []ListenerConfig   `json:"listeners,omitempty" yaml:"listeners,omitempty"`
	Outbounds    []OutboundConfig   `json:"outbounds,omitempty" yaml:"outbounds,omitempty"`
	HealthCheck  *HealthCheckConfig `json:"healthCheck,omitempty" yaml:"healthCheck,omitempty"`
	Maintenance  *MaintenanceConfig `json:"maintenance,omitempty" yaml:"maintenance,omitempty"`
	DrainTimeout configutil.Duration `json:"drainTimeout,omitempty" yaml:"drainTimeout,omitempty"`
	Security     *SecurityConfig    `json:"security,omitempty" yaml:"security,omitempty"`
	APIAuth      *APIAuthConfig     `json:"apiAuth,omitempty" yaml:"apiAuth,omitempty"`
}

// HasAnyConfig reports whether any ExtraConfig section is populated.
func (c ExtraConfig) HasAnyConfig() bool {
	return len(c.Listeners) > 0 ||
		len(c.Outbounds) > 0 ||
		c.HealthCheck != nil ||
		c.Maintenance != nil ||
		c.DrainTimeout > 0 ||
		c.Security != nil ||
		c.APIAuth != nil
}

// EffectiveDrainTimeout returns the configured drain timeout or a 30s default.
func (c ExtraConfig) EffectiveDrainTimeout() time.Duration {
	if c.DrainTimeout > 0 {
		return time.Duration(c.DrainTimeout)
	}
	return 30 * time.Second
}

// Clone deep-copies ExtraConfig.
func (c ExtraConfig) Clone() (ExtraConfig, error) {
	encoded, err := json.Marshal(c)
	if err != nil {
		return ExtraConfig{}, err
	}
	var cloned ExtraConfig
	if err := json.Unmarshal(encoded, &cloned); err != nil {
		return ExtraConfig{}, err
	}
	return cloned, nil
}

// ListenerConfig configures a single proxy forwarding line.
//
// Lines with distinct Listen addresses each run an independent TCP listener.
// Multiple enabled lines sharing the same Listen address share a single TCP
// listener socket and dispatch incoming Minecraft Handshakes by ServerAddress
// (virtual host) matched against Hosts.
type ListenerConfig struct {
	ID                      string                           `json:"id,omitempty" yaml:"id,omitempty"`
	Name                    string                           `json:"name,omitempty" yaml:"name,omitempty"`
	Enabled                 bool                             `json:"enabled" yaml:"enabled"`
	Listen                  string                           `json:"listen" yaml:"listen"`
	Hosts                   configutil.SingleOrMulti[string] `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	Backend                 configutil.SingleOrMulti[string] `json:"backend,omitempty" yaml:"backend,omitempty"`
	BackupBackends          configutil.SingleOrMulti[string] `json:"backupBackends,omitempty" yaml:"backupBackends,omitempty"`
	Weights                 []int                            `json:"weights,omitempty" yaml:"weights,omitempty"`
	Strategy                liteconfig.Strategy              `json:"strategy,omitempty" yaml:"strategy,omitempty"`
	ProxyProtocol           bool                             `json:"proxyProtocol,omitempty" yaml:"proxyProtocol,omitempty"`
	ProxyProtocolMode       ProxyProtocolMode                `json:"proxyProtocolMode,omitempty" yaml:"proxyProtocolMode,omitempty"`
	TCPShieldRealIP         bool                             `json:"tcpShieldRealIP,omitempty" yaml:"tcpShieldRealIP,omitempty"`
	ModifyVirtualHost       bool                             `json:"modifyVirtualHost,omitempty" yaml:"modifyVirtualHost,omitempty"`
	HypixelOptimization     bool                             `json:"hypixelOptimization,omitempty" yaml:"hypixelOptimization,omitempty"`
	PreserveHandshakeSuffix *bool                            `json:"preserveHandshakeSuffix,omitempty" yaml:"preserveHandshakeSuffix,omitempty"`
	CachePingTTL            configutil.Duration              `json:"cachePingTTL,omitempty" yaml:"cachePingTTL,omitempty"`
	Fallback                *liteconfig.Status               `json:"fallback,omitempty" yaml:"fallback,omitempty"`
	Outbound                string                           `json:"outbound,omitempty" yaml:"outbound,omitempty"`
	Outbounds               []string                         `json:"outbounds,omitempty" yaml:"outbounds,omitempty"`
	OutboundStrategy        OutboundSelectionStrategy        `json:"outboundStrategy,omitempty" yaml:"outboundStrategy,omitempty"`
	ResolveSRV              bool                             `json:"resolveSRV,omitempty" yaml:"resolveSRV,omitempty"`
	DNSTTL                  configutil.Duration              `json:"dnsTTL,omitempty" yaml:"dnsTTL,omitempty"`
	HealthCheck             *HealthCheckConfig               `json:"healthCheck,omitempty" yaml:"healthCheck,omitempty"`
	Maintenance             *MaintenanceConfig               `json:"maintenance,omitempty" yaml:"maintenance,omitempty"`
	StatusOverride          *StatusOverrideConfig            `json:"statusOverride,omitempty" yaml:"statusOverride,omitempty"`
}

// EffectiveProxyProtocolMode resolves ProxyProtocolMode with backwards compatibility for ProxyProtocol.
func (l *ListenerConfig) EffectiveProxyProtocolMode() ProxyProtocolMode {
	if l.HypixelOptimization {
		return ProxyProtocolModeOff
	}
	if l.ProxyProtocolMode != "" {
		return l.ProxyProtocolMode
	}
	if l.ProxyProtocol {
		return ProxyProtocolModeSend
	}
	return ProxyProtocolModeOff
}

// EffectivePreserveHandshakeSuffix returns true unless explicitly set to false.
func (l *ListenerConfig) EffectivePreserveHandshakeSuffix() bool {
	if l.PreserveHandshakeSuffix == nil {
		return true
	}
	return *l.PreserveHandshakeSuffix
}

// EffectiveOutbounds returns the ordered candidate outbound names for this listener.
func (l *ListenerConfig) EffectiveOutbounds() []string {
	if len(l.Outbounds) > 0 {
		out := make([]string, 0, len(l.Outbounds))
		for _, name := range l.Outbounds {
			if trimmed := strings.TrimSpace(name); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if trimmed := strings.TrimSpace(l.Outbound); trimmed != "" {
		return []string{trimmed}
	}
	return nil
}

// ListenerReloadDiff reports which listener sockets were affected or untouched
// during an incremental hot-reload reconciliation.
type ListenerReloadDiff struct {
	Started    []string `json:"started"`
	Stopped    []string `json:"stopped"`
	Updated    []string `json:"updated"`
	Affected   []string `json:"affected"`
	Unaffected []string `json:"unaffected"`
}

// ListenerLineStatus describes a configured line active on a listener.
type ListenerLineStatus struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Enabled             bool     `json:"enabled"`
	Hosts               []string `json:"hosts"`
	Backend             []string `json:"backend"`
	HypixelOptimization bool     `json:"hypixelOptimization,omitempty"`
}

// ListenerRuntimeStatus describes one active runtime listener socket.
type ListenerRuntimeStatus struct {
	Listen            string               `json:"listen"`
	SharedWithPrimary bool                 `json:"sharedWithPrimary"`
	Active            bool                 `json:"active"`
	ActiveConnections int64                `json:"activeConnections"`
	Generation        uint64               `json:"generation"`
	RouteCount        int                  `json:"routeCount"`
	Error             string               `json:"error,omitempty"`
	Lines             []ListenerLineStatus `json:"lines"`
}

// ExtraListenersSnapshot is served by GET /extra/v1/listeners for runtime inspection.
type ExtraListenersSnapshot struct {
	Engine             string                  `json:"engine"`
	Version            string                  `json:"version"`
	HotReloadSupported bool                    `json:"hotReloadSupported"`
	PrimaryBind        string                  `json:"primaryBind"`
	Listeners          []ListenerRuntimeStatus `json:"listeners"`
	LastReload         ListenerReloadDiff      `json:"lastReload"`
	TotalIngressBytes  int64                   `json:"totalIngressBytes"`
	TotalEgressBytes   int64                   `json:"totalEgressBytes"`
}

// EffectiveHosts returns the normalized host patterns for this listener line.
// When omitted, a line matches all virtual hosts ("*").
func (l *ListenerConfig) EffectiveHosts() []string {
	if len(l.Hosts) == 0 {
		return []string{"*"}
	}
	out := make([]string, 0, len(l.Hosts))
	for _, h := range l.Hosts {
		trimmed := strings.TrimSpace(h)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return []string{"*"}
	}
	return out
}

// ToLiteRoute converts this ListenerConfig into a Lite Route.
func (l *ListenerConfig) ToLiteRoute() liteconfig.Route {
	ppMode := l.EffectiveProxyProtocolMode()
	proxyProtocol := ppMode == ProxyProtocolModeSend || ppMode == ProxyProtocolModeBoth
	tcpShieldRealIP := l.TCPShieldRealIP
	if l.HypixelOptimization {
		// Hypixel rejects PROXY protocol and TCPShield headers.
		proxyProtocol = false
		tcpShieldRealIP = false
		ppMode = ProxyProtocolModeOff
	}
	var statusOverride *liteconfig.StatusOverrideConfig
	if l.StatusOverride != nil {
		statusOverride = &liteconfig.StatusOverrideConfig{
			Enabled:       l.StatusOverride.Enabled,
			MOTD:          l.StatusOverride.MOTD,
			VersionName:   l.StatusOverride.VersionName,
			Protocol:      l.StatusOverride.Protocol,
			MaxPlayers:    l.StatusOverride.MaxPlayers,
			OnlinePlayers: l.StatusOverride.OnlinePlayers,
			Favicon:       l.StatusOverride.Favicon,
		}
	}
	var maintenance *liteconfig.MaintenanceConfig
	if l.Maintenance != nil {
		maintenance = &liteconfig.MaintenanceConfig{
			Enabled:           l.Maintenance.Enabled,
			MOTD:              l.Maintenance.MOTD,
			VersionName:       l.Maintenance.VersionName,
			Favicon:           l.Maintenance.Favicon,
			DisconnectMessage: l.Maintenance.DisconnectMessage,
		}
	}
	var resolveSRV *bool
	if l.ResolveSRV {
		v := true
		resolveSRV = &v
	}
	var weights []int
	if len(l.Weights) > 0 {
		weights = append([]int(nil), l.Weights...)
	}
	var outbounds []string
	if len(l.Outbounds) > 0 {
		outbounds = append([]string(nil), l.Outbounds...)
	}
	return liteconfig.Route{
		Host:                    l.EffectiveHosts(),
		Backend:                 l.Backend.Copy(),
		BackupBackends:          l.BackupBackends.Copy(),
		Weights:                 weights,
		CachePingTTL:            l.CachePingTTL,
		Fallback:                l.Fallback,
		ProxyProtocol:           proxyProtocol,
		ProxyProtocolMode:       liteconfig.ProxyProtocolMode(ppMode),
		TCPShieldRealIP:         tcpShieldRealIP,
		ModifyVirtualHost:       l.ModifyVirtualHost || l.HypixelOptimization,
		HypixelOptimization:     l.HypixelOptimization,
		PreserveHandshakeSuffix: l.PreserveHandshakeSuffix,
		Strategy:                l.Strategy,
		StatusOverride:          statusOverride,
		Maintenance:             maintenance,
		Outbound:                l.Outbound,
		Outbounds:               outbounds,
		OutboundStrategy:        string(l.OutboundStrategy),
		ResolveSRV:              resolveSRV,
		DNSTTL:                  l.DNSTTL,
	}
}

// CloneListeners deep-copies a slice of ListenerConfig.
func CloneListeners(listeners []ListenerConfig) ([]ListenerConfig, error) {
	if len(listeners) == 0 {
		return nil, nil
	}
	encoded, err := json.Marshal(listeners)
	if err != nil {
		return nil, err
	}
	var cloned []ListenerConfig
	if err := json.Unmarshal(encoded, &cloned); err != nil {
		return nil, err
	}
	return cloned, nil
}

// NormalizeListenAddr normalizes a host:port listen address into a canonical form.
func NormalizeListenAddr(addr string) (string, string, int, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", "", 0, fmt.Errorf("listen address must not be empty")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", "", 0, fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", "", 0, fmt.Errorf("invalid port %q in %q: must be 1..65535", portStr, addr)
	}
	normHost := strings.ToLower(strings.TrimSpace(host))
	if normHost == "" {
		normHost = "0.0.0.0"
	} else if ip := net.ParseIP(normHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			normHost = ip4.String()
		} else {
			normHost = ip.String()
		}
	}
	return net.JoinHostPort(normHost, strconv.Itoa(port)), normHost, port, nil
}

func isWildcardHost(host string) bool {
	return host == "" || host == "0.0.0.0" || host == "::"
}

// BindsOverlap reports whether two host:port bind addresses would conflict on the same TCP port.
func BindsOverlap(a, b string) bool {
	normA, hostA, portA, errA := NormalizeListenAddr(a)
	normB, hostB, portB, errB := NormalizeListenAddr(b)
	if errA != nil || errB != nil {
		return false
	}
	if portA != portB {
		return false
	}
	if normA == normB {
		return true
	}
	return isWildcardHost(hostA) || isWildcardHost(hostB)
}

var allowedExtraStrategies = []liteconfig.Strategy{
	liteconfig.StrategySequential,
	liteconfig.StrategyRandom,
	liteconfig.StrategyRoundRobin,
	liteconfig.StrategyLeastConnections,
	liteconfig.StrategyLowestLatency,
	liteconfig.Strategy("weighted"),
}

var allowedOutboundTypes = []OutboundType{
	OutboundTypeDirect,
	OutboundTypeSOCKS5,
	OutboundTypeHTTPConnect,
}

var allowedIPFamilies = []IPFamily{
	IPFamilyAuto,
	IPFamilyIPv4,
	IPFamilyIPv6,
	IPFamilyDualStack,
}

var allowedOutboundStrategies = []OutboundSelectionStrategy{
	OutboundStrategySequential,
	OutboundStrategyLowestLatency,
	OutboundStrategyHighestSuccess,
	OutboundStrategyAuto,
}

var allowedProxyProtocolModes = []ProxyProtocolMode{
	ProxyProtocolModeOff,
	ProxyProtocolModeSend,
	ProxyProtocolModeReceive,
	ProxyProtocolModeBoth,
}

var allowedHealthCheckModes = []HealthCheckMode{
	HealthCheckModeTCP,
	HealthCheckModeSLP,
}

func validateIPOrCIDR(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("empty IP/CIDR entry")
	}
	if strings.Contains(trimmed, "/") {
		if _, _, err := net.ParseCIDR(trimmed); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		return nil
	}
	if net.ParseIP(trimmed) == nil {
		return fmt.Errorf("invalid IP address %q", raw)
	}
	return nil
}

func validateHealthCheck(prefix string, hc *HealthCheckConfig, e func(string, ...any)) {
	if hc == nil {
		return
	}
	if hc.Mode != "" && !slices.Contains(allowedHealthCheckModes, hc.Mode) {
		e("%s: invalid mode %q, allowed: %v", prefix, hc.Mode, allowedHealthCheckModes)
	}
	if hc.Interval < 0 {
		e("%s: interval must not be negative", prefix)
	}
	if hc.Timeout < 0 {
		e("%s: timeout must not be negative", prefix)
	}
	if hc.UnhealthyThreshold < 0 {
		e("%s: unhealthyThreshold must not be negative", prefix)
	}
	if hc.HealthyThreshold < 0 {
		e("%s: healthyThreshold must not be negative", prefix)
	}
}

// Validate validates ExtraConfig listeners, outbounds, health check, security, API auth,
// and checks for port & host conflicts against the primary proxy bind, Gate API bind,
// and HealthService bind.
func (c ExtraConfig) Validate(primaryBind, apiBind string, apiEnabled bool, healthBind string, healthEnabled bool) (warns []error, errs []error) {
	e := func(m string, args ...any) { errs = append(errs, fmt.Errorf(m, args...)) }
	w := func(m string, args ...any) { warns = append(warns, fmt.Errorf(m, args...)) }

	if c.DrainTimeout < 0 {
		e("drainTimeout must not be negative")
	}

	// Validate outbounds
	declaredOutbounds := make(map[string]struct{}, len(c.Outbounds)+1)
	declaredOutbounds["direct"] = struct{}{}
	seenOutbounds := make(map[string]int, len(c.Outbounds))
	for i, ob := range c.Outbounds {
		label := fmt.Sprintf("outbounds[%d]", i)
		name := strings.TrimSpace(ob.Name)
		if name == "" {
			e("%s: name must not be empty", label)
		} else {
			key := strings.ToLower(name)
			if prev, exists := seenOutbounds[key]; exists {
				e("%s: duplicate outbound name %q (already used by outbounds[%d])", label, ob.Name, prev)
			} else {
				seenOutbounds[key] = i
				declaredOutbounds[key] = struct{}{}
			}
			label = fmt.Sprintf("outbounds[%d](%s)", i, name)
		}
		if ob.Type == "" {
			e("%s: type must not be empty", label)
		} else if !slices.Contains(allowedOutboundTypes, ob.Type) {
			e("%s: invalid type %q, allowed: %v", label, ob.Type, allowedOutboundTypes)
		}
		if (ob.Type == OutboundTypeSOCKS5 || ob.Type == OutboundTypeHTTPConnect) && strings.TrimSpace(ob.Address) == "" {
			e("%s: address is required for %s outbound", label, ob.Type)
		}
		if ob.Address != "" {
			if _, _, err := net.SplitHostPort(strings.TrimSpace(ob.Address)); err != nil {
				e("%s: invalid address %q: %v", label, ob.Address, err)
			}
		}
		if ob.BindAddress != "" {
			if ip := net.ParseIP(strings.TrimSpace(ob.BindAddress)); ip == nil {
				e("%s: invalid bindAddress %q (must be an IP address)", label, ob.BindAddress)
			}
		}
		if ob.IPFamily != "" && !slices.Contains(allowedIPFamilies, ob.IPFamily) {
			e("%s: invalid ipFamily %q, allowed: %v", label, ob.IPFamily, allowedIPFamilies)
		}
		if ob.DialTimeout < 0 {
			e("%s: dialTimeout must not be negative", label)
		}
	}

	// Validate global healthCheck
	validateHealthCheck("healthCheck", c.HealthCheck, e)

	// Validate security config
	if c.Security != nil {
		for i, item := range c.Security.AllowList {
			if err := validateIPOrCIDR(item); err != nil {
				e("security.allowList[%d]: %v", i, err)
			}
		}
		for i, item := range c.Security.DenyList {
			if err := validateIPOrCIDR(item); err != nil {
				e("security.denyList[%d]: %v", i, err)
			}
		}
		if c.Security.MaxConnectionsPerIP < 0 {
			e("security.maxConnectionsPerIP must not be negative")
		}
		if c.Security.HandshakeTimeout < 0 {
			e("security.handshakeTimeout must not be negative")
		}
		if c.Security.NewConnRateLimit != nil && c.Security.NewConnRateLimit.Enabled {
			if c.Security.NewConnRateLimit.RatePerSec <= 0 {
				e("security.newConnRateLimit.ratePerSec must be > 0 when enabled")
			}
			if c.Security.NewConnRateLimit.Burst < 0 {
				e("security.newConnRateLimit.burst must not be negative")
			}
		}
		if c.Security.SLPRateLimit != nil && c.Security.SLPRateLimit.Enabled {
			if c.Security.SLPRateLimit.RatePerSec <= 0 {
				e("security.slpRateLimit.ratePerSec must be > 0 when enabled")
			}
			if c.Security.SLPRateLimit.Burst < 0 {
				e("security.slpRateLimit.burst must not be negative")
			}
		}
		if c.Security.AnomalyDetection != nil && c.Security.AnomalyDetection.AutoBanDuration < 0 {
			e("security.anomalyDetection.autoBanDuration must not be negative")
		}
		if c.Security.LoopProtection != nil && c.Security.LoopProtection.MaxHops < 0 {
			e("security.loopProtection.maxHops must not be negative")
		}
	}

	// Validate API auth
	if c.APIAuth != nil && c.APIAuth.Enabled && strings.TrimSpace(c.APIAuth.Token) == "" {
		w("apiAuth.enabled is true but token is empty")
	}

	seenIDs := make(map[string]int, len(c.Listeners))
	// enabledAddrByPort maps port -> list of distinct normalized listen addresses enabled on that port.
	enabledAddrByPort := make(map[int][]string)
	// enabledHostsByAddr maps normalized listen addr -> map[lowercased host pattern]line index.
	enabledHostsByAddr := make(map[string]map[string]int)

	normPrimary, primaryHost, primaryPort, primaryErr := NormalizeListenAddr(primaryBind)

	for i, l := range c.Listeners {
		label := fmt.Sprintf("listener[%d]", i)
		if strings.TrimSpace(l.ID) != "" {
			idKey := strings.ToLower(strings.TrimSpace(l.ID))
			if prev, exists := seenIDs[idKey]; exists {
				e("%s: duplicate listener id %q (already used by listener[%d])", label, l.ID, prev)
			} else {
				seenIDs[idKey] = i
			}
			label = fmt.Sprintf("listener[%d](%s)", i, l.ID)
		}

		normListen, listenHost, listenPort, err := NormalizeListenAddr(l.Listen)
		if err != nil {
			e("%s: %v", label, err)
		}

		if len(l.Backend) == 0 {
			e("%s: no backend configured", label)
		} else {
			for bIdx, addr := range l.Backend {
				trimmed := strings.TrimSpace(addr)
				if trimmed == "" {
					e("%s: backend[%d] must not be empty", label, bIdx)
					continue
				}
				if !strings.Contains(trimmed, "$") {
					if _, parseErr := netutil.Parse(trimmed, "tcp"); parseErr != nil {
						e("%s: backend[%d] invalid address %q: %v", label, bIdx, addr, parseErr)
					}
				}
			}
		}

		for bIdx, addr := range l.BackupBackends {
			trimmed := strings.TrimSpace(addr)
			if trimmed == "" {
				e("%s: backupBackends[%d] must not be empty", label, bIdx)
				continue
			}
			if !strings.Contains(trimmed, "$") {
				if _, parseErr := netutil.Parse(trimmed, "tcp"); parseErr != nil {
					e("%s: backupBackends[%d] invalid address %q: %v", label, bIdx, addr, parseErr)
				}
			}
		}

		for wIdx, weight := range l.Weights {
			if weight <= 0 {
				e("%s: weights[%d] must be > 0", label, wIdx)
			}
		}

		if l.Strategy != "" && !slices.Contains(allowedExtraStrategies, l.Strategy) {
			e("%s: invalid strategy %q, allowed: %v", label, l.Strategy, allowedExtraStrategies)
		}

		if l.ProxyProtocolMode != "" && !slices.Contains(allowedProxyProtocolModes, l.ProxyProtocolMode) {
			e("%s: invalid proxyProtocolMode %q, allowed: %v", label, l.ProxyProtocolMode, allowedProxyProtocolModes)
		}

		if l.OutboundStrategy != "" && !slices.Contains(allowedOutboundStrategies, l.OutboundStrategy) {
			e("%s: invalid outboundStrategy %q, allowed: %v", label, l.OutboundStrategy, allowedOutboundStrategies)
		}

		for _, obName := range l.EffectiveOutbounds() {
			if _, ok := declaredOutbounds[strings.ToLower(obName)]; !ok {
				e("%s: references undefined outbound %q", label, obName)
			}
		}

		if l.DNSTTL < 0 {
			e("%s: dnsTTL must not be negative", label)
		}

		validateHealthCheck(label+".healthCheck", l.HealthCheck, e)

		for hIdx, h := range l.Hosts {
			if strings.TrimSpace(h) == "" {
				e("%s: hosts[%d] must not be empty", label, hIdx)
			}
		}

		if !l.Enabled || err != nil {
			continue
		}

		// Port conflicts with control-plane binds (API / HealthService).
		if apiEnabled && BindsOverlap(normListen, apiBind) {
			e("%s: listen address %q conflicts with api.bind %q", label, l.Listen, apiBind)
		}
		if healthEnabled && BindsOverlap(normListen, healthBind) {
			e("%s: listen address %q conflicts with healthService.bind %q", label, l.Listen, healthBind)
		}

		// Sharing the exact primary config.bind address is supported seamlessly;
		// overlapping the same port with a different host (e.g. 0.0.0.0 vs 127.0.0.1) is rejected.
		if primaryErr == nil && listenPort == primaryPort && normListen != normPrimary {
			if isWildcardHost(listenHost) || isWildcardHost(primaryHost) {
				e("%s: listen address %q overlaps primary config.bind %q on port %d; use exact %q to share the primary listener or pick a different port",
					label, l.Listen, primaryBind, listenPort, primaryBind)
			}
		}

		// Reject wildcard vs specific-IP overlap between enabled extra listeners on the same port.
		existingAddrs := enabledAddrByPort[listenPort]
		if !slices.Contains(existingAddrs, normListen) {
			for _, other := range existingAddrs {
				_, otherHost, _, _ := NormalizeListenAddr(other)
				if isWildcardHost(listenHost) || isWildcardHost(otherHost) {
					e("%s: listen address %q overlaps enabled listener %q on port %d", label, l.Listen, other, listenPort)
				}
			}
			enabledAddrByPort[listenPort] = append(existingAddrs, normListen)
		}

		// Detect duplicate identical host patterns on the same listen address.
		hostMap := enabledHostsByAddr[normListen]
		if hostMap == nil {
			hostMap = make(map[string]int)
			enabledHostsByAddr[normListen] = hostMap
		}
		for _, host := range l.EffectiveHosts() {
			key := strings.ToLower(strings.TrimSpace(host))
			if prev, exists := hostMap[key]; exists {
				e("%s: duplicate host pattern %q on listen address %q (conflicts with listener[%d])", label, host, normListen, prev)
			} else {
				hostMap[key] = i
			}
		}

		if l.Name == "" {
			w("%s: name is empty", label)
		}
	}

	return warns, errs
}
