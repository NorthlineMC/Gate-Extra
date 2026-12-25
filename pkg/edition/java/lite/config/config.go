package config

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"go.minekube.com/gate/pkg/edition/java/forge/modinfo"
	"go.minekube.com/gate/pkg/edition/java/ping"
	"go.minekube.com/gate/pkg/gate/proto"
	"go.minekube.com/gate/pkg/util/configutil"
	"go.minekube.com/gate/pkg/util/favicon"
	"go.minekube.com/gate/pkg/util/netutil"
)

// DefaultConfig is the default configuration for Lite mode.
var DefaultConfig = Config{
	Enabled: false,
	Routes:  []Route{},
}

type (
	// Config is the configuration for Lite mode.
	Config struct {
		Enabled bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
		Routes  []Route `yaml:"routes,omitempty" json:"routes,omitempty"`
	}
	Route struct {
		Host          configutil.SingleOrMulti[string] `json:"host,omitempty" yaml:"host,omitempty"`
		Backend       configutil.SingleOrMulti[string] `json:"backend,omitempty" yaml:"backend,omitempty"`
		CachePingTTL  configutil.Duration              `json:"cachePingTTL,omitempty" yaml:"cachePingTTL,omitempty"` // 0 = default, < 0 = disabled
		Fallback      *Status                          `json:"fallback,omitempty" yaml:"fallback,omitempty"`         // nil = disabled
		ProxyProtocol bool                             `json:"proxyProtocol,omitempty" yaml:"proxyProtocol,omitempty"`
		// ProxyProtocolMode controls PROXY protocol direction: "off", "send", "receive", or "both".
		// When empty, falls back to ProxyProtocol (true -> "send", false -> "off").
		ProxyProtocolMode ProxyProtocolMode `json:"proxyProtocolMode,omitempty" yaml:"proxyProtocolMode,omitempty"`
		// Deprecated: use TCPShieldRealIP instead.
		RealIP            bool `json:"realIP,omitempty" yaml:"realIP,omitempty"`
		TCPShieldRealIP   bool `json:"tcpShieldRealIP,omitempty" yaml:"tcpShieldRealIP,omitempty"`
		ModifyVirtualHost bool `json:"modifyVirtualHost,omitempty" yaml:"modifyVirtualHost,omitempty"`
		// HypixelOptimization enables ZBProxy-inspired Hypixel compatibility:
		// rewrites handshake ServerAddress & Port to the target (preserving FML/query suffixes),
		// resolves _minecraft._tcp SRV records, and disables PROXY/TCPShield headers.
		// Default false so standard Minecraft servers are unaffected.
		HypixelOptimization bool `json:"hypixelOptimization,omitempty" yaml:"hypixelOptimization,omitempty"`
		// PreserveHandshakeSuffix preserves Forge/NeoForge/Fabric/Paper/26.4+ handshake
		// suffixes when rewriting virtual hosts. Nil defaults to true.
		PreserveHandshakeSuffix *bool                 `json:"preserveHandshakeSuffix,omitempty" yaml:"preserveHandshakeSuffix,omitempty"`
		Strategy                Strategy              `json:"strategy,omitempty" yaml:"strategy,omitempty"`
		StatusOverride          *StatusOverrideConfig `json:"statusOverride,omitempty" yaml:"statusOverride,omitempty"`
		Maintenance             *MaintenanceConfig    `json:"maintenance,omitempty" yaml:"maintenance,omitempty"`
		Outbound                string                `json:"outbound,omitempty" yaml:"outbound,omitempty"`
		Outbounds               []string              `json:"outbounds,omitempty" yaml:"outbounds,omitempty"`
		OutboundStrategy        string                `json:"outboundStrategy,omitempty" yaml:"outboundStrategy,omitempty"`
		BackupBackends          configutil.SingleOrMulti[string] `json:"backupBackends,omitempty" yaml:"backupBackends,omitempty"`
		Weights                 []int                 `json:"weights,omitempty" yaml:"weights,omitempty"`
		ResolveSRV              *bool                 `json:"resolveSRV,omitempty" yaml:"resolveSRV,omitempty"`
		DNSTTL                  configutil.Duration   `json:"dnsTTL,omitempty" yaml:"dnsTTL,omitempty"`
	}
	// ProxyProtocolMode controls PROXY protocol handling per route.
	ProxyProtocolMode string
	// StatusOverrideConfig defines a custom Lite Server List Ping response.
	StatusOverrideConfig struct {
		Enabled       bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
		MOTD          string `json:"motd,omitempty" yaml:"motd,omitempty"`
		VersionName   string `json:"versionName,omitempty" yaml:"versionName,omitempty"`
		Protocol      int    `json:"protocol,omitempty" yaml:"protocol,omitempty"`
		MaxPlayers    int    `json:"maxPlayers,omitempty" yaml:"maxPlayers,omitempty"`
		OnlinePlayers int    `json:"onlinePlayers,omitempty" yaml:"onlinePlayers,omitempty"`
		Favicon       string `json:"favicon,omitempty" yaml:"favicon,omitempty"`
	}
	// MaintenanceConfig defines offline maintenance MOTD & disconnect settings.
	MaintenanceConfig struct {
		Enabled           bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
		MOTD              string `json:"motd,omitempty" yaml:"motd,omitempty"`
		VersionName       string `json:"versionName,omitempty" yaml:"versionName,omitempty"`
		Favicon           string `json:"favicon,omitempty" yaml:"favicon,omitempty"`
		DisconnectMessage string `json:"disconnectMessage,omitempty" yaml:"disconnectMessage,omitempty"`
	}
	Status struct {
		MOTD    *configutil.Component `yaml:"motd,omitempty" json:"motd,omitempty"`
		Version ping.Version          `yaml:"version,omitempty" json:"version,omitempty"`
		Players *ping.Players         `json:"players,omitempty" yaml:"players,omitempty"`
		Favicon favicon.Favicon       `yaml:"favicon,omitempty" json:"favicon,omitempty"`
		ModInfo modinfo.ModInfo       `yaml:"modInfo,omitempty" json:"modInfo,omitempty"`
	}
)

// Response returns the configured status response.
func (s *Status) Response(proto.Protocol) (*ping.ServerPing, error) {
	return &ping.ServerPing{
		Version:     s.Version,
		Players:     s.Players,
		Description: s.MOTD.C(),
		Favicon:     s.Favicon,
		ModInfo:     &s.ModInfo,
	}, nil
}

// GetCachePingTTL returns the configured ping cache TTL or a default duration if not set.
func (r *Route) GetCachePingTTL() time.Duration {
	const defaultTTL = time.Second * 10
	if r.CachePingTTL == 0 {
		return defaultTTL
	}
	return time.Duration(r.CachePingTTL)
}

// CachePingEnabled returns true if the route has a ping cache enabled.
func (r *Route) CachePingEnabled() bool { return r.GetCachePingTTL() > 0 }

// GetTCPShieldRealIP returns the configured TCPShieldRealIP or deprecated RealIP value.
func (r *Route) GetTCPShieldRealIP() bool { return r.TCPShieldRealIP || r.RealIP }

const (
	ProxyProtocolOff     ProxyProtocolMode = "off"
	ProxyProtocolSend    ProxyProtocolMode = "send"
	ProxyProtocolReceive ProxyProtocolMode = "receive"
	ProxyProtocolBoth    ProxyProtocolMode = "both"
)

var allowedProxyProtocolModes = []ProxyProtocolMode{
	ProxyProtocolOff,
	ProxyProtocolSend,
	ProxyProtocolReceive,
	ProxyProtocolBoth,
}

var allowedOutboundStrategies = []string{
	"sequential",
	"lowest_latency",
	"highest_success",
	"auto",
}

// EffectiveProxyProtocolMode returns the resolved PROXY protocol mode, preserving
// backwards compatibility with the legacy boolean ProxyProtocol field.
func (r *Route) EffectiveProxyProtocolMode() ProxyProtocolMode {
	if r == nil {
		return ProxyProtocolOff
	}
	if r.ProxyProtocolMode != "" {
		return r.ProxyProtocolMode
	}
	if r.ProxyProtocol {
		return ProxyProtocolSend
	}
	return ProxyProtocolOff
}

// ShouldSendProxyProtocol reports whether a PROXY protocol header should be written to backends.
// Hypixel optimization always suppresses outbound PROXY headers.
func (r *Route) ShouldSendProxyProtocol() bool {
	if r == nil || r.HypixelOptimization {
		return false
	}
	mode := r.EffectiveProxyProtocolMode()
	return mode == ProxyProtocolSend || mode == ProxyProtocolBoth
}

// ShouldReceiveProxyProtocol reports whether inbound client connections should parse a PROXY header.
func (r *Route) ShouldReceiveProxyProtocol() bool {
	if r == nil {
		return false
	}
	mode := r.EffectiveProxyProtocolMode()
	return mode == ProxyProtocolReceive || mode == ProxyProtocolBoth
}

// GetPreserveHandshakeSuffix reports whether Forge/NeoForge/Fabric/Paper/26.4+ suffixes
// should be preserved when rewriting virtual hosts (defaults to true).
func (r *Route) GetPreserveHandshakeSuffix() bool {
	if r == nil || r.PreserveHandshakeSuffix == nil {
		return true
	}
	return *r.PreserveHandshakeSuffix
}

// GetResolveSRV reports whether _minecraft._tcp SRV lookup is enabled for this route.
func (r *Route) GetResolveSRV() bool {
	if r == nil {
		return false
	}
	if r.ResolveSRV != nil {
		return *r.ResolveSRV
	}
	return r.HypixelOptimization
}

// Strategy represents a load balancing strategy for lite mode routes.
type Strategy string

const (
	// StrategySequential selects backends in config order for each connection attempt.
	StrategySequential Strategy = "sequential"

	// StrategyRandom selects a random backend from available options.
	StrategyRandom Strategy = "random"

	// StrategyRoundRobin cycles through backends in order for each new connection.
	StrategyRoundRobin Strategy = "round-robin"

	// StrategyLeastConnections selects the backend with the fewest active connections.
	StrategyLeastConnections Strategy = "least-connections"

	// StrategyLowestLatency selects the backend with the lowest ping response time.
	StrategyLowestLatency Strategy = "lowest-latency"

	// StrategyWeighted selects backends proportionally to configured weights.
	StrategyWeighted Strategy = "weighted"
)

var allowedStrategies = []Strategy{
	StrategySequential,
	StrategyRandom,
	StrategyRoundRobin,
	StrategyLeastConnections,
	StrategyLowestLatency,
	StrategyWeighted,
}

func (c Config) Validate() (warns []error, errs []error) {
	e := func(m string, args ...any) { errs = append(errs, fmt.Errorf(m, args...)) }
	w := func(m string, args ...any) { warns = append(warns, fmt.Errorf(m, args...)) }

	if len(c.Routes) == 0 {
		e("No routes configured")
		return
	}

	for i, ep := range c.Routes {
		if len(ep.Host) == 0 {
			e("Route %d: no host configured", i)
		}
		if len(ep.Backend) == 0 {
			e("Route %d: no backend configured", i)
		}
		if !slices.Contains(allowedStrategies, ep.Strategy) && ep.Strategy != "" {
			e("Route %d: invalid strategy '%s', allowed: %v", i, ep.Strategy, allowedStrategies)
		}
		if ep.ProxyProtocolMode != "" && !slices.Contains(allowedProxyProtocolModes, ep.ProxyProtocolMode) {
			e("Route %d: invalid proxyProtocolMode '%s', allowed: %v", i, ep.ProxyProtocolMode, allowedProxyProtocolModes)
		}
		if ep.OutboundStrategy != "" && !slices.Contains(allowedOutboundStrategies, ep.OutboundStrategy) {
			e("Route %d: invalid outboundStrategy '%s', allowed: %v", i, ep.OutboundStrategy, allowedOutboundStrategies)
		}
		for wIdx, weight := range ep.Weights {
			if weight < 0 {
				e("Route %d: weights[%d] must be >= 0, got %d", i, wIdx, weight)
			}
		}

		// Validate parameter usage in backend addresses
		for hostIdx, host := range ep.Host {
			wildcardCount := countWildcards(host)
			for backendIdx, addr := range ep.Backend {
				paramIndices := extractParameterIndices(addr)
				if len(paramIndices) > 0 {
					// Check if parameters exceed available wildcards
					maxParam := 0
					for _, idx := range paramIndices {
						if idx > maxParam {
							maxParam = idx
						}
					}
					if maxParam > wildcardCount {
						w("Route %d: host %d '%s' has %d wildcard(s) but backend %d '%s' uses parameter $%d (parameters will not be substituted)",
							i, hostIdx, host, wildcardCount, backendIdx, addr, maxParam)
					}
					// Warn if no wildcards but parameters are used
					if wildcardCount == 0 {
						w("Route %d: host %d '%s' has no wildcards but backend %d '%s' uses parameters (parameters will not be substituted)",
							i, hostIdx, host, backendIdx, addr)
					}
				}

				// Validate address parsing (after parameter substitution would happen)
				// We can't fully validate addresses with parameters, but we can check the structure
				_, err := netutil.Parse(addr, "tcp")
				if err != nil {
					// If it contains parameters, it might be valid after substitution
					if !containsParameters(addr) {
						e("Route %d: backend %d: failed to parse address: %w", i, backendIdx, err)
					}
				}
			}
		}
	}

	return
}

// countWildcards counts the number of wildcard characters (* and ?) in a pattern.
func countWildcards(pattern string) int {
	count := 0
	escapeNext := false
	for _, r := range pattern {
		if escapeNext {
			escapeNext = false
			continue
		}
		if r == '\\' {
			escapeNext = true
			continue
		}
		if r == '*' || r == '?' {
			count++
		}
	}
	return count
}

// extractParameterIndices extracts all parameter indices ($1, $2, etc.) from a string.
// Returns a slice of unique parameter indices found.
func extractParameterIndices(s string) []int {
	// Match $ followed by one or more digits
	re := regexp.MustCompile(`\$(\d+)`)
	matches := re.FindAllStringSubmatch(s, -1)

	indices := make(map[int]bool)
	for _, match := range matches {
		if len(match) > 1 {
			if idx, err := strconv.Atoi(match[1]); err == nil {
				indices[idx] = true
			}
		}
	}

	result := make([]int, 0, len(indices))
	for idx := range indices {
		result = append(result, idx)
	}
	return result
}

// containsParameters returns true if the string contains parameter placeholders like $1, $2, etc.
func containsParameters(s string) bool {
	matched, _ := regexp.MatchString(`\$\d+`, s)
	return matched
}

// Equal returns true if the Routes are equal.
func (r *Route) Equal(other *Route) bool {
	j, err := json.Marshal(r)
	if err != nil {
		return false
	}
	o, err := json.Marshal(other)
	if err != nil {
		return false
	}
	return string(j) == string(o)
}
