package config

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	liteconfig "go.minekube.com/gate/pkg/edition/java/lite/config"
	"go.minekube.com/gate/pkg/util/configutil"
	"go.minekube.com/gate/pkg/util/netutil"
)

// ExtraConfig holds Gate Extra multi-listener proxy forwarding settings.
type ExtraConfig struct {
	Listeners []ListenerConfig `json:"listeners,omitempty" yaml:"listeners,omitempty"`
}

// ListenerConfig configures a single proxy forwarding line.
//
// Lines with distinct Listen addresses each run an independent TCP listener.
// Multiple enabled lines sharing the same Listen address share a single TCP
// listener socket and dispatch incoming Minecraft Handshakes by ServerAddress
// (virtual host) matched against Hosts.
type ListenerConfig struct {
	ID                string                           `json:"id,omitempty" yaml:"id,omitempty"`
	Name              string                           `json:"name,omitempty" yaml:"name,omitempty"`
	Enabled           bool                             `json:"enabled" yaml:"enabled"`
	Listen            string                           `json:"listen" yaml:"listen"`
	Hosts             configutil.SingleOrMulti[string] `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	Backend           configutil.SingleOrMulti[string] `json:"backend,omitempty" yaml:"backend,omitempty"`
	Strategy          liteconfig.Strategy              `json:"strategy,omitempty" yaml:"strategy,omitempty"`
	ProxyProtocol     bool                             `json:"proxyProtocol,omitempty" yaml:"proxyProtocol,omitempty"`
	TCPShieldRealIP     bool                             `json:"tcpShieldRealIP,omitempty" yaml:"tcpShieldRealIP,omitempty"`
	ModifyVirtualHost   bool                             `json:"modifyVirtualHost,omitempty" yaml:"modifyVirtualHost,omitempty"`
	HypixelOptimization bool                             `json:"hypixelOptimization,omitempty" yaml:"hypixelOptimization,omitempty"`
	CachePingTTL        configutil.Duration              `json:"cachePingTTL,omitempty" yaml:"cachePingTTL,omitempty"`
	Fallback          *liteconfig.Status               `json:"fallback,omitempty" yaml:"fallback,omitempty"`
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
	proxyProtocol := l.ProxyProtocol
	tcpShieldRealIP := l.TCPShieldRealIP
	if l.HypixelOptimization {
		// Hypixel rejects PROXY protocol and TCPShield headers.
		proxyProtocol = false
		tcpShieldRealIP = false
	}
	return liteconfig.Route{
		Host:                l.EffectiveHosts(),
		Backend:             l.Backend.Copy(),
		CachePingTTL:        l.CachePingTTL,
		Fallback:            l.Fallback,
		ProxyProtocol:       proxyProtocol,
		TCPShieldRealIP:     tcpShieldRealIP,
		ModifyVirtualHost:   l.ModifyVirtualHost || l.HypixelOptimization,
		HypixelOptimization: l.HypixelOptimization,
		Strategy:            l.Strategy,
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
}

// Validate validates ExtraConfig listeners and checks for port & host conflicts
// against the primary proxy bind, Gate API bind, and HealthService bind.
func (c ExtraConfig) Validate(primaryBind, apiBind string, apiEnabled bool, healthBind string, healthEnabled bool) (warns []error, errs []error) {
	e := func(m string, args ...any) { errs = append(errs, fmt.Errorf(m, args...)) }
	w := func(m string, args ...any) { warns = append(warns, fmt.Errorf(m, args...)) }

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

		if l.Strategy != "" && !slices.Contains(allowedExtraStrategies, l.Strategy) {
			e("%s: invalid strategy %q, allowed: %v", label, l.Strategy, allowedExtraStrategies)
		}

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
