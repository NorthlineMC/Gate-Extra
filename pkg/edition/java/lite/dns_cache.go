package lite

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const defaultDNSCacheTTL = 60 * time.Second

type srvCacheEntry struct {
	target    string
	port      uint16
	found     bool
	expiresAt time.Time
}

type hostCacheEntry struct {
	ips       []string
	expiresAt time.Time
}

// DNSCache caches dynamic DNS A/AAAA and _minecraft._tcp SRV lookups with configurable TTL.
type DNSCache struct {
	resolver *net.Resolver
	now      func() time.Time

	mu      sync.RWMutex
	srvMap  map[string]srvCacheEntry
	hostMap map[string]hostCacheEntry
	sf      singleflight.Group
}

// NewDNSCache creates a DNSCache using net.DefaultResolver.
func NewDNSCache() *DNSCache {
	return &DNSCache{
		resolver: net.DefaultResolver,
		now:      time.Now,
		srvMap:   make(map[string]srvCacheEntry),
		hostMap:  make(map[string]hostCacheEntry),
	}
}

// Clear removes all cached DNS and SRV entries.
func (c *DNSCache) Clear() {
	c.mu.Lock()
	c.srvMap = make(map[string]srvCacheEntry)
	c.hostMap = make(map[string]hostCacheEntry)
	c.mu.Unlock()
}

// LookupSRV resolves _minecraft._tcp.<host> using the cache with ttl (defaults to 60s if <= 0).
func (c *DNSCache) LookupSRV(ctx context.Context, host string, ttl time.Duration) (string, uint16, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || net.ParseIP(host) != nil || host == "localhost" {
		return "", 0, false
	}
	if ttl <= 0 {
		ttl = defaultDNSCacheTTL
	}

	c.mu.RLock()
	if ent, ok := c.srvMap[host]; ok && c.now().Before(ent.expiresAt) {
		c.mu.RUnlock()
		return ent.target, ent.port, ent.found
	}
	c.mu.RUnlock()

	val, _, _ := c.sf.Do("srv:"+host, func() (any, error) {
		c.mu.RLock()
		if ent, ok := c.srvMap[host]; ok && c.now().Before(ent.expiresAt) {
			c.mu.RUnlock()
			return ent, nil
		}
		c.mu.RUnlock()

		srvCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_, srvs, err := c.resolver.LookupSRV(srvCtx, "minecraft", "tcp", host)
		ent := srvCacheEntry{
			expiresAt: c.now().Add(ttl),
		}
		if err == nil && len(srvs) > 0 {
			srvHost := strings.TrimSuffix(srvs[0].Target, ".")
			if srvHost != "" && srvs[0].Port > 0 {
				ent.target = srvHost
				ent.port = srvs[0].Port
				ent.found = true
			}
		} else {
			// Shorter negative cache TTL so transient DNS issues recover quickly.
			negTTL := ttl
			if negTTL > 10*time.Second {
				negTTL = 10 * time.Second
			}
			ent.expiresAt = c.now().Add(negTTL)
		}

		c.mu.Lock()
		c.srvMap[host] = ent
		c.mu.Unlock()
		return ent, nil
	})
	ent := val.(srvCacheEntry)
	return ent.target, ent.port, ent.found
}

// LookupHost resolves A/AAAA records for host using the cache with ttl.
func (c *DNSCache) LookupHost(ctx context.Context, host string, ttl time.Duration) ([]string, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}, nil
	}
	if ttl <= 0 {
		ttl = defaultDNSCacheTTL
	}

	c.mu.RLock()
	if ent, ok := c.hostMap[host]; ok && c.now().Before(ent.expiresAt) {
		ips := append([]string(nil), ent.ips...)
		c.mu.RUnlock()
		return ips, nil
	}
	c.mu.RUnlock()

	val, err, _ := c.sf.Do("host:"+host, func() (any, error) {
		lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		ips, err := c.resolver.LookupHost(lookupCtx, host)
		if err != nil {
			return nil, err
		}
		ent := hostCacheEntry{
			ips:       append([]string(nil), ips...),
			expiresAt: c.now().Add(ttl),
		}
		c.mu.Lock()
		c.hostMap[host] = ent
		c.mu.Unlock()
		return ent.ips, nil
	})
	if err != nil {
		return nil, err
	}
	return append([]string(nil), val.([]string)...), nil
}

// ResolveBackend resolves a Minecraft backend address, optionally performing cached
// _minecraft._tcp SRV resolution.
func (c *DNSCache) ResolveBackend(ctx context.Context, backendAddr string, resolveSRV bool, ttl time.Duration) (dialAddr string, targetHost string, targetPort int) {
	host, portStr, err := net.SplitHostPort(backendAddr)
	if err != nil {
		host = backendAddr
		targetPort = 25565
		dialAddr = net.JoinHostPort(host, "25565")
	} else {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			p = 25565
		}
		targetPort = p
		dialAddr = backendAddr
	}
	targetHost = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if !resolveSRV || targetHost == "" || net.ParseIP(targetHost) != nil || strings.EqualFold(targetHost, "localhost") {
		return dialAddr, targetHost, targetPort
	}
	if srvHost, srvPort, ok := c.LookupSRV(ctx, targetHost, ttl); ok {
		dialAddr = net.JoinHostPort(srvHost, strconv.Itoa(int(srvPort)))
	}
	return dialAddr, targetHost, targetPort
}

var defaultDNSCache = NewDNSCache()

// DefaultDNSCache returns the shared Lite DNS/SRV cache.
func DefaultDNSCache() *DNSCache {
	return defaultDNSCache
}
