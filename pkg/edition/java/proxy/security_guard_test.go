package proxy

import (
	"errors"
	"testing"
	"time"

	"go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/util/configutil"
)

func TestSecurityGuard_AllowAndDenyList(t *testing.T) {
	sg := NewSecurityGuard(&config.SecurityConfig{
		AllowList: []string{"10.0.0.0/8", "2001:db8::/32"},
		DenyList:  []string{"10.0.0.99", "192.168.1.0/24"},
	})

	// Allowed IP inside allowList
	rel, err := sg.AcquireConnection("10.1.2.3:50000", "line-1")
	if err != nil {
		t.Fatalf("expected 10.1.2.3 to be allowed, got %v", err)
	}
	rel()

	// Denied IP inside allowList (denyList takes precedence)
	if _, err := sg.AcquireConnection("10.0.0.99:50001", "line-1"); !errors.Is(err, ErrIPDenied) {
		t.Fatalf("expected ErrIPDenied for 10.0.0.99, got %v", err)
	}

	// IP outside allowList
	if _, err := sg.AcquireConnection("203.0.113.5:50002", "line-1"); !errors.Is(err, ErrIPDenied) {
		t.Fatalf("expected ErrIPDenied for 203.0.113.5, got %v", err)
	}

	// IPv6 allowed
	rel6, err := sg.AcquireConnection("[2001:db8::1]:50003", "line-1")
	if err != nil {
		t.Fatalf("expected IPv6 2001:db8::1 to be allowed, got %v", err)
	}
	rel6()

	ev := sg.Events()
	if ev.BlockedTotal != 2 || len(ev.Events) != 2 {
		t.Fatalf("expected 2 blocked events, got total=%d len=%d", ev.BlockedTotal, len(ev.Events))
	}
	if ev.Events[0].Type != SecurityEventIPDenied {
		t.Fatalf("expected ip_denied event, got %s", ev.Events[0].Type)
	}
}

func TestSecurityGuard_MaxConnectionsPerIP(t *testing.T) {
	sg := NewSecurityGuard(&config.SecurityConfig{
		MaxConnectionsPerIP: 2,
	})

	rel1, err := sg.AcquireConnection("198.51.100.10:1001", "line-a")
	if err != nil {
		t.Fatalf("conn 1 failed: %v", err)
	}
	rel2, err := sg.AcquireConnection("198.51.100.10:1002", "line-a")
	if err != nil {
		t.Fatalf("conn 2 failed: %v", err)
	}
	if _, err := sg.AcquireConnection("198.51.100.10:1003", "line-a"); !errors.Is(err, ErrMaxConnsPerIP) {
		t.Fatalf("expected ErrMaxConnsPerIP on 3rd conn, got %v", err)
	}

	// Release one connection (idempotent double-call must not underflow)
	rel1()
	rel1()

	rel3, err := sg.AcquireConnection("198.51.100.10:1004", "line-a")
	if err != nil {
		t.Fatalf("expected conn after release to succeed, got %v", err)
	}
	rel2()
	rel3()
}

func TestSecurityGuard_ConnAndSLPRateLimit(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	sg := NewSecurityGuard(&config.SecurityConfig{
		NewConnRateLimit: &config.RateLimitRule{
			Enabled:    true,
			RatePerSec: 1,
			Burst:      2,
		},
		SLPRateLimit: &config.RateLimitRule{
			Enabled:    true,
			RatePerSec: 1,
			Burst:      1,
		},
	})
	sg.now = func() time.Time { return now }

	// Burst of 2 allowed
	r1, err := sg.AcquireConnection("192.0.2.1:1000", "line-1")
	if err != nil {
		t.Fatalf("conn 1 failed: %v", err)
	}
	r1()
	r2, err := sg.AcquireConnection("192.0.2.1:1001", "line-1")
	if err != nil {
		t.Fatalf("conn 2 failed: %v", err)
	}
	r2()
	// 3rd immediate conn rejected
	if _, err := sg.AcquireConnection("192.0.2.1:1002", "line-1"); !errors.Is(err, ErrConnRateLimited) {
		t.Fatalf("expected ErrConnRateLimited, got %v", err)
	}
	// Advance clock by 1 second -> 1 token refilled
	now = now.Add(time.Second)
	r3, err := sg.AcquireConnection("192.0.2.1:1003", "line-1")
	if err != nil {
		t.Fatalf("expected conn after refill to succeed, got %v", err)
	}
	r3()

	// SLP rate limit: 1 burst allowed, 2nd rejected
	if err := sg.CheckSLP("192.0.2.1:1003", "line-1"); err != nil {
		t.Fatalf("first SLP should succeed: %v", err)
	}
	if err := sg.CheckSLP("192.0.2.1:1003", "line-1"); !errors.Is(err, ErrSLPRateLimited) {
		t.Fatalf("expected ErrSLPRateLimited, got %v", err)
	}
}

func TestSecurityGuard_AnomalyAutoBanAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	sg := NewSecurityGuard(&config.SecurityConfig{
		HandshakeTimeout: configutil.Duration(3 * time.Second),
		AnomalyDetection: &config.AnomalyDetectionConfig{
			Enabled:                true,
			BurstThresholdPerSec:   3,
			HandshakeFailThreshold: 2,
			AutoBanDuration:        configutil.Duration(30 * time.Second),
		},
	})
	sg.now = func() time.Time { return now }

	if sg.HandshakeTimeout() != 3*time.Second {
		t.Fatalf("expected 3s handshake timeout, got %v", sg.HandshakeTimeout())
	}

	// Trigger handshake failure auto-ban
	sg.RecordHandshakeTimeout("198.51.100.88:4000", "line-1")
	sg.RecordHandshakeTimeout("198.51.100.88:4001", "line-1")

	if _, err := sg.AcquireConnection("198.51.100.88:4002", "line-1"); !errors.Is(err, ErrIPTempBanned) {
		t.Fatalf("expected ErrIPTempBanned after handshake fail anomaly, got %v", err)
	}

	ev := sg.Events()
	if ev.AnomalyCount != 1 || len(ev.ActiveTempBans) != 1 || ev.ActiveTempBans[0].IP != "198.51.100.88" {
		t.Fatalf("unexpected anomaly state: count=%d bans=%+v", ev.AnomalyCount, ev.ActiveTempBans)
	}

	// Advance past autoBanDuration -> unbanned
	now = now.Add(31 * time.Second)
	rel, err := sg.AcquireConnection("198.51.100.88:4003", "line-1")
	if err != nil {
		t.Fatalf("expected IP to be unbanned after expiry, got %v", err)
	}
	rel()
}

func TestSecurityGuard_LoopProtectionAndHotReload(t *testing.T) {
	sg := NewSecurityGuard(&config.SecurityConfig{
		LoopProtection: &config.LoopProtectionConfig{
			Enabled: true,
			MaxHops: 2,
		},
	})

	if err := sg.CheckLoop([]string{"0.0.0.0:25565"}, "127.0.0.1:25565", 1, "192.0.2.9:1234", "line-1"); !errors.Is(err, ErrLoopDetected) {
		t.Fatalf("expected ErrLoopDetected for self-target 127.0.0.1:25565, got %v", err)
	}
	if err := sg.CheckLoop([]string{"0.0.0.0:25565"}, "mc.example.com:25565", 3, "192.0.2.9:1234", "line-1"); !errors.Is(err, ErrLoopDetected) {
		t.Fatalf("expected ErrLoopDetected for hopCount 3 > maxHops 2, got %v", err)
	}
	if err := sg.CheckLoop([]string{"0.0.0.0:25565"}, "mc.example.com:25565", 1, "192.0.2.9:1234", "line-1"); err != nil {
		t.Fatalf("expected normal target to pass, got %v", err)
	}

	// Hot-reload disables loop protection
	sg.UpdateConfig(&config.SecurityConfig{
		LoopProtection: &config.LoopProtectionConfig{Enabled: false},
	})
	if err := sg.CheckLoop([]string{"0.0.0.0:25565"}, "127.0.0.1:25565", 99, "192.0.2.9:1234", "line-1"); err != nil {
		t.Fatalf("expected disabled loop protection to pass, got %v", err)
	}
}
