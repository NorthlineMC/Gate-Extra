package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	liteconfig "go.minekube.com/gate/pkg/edition/java/lite/config"
)

func TestExtraConfigValidateMultiPortAndMultiDomain(t *testing.T) {
	cfg := ExtraConfig{
		Listeners: []ListenerConfig{
			{
				ID:      "survival-domain",
				Name:    "Survival",
				Enabled: true,
				Listen:  "0.0.0.0:25566",
				Hosts:   []string{"survival.example.com"},
				Backend: []string{"127.0.0.1:25571"},
			},
			{
				ID:      "creative-domain",
				Name:    "Creative",
				Enabled: true,
				Listen:  "0.0.0.0:25566",
				Hosts:   []string{"creative.example.com", "*.build.example.com"},
				Backend: []string{"127.0.0.1:25572"},
			},
			{
				ID:       "direct-port",
				Name:     "Direct Port",
				Enabled:  true,
				Listen:   "0.0.0.0:25567",
				Hosts:    []string{"*"},
				Backend:  []string{"127.0.0.1:25573"},
				Strategy: liteconfig.StrategyRoundRobin,
			},
			{
				ID:      "shared-primary",
				Name:    "Shared Primary",
				Enabled: true,
				Listen:  "0.0.0.0:25565",
				Hosts:   []string{"vip.example.com"},
				Backend: []string{"127.0.0.1:25574"},
			},
			{
				ID:      "disabled-line",
				Name:    "Disabled",
				Enabled: false,
				Listen:  "127.0.0.1:9090", // disabled lines do not collide with API bind
				Hosts:   []string{"*"},
				Backend: []string{"127.0.0.1:25575"},
			},
		},
	}

	warns, errs := cfg.Validate("0.0.0.0:25565", "127.0.0.1:9090", true, "127.0.0.1:9091", false)
	assert.Empty(t, warns)
	assert.Empty(t, errs)
}

func TestExtraConfigValidateRejectsConflicts(t *testing.T) {
	t.Run("conflicts with API bind", func(t *testing.T) {
		cfg := ExtraConfig{
			Listeners: []ListenerConfig{{
				ID:      "api-collision",
				Name:    "Bad",
				Enabled: true,
				Listen:  "0.0.0.0:9090",
				Backend: []string{"127.0.0.1:25571"},
			}},
		}
		_, errs := cfg.Validate("0.0.0.0:25565", "127.0.0.1:9090", true, "127.0.0.1:9091", false)
		require.NotEmpty(t, errs)
		assert.Contains(t, errs[0].Error(), "conflicts with api.bind")
	})

	t.Run("duplicate host pattern on same listen address", func(t *testing.T) {
		cfg := ExtraConfig{
			Listeners: []ListenerConfig{
				{
					ID:      "line-1",
					Name:    "L1",
					Enabled: true,
					Listen:  "0.0.0.0:25566",
					Hosts:   []string{"Play.Example.COM"},
					Backend: []string{"127.0.0.1:25571"},
				},
				{
					ID:      "line-2",
					Name:    "L2",
					Enabled: true,
					Listen:  "0.0.0.0:25566",
					Hosts:   []string{"play.example.com"},
					Backend: []string{"127.0.0.1:25572"},
				},
			},
		}
		_, errs := cfg.Validate("0.0.0.0:25565", "127.0.0.1:9090", true, "127.0.0.1:9091", false)
		require.NotEmpty(t, errs)
		assert.Contains(t, errs[0].Error(), "duplicate host pattern")
	})

	t.Run("wildcard vs loopback IP overlap on same port", func(t *testing.T) {
		cfg := ExtraConfig{
			Listeners: []ListenerConfig{
				{
					ID:      "line-1",
					Name:    "L1",
					Enabled: true,
					Listen:  "0.0.0.0:25566",
					Hosts:   []string{"a.example.com"},
					Backend: []string{"127.0.0.1:25571"},
				},
				{
					ID:      "line-2",
					Name:    "L2",
					Enabled: true,
					Listen:  "127.0.0.1:25566",
					Hosts:   []string{"b.example.com"},
					Backend: []string{"127.0.0.1:25572"},
				},
			},
		}
		_, errs := cfg.Validate("0.0.0.0:25565", "127.0.0.1:9090", true, "127.0.0.1:9091", false)
		require.NotEmpty(t, errs)
		assert.Contains(t, errs[0].Error(), "overlaps enabled listener")
	})

	t.Run("invalid port and duplicate id", func(t *testing.T) {
		cfg := ExtraConfig{
			Listeners: []ListenerConfig{
				{
					ID:      "dup",
					Name:    "L1",
					Enabled: true,
					Listen:  "127.0.0.1:70000",
					Backend: []string{"127.0.0.1:25571"},
				},
				{
					ID:      "dup",
					Name:    "L2",
					Enabled: true,
					Listen:  "127.0.0.1:25568",
					Backend: []string{},
				},
			},
		}
		_, errs := cfg.Validate("0.0.0.0:25565", "127.0.0.1:9090", true, "127.0.0.1:9091", false)
		require.GreaterOrEqual(t, len(errs), 3)
	})
}
