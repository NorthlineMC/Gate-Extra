package config

import (
	"fmt"

	jconfig "go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/internal/api"
	connect "go.minekube.com/gate/pkg/util/connectutil/config"
	"go.minekube.com/gate/pkg/util/validation"
)

// DefaultConfig is a default Config.
var DefaultConfig = Config{
	Config: jconfig.DefaultConfig,
	HealthService: HealthService{
		Enabled: false,
		Bind:    "127.0.0.1:9091",
	},
	Connect: connect.DefaultConfig,
	API: API{
		Enabled: false,
		Config:  api.DefaultConfig,
	},
}

// ExtraConfig aliases the Java edition extra multi-listener configuration.
type ExtraConfig = jconfig.ExtraConfig

// ListenerConfig aliases a single multi-listener proxy forwarding line.
type ListenerConfig = jconfig.ListenerConfig

// Config is the root configuration of Gate.
type Config struct {
	// Config is the Java edition configuration (with embedded Bedrock config).
	Config jconfig.Config `json:"config,omitempty" yaml:"config,omitempty"`
	// Extra holds Gate Extra multi-listener proxy forwarding configuration.
	Extra ExtraConfig `json:"extra,omitempty" yaml:"extra,omitempty"`
	// See HealthService struct.
	HealthService HealthService `json:"healthService,omitempty" yaml:"healthService,omitempty"`
	// See Connect struct.
	Connect connect.Config `json:"connect,omitempty" yaml:"connect,omitempty"`
	// See API struct.
	API API `json:"api,omitempty" yaml:"api,omitempty"`
	// NoAutoReload disables automatic config file reloading.
	// This is useful in environments where file watching causes issues.
	NoAutoReload bool `json:"noAutoReload,omitempty" yaml:"noAutoReload,omitempty"`
}

// HealthService is a GRPC health probe service for use with Kubernetes pods.
// (https://github.com/grpc-ecosystem/grpc-health-probe)
type HealthService struct {
	Enabled bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Bind    string `json:"bind,omitempty" yaml:"bind,omitempty"`
}

// API is the configuration for the Gate API.
type API struct {
	Enabled bool       `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Config  api.Config `json:",inline" yaml:",inline"`
}

// Validate validates a Config and all enabled configs.
func (c *Config) Validate() (warns []error, errs []error) {
	e := func(m string, args ...any) { errs = append(errs, fmt.Errorf(m, args...)) }
	if c == nil {
		e("config must not be nil")
		return
	}

	if c.HealthService.Enabled {
		if err := validation.ValidHostPort(c.HealthService.Bind); err != nil {
			e("Invalid health probe bind address %q: %v", c.HealthService.Bind, err)
		}
	}

	prefix := func(p string, errs []error) (pErrs []error) {
		for _, err := range errs {
			pErrs = append(pErrs, fmt.Errorf("%s: %w", p, err))
		}
		return
	}

	// Validate Java config (always enabled)
	warns2, errs2 := c.Config.Validate()
	warns = append(warns, prefix("java", warns2)...)
	errs = append(errs, prefix("java", errs2)...)

	// Validate Bedrock config if enabled
	if c.Config.Bedrock.Enabled {
		bedrockConfig := c.Config.Bedrock.ToConfig()
		warns2, errs2 := bedrockConfig.Validate()
		warns = append(warns, prefix("bedrock", warns2)...)
		errs = append(errs, prefix("bedrock", errs2)...)
	}

	if c.API.Enabled {
		warns2, errs2 := c.API.Config.Validate()
		warns = append(warns, prefix("api", warns2)...)
		errs = append(errs, prefix("api", errs2)...)
		if jconfig.BindsOverlap(c.API.Config.Bind, c.Config.Bind) {
			e("api: bind %q conflicts with java config.bind %q", c.API.Config.Bind, c.Config.Bind)
		}
		if c.HealthService.Enabled && jconfig.BindsOverlap(c.API.Config.Bind, c.HealthService.Bind) {
			e("api: bind %q conflicts with healthService.bind %q", c.API.Config.Bind, c.HealthService.Bind)
		}
	}

	if c.HealthService.Enabled && jconfig.BindsOverlap(c.HealthService.Bind, c.Config.Bind) {
		e("healthService: bind %q conflicts with java config.bind %q", c.HealthService.Bind, c.Config.Bind)
	}

	if len(c.Extra.Listeners) > 0 {
		warns2, errs2 := c.Extra.Validate(
			c.Config.Bind,
			c.API.Config.Bind, c.API.Enabled,
			c.HealthService.Bind, c.HealthService.Enabled,
		)
		warns = append(warns, prefix("extra", warns2)...)
		errs = append(errs, prefix("extra", errs2)...)
	}
	return
}
