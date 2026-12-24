# Gate Extra

English | [简体中文](README.zh-CN.md)

Gate Extra is an unofficial derivative of [Minekube Gate](https://github.com/minekube/gate) (based on `v0.84.17`). It preserves upstream Gate's full proxy, Lite mode, Bedrock/Geyser, Connect, and ConnectRPC API capabilities, and extends the core with single-process multi-listener port forwarding, incremental zero-downtime listener hot-reload, and optional per-route Hypixel compatibility optimization.

For a web management interface built specifically for Gate and Gate Extra, see [Gate Extra Manager](https://github.com/NorthlineMC/Gate-Extra-Manager).

## Additions Over Upstream Minekube Gate

Upstream Gate binds a single primary Minecraft listener (`config.bind`), supports live reload only for `config.lite.routes`, and defaults `api.bind` to `localhost:8080` while `healthService.bind` defaults to `0.0.0.0:9090`. Gate Extra adds:

- **Native Single-Process Multi-Listener (`extra.listeners`)**: Run multiple independent TCP listeners inside a single Gate Extra process without spawning one process per rule.
- **Multi-Port Independent Forwarding**: Bind distinct `host:port` listeners that each forward Minecraft Status/SLP and Login/Play traffic to different target servers.
- **Single-Port Multi-Domain Routing**: Multiple enabled lines sharing the same `listen` address share one TCP socket and dispatch incoming Minecraft Handshake packets by `ServerAddress` (exact match > partial wildcard > catch-all `*`).
- **Incremental Hot-Reload**: Updating `extra.listeners` via ConnectRPC `ApplyConfig` (or file auto-reload) works in both Classic and Lite modes. New sockets are pre-bound before state mutation (rolling back on OS bind errors), route changes on existing listeners swap routing tables atomically without closing sockets or dropping active players, and unaffected listeners are untouched.
- **Runtime Listener Inspection & Byte Counters**: Exposes `GET http://<api.bind>/extra/v1/listeners` returning active listeners, connection counts, last reload diff (`started`, `stopped`, `updated`, `affected`, `unaffected`), and cumulative forwarded ingress/egress byte counters.
- **Loopback-First Default Ports**: `api.bind` defaults to `127.0.0.1:9090` (loopback only) and `healthService.bind` defaults to `127.0.0.1:9091` to avoid port 9090 collisions and accidental public exposure.
- **Per-Route Hypixel Optimization (`hypixelOptimization`)**: Disabled by default. When enabled on a Lite route or `extra.listeners` entry:
  - Rewrites both the Minecraft Handshake `ServerAddress` (preserving Forge/FML `\x00FML...` and modern query suffixes) and `Port` to the target server.
  - Resolves `_minecraft._tcp.<host>` DNS SRV records automatically before dialing (with direct fallback when no SRV record exists).
  - Suppresses PROXY Protocol and TCPShield headers that Hypixel rejects.
  - Does not bypass Mojang/Microsoft online-mode authentication or Hypixel security checks.
- **Stream Buffer Pooling & TCP Keep-Alive**: Reuses 32 KiB `sync.Pool` buffers in `lite.pipe()` on non-Linux / non-direct-TCP transports while preserving direct `io.Copy` (`splice(2)` zero-copy) on Linux `*net.TCPConn` pairs, and enables 30s TCP keep-alive on listener and dial sockets.
  - Measured on `windows/amd64` (AMD Ryzen 9 8945HX, Go 1.27.5, `go test -bench=BenchmarkCopyStream -benchmem ./pkg/edition/java/lite`):
    - Baseline unpooled `io.Copy`: `19,869 ns/op`, `34,201 B/op`, `14 allocs/op`
    - Pooled `copyConnStream`: `6,871 ns/op`, `1,439 B/op`, `13 allocs/op`

## Configuration Example

```yaml
config:
  bind: 0.0.0.0:25565
  onlineMode: true
  servers:
    lobby: 127.0.0.1:25566
  try:
    - lobby

api:
  enabled: true
  bind: 127.0.0.1:9090

healthService:
  enabled: false
  bind: 127.0.0.1:9091

extra:
  listeners:
    # Multi-port independent forwarding
    - id: survival
      name: Survival
      enabled: true
      listen: 0.0.0.0:25566
      hosts: ["*"]
      backend: ["127.0.0.1:25571"]

    # Single-port multi-domain routing (shares 0.0.0.0:25567)
    - id: domain-alpha
      name: Alpha
      enabled: true
      listen: 0.0.0.0:25567
      hosts: ["alpha.example.com"]
      backend: ["127.0.0.1:25572"]

    - id: domain-beta
      name: Beta
      enabled: true
      listen: 0.0.0.0:25567
      hosts: ["beta.example.com"]
      backend: ["127.0.0.1:25573"]

    # Hypixel optimization (disabled by default on normal routes)
    - id: hypixel
      name: Hypixel Route
      enabled: false
      listen: 0.0.0.0:25568
      hosts: ["*"]
      backend: ["mc.hypixel.net:25565"]
      hypixelOptimization: true
```

## Build & Run

Requires Go 1.25+ (tested with Go 1.27.5).

```bash
# Build for current platform
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra .

# Cross-compile for Linux amd64 / arm64
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra-linux-amd64 .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra-linux-arm64 .

# Run
./gate-extra -c config.yml
```

### Platform Support

| Platform | Build Verified | Runtime Verified |
|---|---|---|
| Windows `amd64` | Yes | Yes (unit tests + live multi-listener E2E) |
| Linux `amd64` | Yes (cross-compiled) | Pending verification on a Linux host |
| Linux `arm64` | Yes (cross-compiled) | Pending verification on a Linux host |

A sample systemd service unit for non-root Linux deployment is provided in `deploy/gate-extra.service`.

## Upstream Projects, Third-Party Attribution & License

- **Minekube Gate** (`https://github.com/minekube/gate`): Licensed under the [Apache License 2.0](LICENSE). Gate Extra is a derivative work retaining upstream copyright notices and license terms.
- **ZBProxy** (`https://github.com/layou233/ZBProxy`): Licensed under the Apache License 2.0. The Hypixel handshake host/port rewrite, `_minecraft._tcp` SRV resolution, vectorized packet write, and pooled buffer / Linux `splice` forwarding pattern were informed by ZBProxy's design.
