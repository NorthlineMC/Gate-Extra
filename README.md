# Gate Extra

English | [简体中文](README.zh-CN.md)

Gate Extra is an unofficial derivative of [Minekube Gate](https://github.com/minekube/gate) (based on `v0.84.17`). It preserves upstream Gate's full Classic proxy, Lite mode, Bedrock/Geyser, Connect, and ConnectRPC API capabilities, and extends the core under the optional `extra:` configuration namespace with single-process multi-listener forwarding, real-time network insights, multi-outbound routing, high availability, security controls, and Minecraft protocol enhancements.

For a web management panel built specifically for Gate and Gate Extra, see [Gate Extra Manager](https://github.com/NorthlineMC/Gate-Extra-Manager).

## Additions Over Upstream Minekube Gate

Upstream Gate binds a single primary Minecraft listener (`config.bind`), supports live reload only for `config.lite.routes`, and defaults `api.bind` to `localhost:8080` while `healthService.bind` defaults to `0.0.0.0:9090`. All Gate Extra additions live under `extra:` and are 100% optional and backwards-compatible with upstream `config.yml`:

### Multi-Listener & Incremental Hot-Reload
- **Native Single-Process Multi-Listener (`extra.listeners`)**: Run multiple independent TCP listeners inside a single Gate Extra process without spawning one process per rule.
- **Multi-Port & Multi-Domain Routing**: Bind distinct `host:port` listeners for independent targets, or share a single TCP socket across multiple lines dispatched by Minecraft Handshake `ServerAddress` (exact match > partial wildcard > catch-all `*`).
- **Atomic Incremental Hot-Reload**: Updating `extra.*` via ConnectRPC `ApplyConfig` or config file reload works in both Classic and Lite modes. New listeners are pre-bound before state mutation (rolling back atomically on bind/validation errors), existing listeners swap routing tables without dropping active connections, and unaffected listeners remain untouched.
- **Loopback-First Default Ports**: `api.bind` defaults to `127.0.0.1:9090` and `healthService.bind` defaults to `127.0.0.1:9091`.

### Real-Time Network Insights & Network Doctor
- **Live Connection & Traffic Telemetry**: Tracks per-connection client-to-proxy and proxy-to-backend metrics (dial latency, duration, ingress/egress bytes and rates, disconnect reasons, and on Linux kernel `TCP_INFO` RTT/jitter/retransmits/send & receive queue bytes; non-Linux systems honestly report `kernelSupported: false`).
- **Bounded History Ring Buffer**: Retains downsampled throughput, connection, and latency samples over `1m`, `5m`, `15m`, `1h`, `6h`, and `24h` windows.
- **Structured Network Doctor (`POST /extra/v1/diagnostics`)**: Runs DNS/SRV, TCP dial, Minecraft SLP, and (on Linux) probe-socket `TCP_INFO` checks, returning measured `facts[]` separately from inferred `conclusions[]` (each referencing `basisFactIds`, severity, confidence, and recommendation).

### Advanced Routing & Multi-Outbound
- **Named Outbounds (`extra.outbounds`)**: Configure `direct`, `socks5` (RFC 1928 / RFC 1929 username/password auth), and `http_connect` (Basic auth) outbounds with `bindAddress`, `bindInterface` (`SO_BINDTODEVICE` on Linux), `ipFamily` (`auto | ipv4 | ipv6 | dual_stack`), `dialTimeout`, and `priority`.
- **Multi-Candidate Selection & DNS/SRV Cache**: Per-listener `outbound` / `outbounds` with `outboundStrategy` (`sequential | lowest_latency | highest_success | auto`, applied to new connections only), plus singleflight-coalesced `_minecraft._tcp` SRV and host DNS caching (`resolveSRV`, `dnsTTL`).
- **Route Benchmark (`POST /extra/v1/routing/benchmark`)**: Actively probes candidate outbounds against a target using TCP or Minecraft SLP and ranks candidates by latency, jitter, and loss.

### High Availability & Operations
- **Active Backend Health Checks (`extra.healthCheck` / per-listener `healthCheck`)**: Periodic TCP or Minecraft SLP probes with configurable `interval`, `timeout`, `unhealthyThreshold`, and `healthyThreshold`.
- **Failover & Weighted Balancing**: Supports `backupBackends` (automatic failover when primary backends are unhealthy) and `strategy: weighted` with `weights[]`.
- **Graceful Connection Draining (`extra.drainTimeout`, `/extra/v1/draining`)**: Stop accepting new connections while allowing active player sessions to finish within the drain timeout.
- **Maintenance Mode (`extra.maintenance` / per-listener `maintenance`)**: Serve custom offline MOTD/version/favicon and disconnect message without stopping the listener.

### Minecraft Protocol Enhancements
- **PROXY Protocol Modes (`proxyProtocolMode`)**: `off | send | receive | both` (backwards-compatible with `proxyProtocol: true`), supporting trusted PROXY Protocol v1/v2 receive and outbound header emission.
- **Handshake Suffix Preservation (`preserveHandshakeSuffix`, default `true`)**: Rewrites the handshake host while preserving Vanilla, Paper, Fabric, Forge (`\x00FML`, `\x00FML2`, `\x00FML3`), NeoForge (`\x00FORGE`), Bungee forwarding tokens, and Minecraft 26.4+ `?query` suffixes without modifying `ProtocolVersion`, `NextStatus`, auth, or Play packets.
- **Status Override (`statusOverride`)**: Override Lite SLP MOTD, version name, protocol number, player counts, and favicon per listener.
- **Per-Route Hypixel Optimization (`hypixelOptimization`, default `false`)**: Rewrites handshake host and port to the target, resolves `_minecraft._tcp` SRV records, and suppresses PROXY Protocol / TCPShield headers. Does not bypass Mojang/Microsoft online-mode authentication.

### Security & API Authentication
- **Security Guard (`extra.security`)**: Hot-reloadable IP/CIDR `allowList` / `denyList` (deny takes precedence), `maxConnectionsPerIP`, per-IP token-bucket `newConnRateLimit` and `slpRateLimit`, `handshakeTimeout`, `anomalyDetection` (burst and handshake-failure temporary auto-ban), `loopProtection`, and a bounded security event log (`/extra/v1/security/events`).
- **Bearer API Auth (`extra.apiAuth`)**: Protects all `/extra/v1/*` endpoints with constant-time `Authorization: Bearer <token>` validation and optional direct-peer-only `allowLoopbackWithoutAuth`.

### Stream Forwarding & Benchmarks
Reuses 32 KiB `sync.Pool` buffers in `lite.pipe()` on non-Linux / non-direct-TCP transports while preserving direct `io.Copy` (`splice(2)` zero-copy) on Linux `*net.TCPConn` pairs, with 30s TCP keep-alive enabled.

Measured on `windows/amd64` (AMD Ryzen 9 8945HX, Go 1.27.5, `go test -run='^$' -bench=. -benchmem -count=3 ./pkg/edition/java/lite`):

| Benchmark | Median Time | Memory / Op | Allocs / Op |
|---|---:|---:|---:|
| `BenchmarkCopyStream_BaselineUnpooled-32` | `17,057 ns/op` | `34,199 B/op` | `14 allocs/op` |
| `BenchmarkCopyStream_PooledCopyBuffer-32` | `4,833 ns/op` | `1,438 B/op` | `13 allocs/op` |
| `BenchmarkMatch-32` | `784.3 ns/op` | `48 B/op` | `1 allocs/op` |
| `BenchmarkMatchWithGroups-32` | `383.1 ns/op` | `114 B/op` | `2 allocs/op` |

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
  drainTimeout: 30s

  apiAuth:
    enabled: true
    token: "replace-with-strong-random-token"
    allowLoopbackWithoutAuth: true

  healthCheck:
    enabled: true
    mode: tcp
    interval: 10s
    timeout: 3s
    unhealthyThreshold: 3
    healthyThreshold: 1

  security:
    maxConnectionsPerIP: 20
    handshakeTimeout: 10s
    newConnRateLimit:
      enabled: true
      ratePerSec: 10
      burst: 20
    slpRateLimit:
      enabled: true
      ratePerSec: 5
      burst: 10
    loopProtection:
      enabled: true
      maxHops: 2

  outbounds:
    - name: direct-v4
      type: direct
      ipFamily: ipv4
      dialTimeout: 5s
      priority: 1
    - name: relay-socks
      type: socks5
      address: 10.0.0.2:1080
      dialTimeout: 5s
      priority: 2

  listeners:
    # Multi-port forwarding with weighted backends, failover, and outbound selection
    - id: survival
      name: Survival
      enabled: true
      listen: 0.0.0.0:25566
      hosts: ["*"]
      backend: ["10.0.1.10:25565", "10.0.1.11:25565"]
      backupBackends: ["10.0.1.20:25565"]
      strategy: weighted
      weights: [3, 1]
      outbounds: ["direct-v4", "relay-socks"]
      outboundStrategy: lowest_latency
      preserveHandshakeSuffix: true

    # Single-port multi-domain routing (shares 0.0.0.0:25567)
    - id: domain-alpha
      name: Alpha
      enabled: true
      listen: 0.0.0.0:25567
      hosts: ["alpha.example.com"]
      backend: ["127.0.0.1:25572"]
      proxyProtocolMode: send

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

## HTTP JSON API (`/extra/v1/*`)

Exposed on `api.bind` (default `127.0.0.1:9090`). When `extra.apiAuth.enabled` is `true`, send `Authorization: Bearer <token>`.

| Method & Path | Description |
|---|---|
| `GET /extra/v1/listeners` | Active listeners, connection counts, reload diff, and total byte counters |
| `POST /extra/v1/diagnostics` | Network Doctor probe (DNS/SRV, TCP, SLP, Linux `TCP_INFO`) returning `facts[]` and `conclusions[]` |
| `GET /extra/v1/insights/overview` | Live global throughput, connection counts, latency, drain/maintenance, and security totals |
| `GET /extra/v1/insights/connections` | Active connections with per-leg TCP metrics, dial latency, and byte counters |
| `GET /extra/v1/insights/history?range=1m\|5m\|15m\|1h\|6h\|24h` | Ring-buffer time-series metrics |
| `POST /extra/v1/routing/benchmark` | Probe candidate outbounds against a target and rank by latency, jitter, and loss |
| `GET /extra/v1/health/backends` | Active backend health check states, RTT, and consecutive pass/fail counts |
| `GET /extra/v1/draining` / `POST /extra/v1/draining` | Inspect or toggle graceful connection draining |
| `GET /extra/v1/security/events` | Recent security guard events and active temporary bans |

### Network Diagnostics Example

```bash
curl -s -X POST http://127.0.0.1:9090/extra/v1/diagnostics \
  -H "Content-Type: application/json" \
  -d '{"target":"mc.hypixel.net:25565","hypixelOptimization":true}'
```

## Build & Deployment

Requires Go 1.25+ (verified with Go 1.27.5).

```bash
# Build for current platform
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra .

# Cross-compile for Linux amd64 / arm64 and Windows amd64
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra-linux-amd64 .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra-linux-arm64 .
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra.exe .

# Run
./gate-extra -c config.yml
```

### Platform Verification Status

| Platform | Build Verified | Runtime Verified |
|---|---|---|
| Windows `amd64` | Yes | Yes (unit tests, benchmarks, live multi-listener & Manager E2E) |
| Linux `amd64` | Yes (cross-compiled) | Pending live Linux host verification (including `TCP_INFO` / `SO_BINDTODEVICE`) |
| Linux `arm64` | Yes (cross-compiled) | Pending live Linux host verification (including `TCP_INFO` / `SO_BINDTODEVICE`) |

A non-root Linux systemd service template is provided at `deploy/gate-extra.service`.

## Security Notes

- Keep `api.bind` on `127.0.0.1:9090` unless remote multi-node management is required; when exposing `api.bind` beyond loopback, enable `extra.apiAuth` with a high-entropy Bearer token and place the endpoint behind TLS or a private network (WireGuard/Tailscale).
- Only enable `proxyProtocolMode: receive` or `both` on listeners fronted by a trusted load balancer or proxy, because PROXY Protocol headers override the perceived client IP.

## Upstream Projects, Attribution & License

- **Minekube Gate** (`https://github.com/minekube/gate`): Licensed under the [Apache License 2.0](LICENSE). Gate Extra is a derivative work retaining upstream copyright notices and license terms.
- **ZBProxy** (`https://github.com/layou233/ZBProxy`): Licensed under the Apache License 2.0. The Hypixel handshake host/port rewrite, `_minecraft._tcp` SRV resolution, vectorized packet write, and pooled buffer / Linux `splice` forwarding pattern were informed by ZBProxy's design.
