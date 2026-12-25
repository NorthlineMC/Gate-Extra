# Gate Extra

[English](README.md) | 简体中文

Gate Extra 是 [Minekube Gate](https://github.com/minekube/gate)（基于 `v0.84.17`）的非官方衍生版本，而非从零开发的 Minecraft 代理。项目完整保留了上游 Gate 的经典代理、Lite 轻量转发、Bedrock/Geyser、Connect 与 ConnectRPC API 能力，并在可选的 `extra:` 配置命名空间下扩展了单进程多监听器、实时网络监控与诊断、多出站路由、高可用、安全防护及 Minecraft 协议增强能力。

配套 Web 管理面板请参见 [Gate Extra Manager](https://github.com/NorthlineMC/Gate-Extra-Manager)。

## 相对于上游 Gate 的新增功能

上游 Gate 仅支持单个主监听地址（`config.bind`），热重载仅覆盖 `config.lite.routes`，且默认 `api.bind` 为 `localhost:8080`、`healthService.bind` 为 `0.0.0.0:9090`。Gate Extra 的全部扩展配置均位于 `extra:` 下，完全可选并向后兼容上游 `config.yml`：

### 多监听器与增量热重载
- **原生单进程多监听器 (`extra.listeners`)**：在单个 Gate Extra 进程内同时管理多个 TCP 监听端口，无需为每条转发规则启动独立进程。
- **多端口独立转发与单端口多域名分流**：支持不同 `listen` 地址独立转发，也支持多条线路共享单一 TCP 套接字并按握手 `ServerAddress` 分流（精确匹配 > 通配符 > 默认 `*`）。
- **原子增量热重载**：在经典代理与 Lite 模式下均支持通过 ConnectRPC `ApplyConfig` 或文件重载更新全部 `extra.*` 配置；新增端口先预绑定（失败则原子回滚），已有端口的路由变更无缝替换而不中断在线连接，未受影响端口零中断运行。
- **本地回环默认端口**：默认 `api.bind: 127.0.0.1:9090`、`healthService.bind: 127.0.0.1:9091`。

### 实时网络监控与网络医生
- **连接级实时观测**：追踪每条连接的客户端到代理、代理到后端双段指标（建连耗时、持续时长、入站/出站字节与速率、断开原因；Linux 下通过内核 `TCP_INFO` 与队列 ioctl 采集 RTT、抖动、重传率与收发队列字节数，非 Linux 系统如实返回 `kernelSupported: false`）。
- **有界环形历史缓冲**：支持 `1m`、`5m`、`15m`、`1h`、`6h`、`24h` 多时间窗口的吞吐量、连接数与延迟趋势查询。
- **结构化网络医生 (`POST /extra/v1/diagnostics`)**：执行 DNS/SRV、TCP 建连、Minecraft SLP 与（Linux 下）探测套接字 `TCP_INFO` 检查，严格区分实测事实（`facts[]`）与推断结论（`conclusions[]`，附 `basisFactIds`、严重度、置信度与建议）。

### 高级路由与多出站
- **命名出站 (`extra.outbounds`)**：支持 `direct`、`socks5`（RFC 1928 / RFC 1929 用户名密码认证）与 `http_connect`（Basic 认证），支持 `bindAddress`、`bindInterface`（Linux `SO_BINDTODEVICE`）、`ipFamily`（`auto | ipv4 | ipv6 | dual_stack`）、`dialTimeout` 与 `priority`。
- **多候选出站策略与 DNS/SRV 缓存**：支持按线路配置 `outbound` / `outbounds` 及 `outboundStrategy`（`sequential | lowest_latency | highest_success | auto`，仅影响新连接），内置带 singleflight 合并的 `_minecraft._tcp` SRV 与主机 DNS 缓存（`resolveSRV`、`dnsTTL`）。
- **路由测速 (`POST /extra/v1/routing/benchmark`)**：针对目标地址并发探测候选出站的 TCP 或 Minecraft SLP 延迟、抖动与丢包率并给出排序推荐。

### 高可用与运维控制
- **主动后端健康检查 (`extra.healthCheck` / 线路级 `healthCheck`)**：周期性执行 TCP 或 Minecraft SLP 探测，支持自定义 `interval`、`timeout`、`unhealthyThreshold` 与 `healthyThreshold`。
- **主备切换与加权均衡**：支持 `backupBackends`（主后端不健康时自动切至备后端）与 `strategy: weighted`（配合 `weights[]`）。
- **优雅连接排空 (`extra.drainTimeout`、`/extra/v1/draining`)**：停止接收新连接并等待现有活跃玩家在超时时间内自然断开。
- **维护模式 (`extra.maintenance` / 线路级 `maintenance`)**：无需停止监听即可返回自定义离线 MOTD/版本/图标与登录拒绝提示。

### Minecraft 协议增强
- **PROXY Protocol 模式 (`proxyProtocolMode`)**：支持 `off | send | receive | both`（兼容旧版 `proxyProtocol: true`），支持可信代理场景下的 v1/v2 接收解析与出站发送。
- **握手后缀保留 (`preserveHandshakeSuffix`，默认 `true`)**：重写握手目标域名时完整保留 Vanilla、Paper、Fabric、Forge（`\x00FML` / `\x00FML2` / `\x00FML3`）、NeoForge（`\x00FORGE`）、Bungee 转发令牌以及 Minecraft 26.4+ `?query` 属性后缀，不改动 `ProtocolVersion`、`NextStatus`、认证或游戏数据包。
- **自定义状态覆盖 (`statusOverride`)**：按线路自定义 Lite 模式下的 SLP MOTD、版本名、协议号、在线/最大人数与图标。
- **按线路 Hypixel 优化 (`hypixelOptimization`，默认 `false`)**：重写握手域名与目标端口、自动解析 `_minecraft._tcp` SRV 记录，并自动关闭 Hypixel 不兼容的 PROXY Protocol / TCPShield 头；不绕过 Mojang/Microsoft 正版验证。

### 安全防护与 API 鉴权
- **安全护栏 (`extra.security`)**：支持热重载的 IP/CIDR `allowList` / `denyList`（拒绝优先）、单 IP 最大连接数 `maxConnectionsPerIP`、新建连接与 SLP 令牌桶限速（`newConnRateLimit` / `slpRateLimit`）、`handshakeTimeout`、异常检测与临时自动封禁（`anomalyDetection`）、环路防护（`loopProtection`）及有界安全事件日志（`/extra/v1/security/events`）。
- **Bearer API 鉴权 (`extra.apiAuth`)**：对全部 `/extra/v1/*` 接口启用常量时间 `Authorization: Bearer <token>` 校验，并支持仅基于直连对端地址的 `allowLoopbackWithoutAuth`。

### 流转发优化与实测 Benchmark
在 `lite.pipe()` 中对非 Linux 或非直连 TCP 路径复用 32 KiB `sync.Pool` 缓冲区，在 Linux 直连 `*net.TCPConn` 路径下保留 `io.Copy` 内核 `splice(2)` 零拷贝，并默认开启 30 秒 TCP Keep-Alive。

实测数据（`windows/amd64`，AMD Ryzen 9 8945HX，Go 1.27.5，`go test -run='^$' -bench=. -benchmem -count=3 ./pkg/edition/java/lite`）：

| Benchmark | 中位数耗时 | 内存分配 / Op | 分配次数 / Op |
|---|---:|---:|---:|
| `BenchmarkCopyStream_BaselineUnpooled-32` | `17,057 ns/op` | `34,199 B/op` | `14 allocs/op` |
| `BenchmarkCopyStream_PooledCopyBuffer-32` | `4,833 ns/op` | `1,438 B/op` | `13 allocs/op` |
| `BenchmarkMatch-32` | `784.3 ns/op` | `48 B/op` | `1 allocs/op` |
| `BenchmarkMatchWithGroups-32` | `383.1 ns/op` | `114 B/op` | `2 allocs/op` |

## 配置文件示例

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
    # 多端口转发：加权负载均衡 + 备后端故障转移 + 多出站择优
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

    # 单端口多域名分流（共享 0.0.0.0:25567）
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

    # Hypixel 优化示例（普通线路默认关闭）
    - id: hypixel
      name: Hypixel Route
      enabled: false
      listen: 0.0.0.0:25568
      hosts: ["*"]
      backend: ["mc.hypixel.net:25565"]
      hypixelOptimization: true
```

## HTTP JSON API (`/extra/v1/*`)

监听在 `api.bind`（默认 `127.0.0.1:9090`）。启用 `extra.apiAuth.enabled` 后需携带请求头 `Authorization: Bearer <token>`。

| 方法与路径 | 说明 |
|---|---|
| `GET /extra/v1/listeners` | 活跃监听器状态、连接数、热重载差异与累计字节计数 |
| `POST /extra/v1/diagnostics` | 网络医生探测（DNS/SRV、TCP、SLP、Linux `TCP_INFO`），返回 `facts[]` 与 `conclusions[]` |
| `GET /extra/v1/insights/overview` | 全局实时吞吐、连接数、延迟、排空/维护状态与安全统计 |
| `GET /extra/v1/insights/connections` | 活跃连接明细（含双段 TCP 指标、建连耗时与收发字节） |
| `GET /extra/v1/insights/history?range=1m\|5m\|15m\|1h\|6h\|24h` | 环形缓冲区历史时序数据 |
| `POST /extra/v1/routing/benchmark` | 对候选出站执行 TCP/SLP 测速并返回综合评分与推荐出站 |
| `GET /extra/v1/health/backends` | 后端主动健康检查状态、探测延迟与连续成功/失败计数 |
| `GET /extra/v1/draining` / `POST /extra/v1/draining` | 查询或切换优雅连接排空状态 |
| `GET /extra/v1/security/events` | 最近安全拦截事件与当前临时封禁列表 |

### 网络诊断调用示例

```bash
curl -s -X POST http://127.0.0.1:9090/extra/v1/diagnostics \
  -H "Content-Type: application/json" \
  -d '{"target":"mc.hypixel.net:25565","hypixelOptimization":true}'
```

## 构建与部署

需要 Go 1.25+（已使用 Go 1.27.5 验证）。

```bash
# 构建当前平台可执行文件
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra .

# 交叉编译 Linux amd64 / arm64 与 Windows amd64
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra-linux-amd64 .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra-linux-arm64 .
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra.exe .

# 运行
./gate-extra -c config.yml
```

### 平台验证状态

| 平台 | 构建验证 | 实机运行验证 |
|---|---|---|
| Windows `amd64` | 已通过 | 已通过（单元测试、Benchmark、多监听器与 Manager 联调 E2E） |
| Linux `amd64` | 已通过（交叉编译） | 待在真实 Linux 主机环境验证（含 `TCP_INFO` / `SO_BINDTODEVICE`） |
| Linux `arm64` | 已通过（交叉编译） | 待在真实 Linux 主机环境验证（含 `TCP_INFO` / `SO_BINDTODEVICE`） |

非 root 运行的 Linux systemd 服务模板见 `deploy/gate-extra.service`。

## 安全注意事项

- 除非需要远程多节点管理，否则保持 `api.bind` 仅绑定在 `127.0.0.1:9090`；对外或跨机暴露时务必启用 `extra.apiAuth` 并使用高熵随机令牌，同时置于 TLS 或私有网络（如 WireGuard/Tailscale）之后。
- 仅在前端存在可信负载均衡或上游代理时启用 `proxyProtocolMode: receive` 或 `both`，避免客户端伪造源 IP。

## 上游项目、第三方来源与许可证

- **Minekube Gate**（`https://github.com/minekube/gate`）：采用 [Apache License 2.0](LICENSE)。Gate Extra 为其衍生作品，完整保留上游版权与许可证声明。
- **ZBProxy**（`https://github.com/layou233/ZBProxy`）：采用 Apache License 2.0。Hypixel 握手域名/端口重写、`_minecraft._tcp` SRV 解析、向量化写包与池化缓冲区/Linux `splice` 转发模式参考了 ZBProxy 的相关实现思路。
