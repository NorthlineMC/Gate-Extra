# Gate Extra

[English](README.md) | 简体中文

Gate Extra 是 [Minekube Gate](https://github.com/minekube/gate)（基于 `v0.84.17`）的非官方衍生版本，而非从零开发的 Minecraft 代理。项目完整保留了上游 Gate 的经典代理、Lite 轻量转发、Bedrock/Geyser、Connect 与 ConnectRPC API 能力，并在内核层扩展了单进程多监听器、增量零中断热重载与按线路开启的 Hypixel 兼容优化。

配套 Web 管理面板请参见 [Gate Extra Manager](https://github.com/NorthlineMC/Gate-Extra-Manager)。

## 相对于上游 Gate 的新增功能

上游 Gate 仅支持单个主监听地址（`config.bind`），热重载仅覆盖 `config.lite.routes`，且默认 `api.bind` 为 `localhost:8080`、`healthService.bind` 为 `0.0.0.0:9090`。Gate Extra 新增了以下能力：

- **原生单进程多监听器 (`extra.listeners`)**：在单个 Gate Extra 进程内同时管理多个 TCP 监听端口，无需为每条转发规则启动独立进程。
- **多端口独立转发**：不同 `listen` 地址各自独立监听，分别转发 Minecraft Status/SLP 与 Login/Play 连接至不同目标服务器。
- **单端口多域名分流**：多条启用线路共享同一 `listen` 地址时复用单一 TCP 套接字，按握手 `ServerAddress` 进行分流（精确匹配 > 通配符 > 默认 `*`）。
- **增量配置热重载**：支持在经典代理与 Lite 模式下通过 ConnectRPC `ApplyConfig` 或文件重载更新 `extra.listeners`；新增端口先预绑定（失败则整体回滚），已有端口的路由变更原子替换路由表而不中断在线玩家连接，其他未受影响端口保持零中断运行。
- **监听运行态观测与流量计数**：新增 `GET http://<api.bind>/extra/v1/listeners`，返回各监听器状态、活跃连接数、最近热重载受影响/未受影响列表以及累计入站/出站转发字节数。
- **本地回环默认端口**：默认 `api.bind: 127.0.0.1:9090`（不直接暴露公网）、`healthService.bind: 127.0.0.1:9091`，避免与 9090 端口冲突。
- **按线路 Hypixel 优化 (`hypixelOptimization`)**：默认关闭，不影响普通 Minecraft 服务器。启用后：
  - 重写握手 `ServerAddress`（保留 Forge/FML `\x00FML...` 及新版查询后缀）与握手 `Port` 为目标服务器地址及端口；
  - 拨号前自动解析 `_minecraft._tcp.<host>` DNS SRV 记录（无 SRV 记录时自动回退直连）；
  - 自动关闭 Hypixel 不兼容的 PROXY Protocol 与 TCPShield 头；
  - 不绕过 Mojang/Microsoft 正版验证或 Hypixel 安全机制。
- **缓冲区复用与 TCP Keep-Alive**：在 `lite.pipe()` 中对非 Linux 或非直连 TCP 连接使用 32 KiB `sync.Pool` 缓冲区复用，在 Linux 直连 `*net.TCPConn` 路径下保持 `io.Copy` 内核 `splice(2)` 零拷贝；监听与拨号套接字默认启用 30 秒 TCP Keep-Alive。
  - 实测 Benchmark（`windows/amd64`，AMD Ryzen 9 8945HX，Go 1.27.5，`go test -bench=BenchmarkCopyStream -benchmem ./pkg/edition/java/lite`）：
    - 优化前无池化 `io.Copy`：`19,869 ns/op`，`34,201 B/op`，`14 allocs/op`
    - 优化后 `copyConnStream`：`6,871 ns/op`，`1,439 B/op`，`13 allocs/op`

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
  listeners:
    # 多端口独立转发
    - id: survival
      name: Survival
      enabled: true
      listen: 0.0.0.0:25566
      hosts: ["*"]
      backend: ["127.0.0.1:25571"]

    # 单端口多域名分流（共享 0.0.0.0:25567）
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

    # Hypixel 优化示例（普通线路默认关闭）
    - id: hypixel
      name: Hypixel Route
      enabled: false
      listen: 0.0.0.0:25568
      hosts: ["*"]
      backend: ["mc.hypixel.net:25565"]
      hypixelOptimization: true
```

## 构建与运行

需要 Go 1.25+（已使用 Go 1.27.5 验证）。

```bash
# 构建当前平台可执行文件
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra .

# 交叉编译 Linux amd64 / arm64
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra-linux-amd64 .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X go.minekube.com/gate/pkg/version.Version=v0.84.17-extra" -o gate-extra-linux-arm64 .

# 运行
./gate-extra -c config.yml
```

### 平台支持状态

| 平台 | 构建验证 | 实机运行验证 |
|---|---|---|
| Windows `amd64` | 已通过 | 已通过（单元测试 + 真实多监听器 E2E） |
| Linux `amd64` | 已通过（交叉编译） | 待在真实 Linux 主机环境验证 |
| Linux `arm64` | 已通过（交叉编译） | 待在真实 Linux 主机环境验证 |

非 root 运行的 Linux systemd 服务模板见 `deploy/gate-extra.service`。

## 上游项目、第三方来源与许可证

- **Minekube Gate**（`https://github.com/minekube/gate`）：采用 [Apache License 2.0](LICENSE)。Gate Extra 为其衍生作品，完整保留上游版权与许可证声明。
- **ZBProxy**（`https://github.com/layou233/ZBProxy`）：采用 Apache License 2.0。Hypixel 握手域名/端口重写、`_minecraft._tcp` SRV 解析、向量化写包与池化缓冲区/Linux `splice` 转发模式参考了 ZBProxy 的相关实现思路。
