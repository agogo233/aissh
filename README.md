# aigate — AI 受控 SSH 执行网关

让 AI 客户端通过 Model Context Protocol（MCP）执行受控 SSH 命令，
AI 全程不接触任何 SSH 凭据。命令策略、凭据、审计集中在轻量网关。

```
AI 客户端 ──MCP SSE (Bearer MCP_TOKEN)──┐
管理员 ──内嵌 UI + /v1/admin (admin token)──┤
                                          ▼
                     aigate（单进程） ──SSH(密钥只在此)──> 目标主机
                      ├─ MCP 入口 :8080（可选，MCP_TOKEN 开启）
                      ├─ 数据面 :9090  鉴权/策略/执行/审计（principal token）
                      └─ 管理面 :9091  内嵌 UI + /v1/admin（仅 configStore=db）
```

MCP 入口与数据面同进程，经 `127.0.0.1` 回环用 `GATEWAY_TOKEN` 调用数据面，
principal 身份、策略与审计仍只落在数据面一侧。

## 组件

| 监听 | 默认端口 | 职责 |
|---|---|---|
| 数据面 | 9090 | 鉴权（principal token）、命令策略、SSH 执行、输出脱敏、SQLite 审计（两阶段 + 定时清理）；不对外发布 |
| MCP 入口 | 8080 | MCP SSE，工具 `ssh_exec` / `list_hosts`；未设 `MCP_TOKEN` 时不启动 |
| 管理面 | 9091 | 内嵌 Web UI + `/v1/admin` API（`configStore: db` 且配置 admin token 时启用） |

网关配置管理：目标主机与凭据引用、主机密钥校验（strict/tofu/指纹 pin）、
principal 策略（主机/动作/raw/写权限/限流/并发/超时）、action 模板、
token（仅存 sha256 哈希）、审计保留与脱敏开关。
策略存储默认 `configStore: yaml`（`deploy/gateway/config.yaml`）；
设为 `db` 后策略入 SQLite（`configDB`），由管理面读写并热重载，YAML 作为首启导入与回退。

## 构建

```bash
go build -o aigate ./cmd/aigate
```

管理 UI（`web/dist`，零依赖原生 JS）已 `go:embed` 进二进制，无需单独构建。

## 快速启动（Docker）

```bash
cd deploy
mkdir -p gateway/keys && cp gateway/config.yaml.example gateway/config.yaml
# 填入 hosts/tokens/principals，并放置私钥到 gateway/keys/
TOKEN=$(openssl rand -hex 32)
printf '  - hash: "sha256:%s"\n    principal: ai-readonly\n' \
  "$(printf %s "$TOKEN" | sha256sum | awk '{print $1}')" >> gateway/config.yaml
export GATEWAY_TOKEN="$TOKEN" MCP_TOKEN="$(openssl rand -hex 32)"
# 仅运行数据面/管理面（不要 MCP 入口）时可省略 MCP_TOKEN
docker compose up -d --build
```

AI 客户端以 SSE transport 连接 `http://<host>:8080/sse`，请求头带
`Authorization: Bearer <MCP_TOKEN>`。

## MCP 环境变量（可选层）

未设 `MCP_TOKEN` 时 MCP 入口不启动（纯数据面/管理面运行）。

| 变量 | 必填 | 说明 |
|---|---|---|
| `MCP_TOKEN` | 启用时 | MCP 客户端须携带的 Bearer token（强随机）；留空 = 关闭 MCP 层 |
| `MCP_ADDR` | 否 | 监听地址，默认 `127.0.0.1:8080`。容器内需设为 `0.0.0.0:8080`（docker 网络），暴露面由宿主端口绑定（loopback）+ 反代控制 |
| `MCP_DEFAULT_TIMEOUT` | 否 | 默认命令超时秒数，默认 60，上限 300 |
| `GATEWAY_URL` | 否 | 数据面基址；留空时按数据面监听地址推导（通配 host → `http://127.0.0.1:<port>`） |
| `GATEWAY_TOKEN` | 启用时 | 访问数据面的 Bearer token（principal 令牌明文，**不是** MCP_TOKEN） |

> 默认部署不把 8080/9091 暴露到外网：compose 仅绑定宿主 `127.0.0.1`，
> 经 `deploy/nginx.example.conf` 的 TLS 反代对外（SSE 需 `proxy_buffering off`）。

## 管理面（admin）

启用 `configStore: db` 后，管理 API 与内嵌 Web UI 挂在 `adminListen`
（必须配置 `adminTokenHash` 或 dev-only `adminToken` 才会启动）：

- Web UI：`http://<admin-host>:<port>/`，登录后可管理
  主机/主体/令牌/动作/设置，查看审计与配置变更记录。
- API：`/v1/admin/{hosts,principals,tokens,actions,settings,audit,audit/export,changes,validate}`。
- 每次写操作：干跑校验（`/validate` 可前置）→ 落库（带变更审计）→ 热重载快照；
  校验失败不影响运行中的旧快照。
- 首次由 YAML 导入（切 `configStore: db`）时，Build 缺省值（如 `exec.allow=false`）
  会被固化入库，此后以数据库为准、修改 YAML 不再生效；切换前请在 YAML 显式
  设置全部 `exec.*`，之后可在管理面「设置」页调整。
- 令牌创建时明文仅返回一次；主机/主体编辑走 `If-Match` 乐观并发（409）；
  禁止删除最后一个主体/活动令牌。
- `If-Match` 为可选：携带时做乐观并发检查（不匹配 409），不携带则跳过
  并发检查（适合脚本一次性初始化）；UI 始终携带。
- 鉴权为逐请求 Bearer（sha256 常量时间比较）+ per-IP 限流；UI 静态资源
  无敏感数据，数据一律走鉴权 API。

## 幂等与审计关联

- `ssh_exec` 可带 `request_id`：同一 id 的重试重放首次结果（200/4xx/5xx），
  不重复执行；429 不缓存（重试重新评估配额）；执行中重复请求返回 409。
  重放窗口为首次执行起 24 小时：窗口内重试返回首次结果，
  超过后同一 id 视为新请求（命令会重新执行）。
- 每次执行携带 `session_id`，写入审计（含 pending 行），可用于关联
  请求、崩溃取证与幂等重放。

## 安全模型

- SSH 凭据只存在于网关主机（私钥文件路径 / 密码环境变量名），AI 与 MCP 层不可见。
- 命令策略（action 模板、raw AST、危险命令拦截）在数据面强制执行；输出凭据默认脱敏。
- 危险命令黑名单是**纵深防御而非安全边界**：raw 模式的真实边界是 AST 复合语法
  拒绝 + `allowedCommands` argv0 白名单（配置后生效）；`chmod`/`chown` 仅拦截
  对系统路径的递归破坏；黑名单子串匹配天然有误报与绕过面，raw 默认关闭且
  需网关与主体双重显式开启。
- MCP 层与数据面同进程：入口自带 Bearer 鉴权 + 独立监听/超时收敛，
  但失去进程级隔离（MCP 重启会连带重启执行面，升级/故障影响面合并）。
- 每次执行写 SQLite 审计：`twoPhase` 先落 pending 行再 finalize，进程崩溃仍留「已发起」证据；写失败 fail-closed。
- token 仅存 `sha256:` 哈希，明文创建时仅展示一次。
- 局域网明文 HTTP 场景建议反代加 TLS。

## 路线图

- [x] SQLite 可写配置（管理 API + 热重载）
- [x] 内嵌管理 UI（主机/主体/令牌/动作/设置/审计/变更，零依赖）
- [x] `session_id` / `request_id` 全链路关联与幂等
- [x] 非 root 镜像、备份恢复 runbook、端到端（真实 SSH）测试
- [x] 只读 principal 能力强制（`allowWrite`，新建主体默认只读）
- [x] 抽离为独立仓库（module path、CI 已迁入）

## 已知限制（首版范围外）

- 交互式 PTY、文件传输、sudo、SSH agent/证书、加密私钥、跳板机链、
  Windows 目标、多实例 HA。
- 脱敏为正则尽力而为；raw 模式本质高风险，默认关闭且仅显式启用。
- MCP 当前为 SSE 传输（后续可加 Streamable HTTP）。SSE 会话无应用层心跳：
  中间设备按自身空闲超时断连时会话即失效（nginx 示例已配 3600s 空闲窗口），
  AI 客户端应支持断线重连。
- 单 admin 身份（多管理员/多 principal 映射留待后续）。

## 许可

AGPL-3.0（见 `LICENSE`）。

> 本仓库即 aissh（独立 Go module，`github.com/agogo233/aissh`）。CI 位于 `.github/workflows/ci.yml`。
