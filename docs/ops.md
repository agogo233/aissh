# aigate 运维手册

## 信任边界与威胁模型

```
可信域（你的基础设施）
 ├─ 管理员 + adminToken（管理面）
 ├─ aigate 进程（单进程三监听：MCP :8080 / 数据面 :9090 / 管理面 :9091；
 │   持有 SSH 私钥路径、策略、审计）
 └─ 反代（TLS 终结）

半可信域
 └─ AI 客户端：只持 MCP_TOKEN（MCP 层）或 gateway principal token（exec 层）。
    能做的：在其 principal 的主机/动作/写权限范围内发起非交互 exec。
    不能做的：接触 SSH 凭据、绕过命令策略、查看其他 principal 的数据。
    注：MCP 层与数据面同进程，失去进程级隔离；MCP 重启/故障会连带影响执行面。

不可信域
 └─ 目标主机（命令在其上执行；输出经脱敏后返回）。
```

主要威胁与对策：

| 威胁 | 对策 |
|---|---|
| 管理员 token 泄露 → 完全控制 | 只存 `sha256` 哈希（`adminTokenHash`）；轮换即改 secret 重启；管理口仅内网 + 反代白名单；per-IP 限流 |
| AI 越权执行 | 策略（主机/动作/写权限/raw）在网关侧强制执行；只读 principal 无法写；三级并发 + 限流 |
| 重复执行（AI 重试） | `request_id` 幂等：重放首次结果（24h 窗口）；执行中 409；429 不缓存可重试；窗口过期后视为新请求（重新执行） |
| 命令注入 | action 参数字符白名单 + shell 重引号；raw 模式 AST 解析 + 包裹/危险命令拦截（默认关）；raw 黑名单属纵深防御，真实边界是 AST 拒绝复合语法与 `allowedCommands` argv0 白名单 |
| 凭据外泄 | 输出默认脱敏（私钥/Bearer/Basic/URL 密码/键值）；审计同步落库 fail-closed；twoPhase 崩溃留证 |
| 主机伪造（MITM） | 默认 strict 主机密钥校验（known_hosts / 指纹 pin）；tofu 仅显式启用 |
| 审计不可抵赖 | 每次执行写审计（含 session_id）；变更写 config_changes；备份用 `VACUUM INTO` |
| 容器逃逸 | 非 root、只读根文件系统、`cap_drop: ALL`、`no-new-privileges` |

## 目录与数据

| 路径 | 内容 | 权限 |
|---|---|---|
| `/etc/ssh-gateway/config.yaml` | bootstrap（listen/audit/admin + yaml 策略） | 0640+ |
| `/etc/ssh-gateway/keys/*` | SSH 私钥（网关独占） | 0600，属主=运行用户 |
| `/etc/ssh-gateway/known_hosts` | 主机密钥库（tofu 会追加写） | 可写（tofu 时） |
| `/var/lib/ssh-gateway/audit.db` | 执行审计 + 幂等表 | 0600 |
| `/var/lib/ssh-gateway/config.db` | 可写策略（`configStore: db` 时） | 0600 |

> 非 root 运行时，bind mount 的密钥目录须可被容器运行用户（uid 65532）读取：
> `chown -R 65532:65532 deploy/gateway` 或将密钥放入独立只读挂载并保证可读。

## 备份

数据库用在线备份（`VACUUM INTO`），**不要**直接拷贝运行中的 WAL 文件。

- 代码接口：`audit.Store.Backup(dst)`、`configdb.DB.Backup(dst)`；
  `dst` 必须是新文件且父目录可写（目标已存在会报 `output file already exists`）。
- 网关镜像为 alpine（无 sqlite3 且根文件系统只读），用一次性容器做备份：

```bash
# 命名卷随 compose 项目：先 `docker volume ls` 确认实际卷名（默认 <项目名>_gateway-audit）
docker run --rm --user 65532 -v gateway-audit:/v alpine:3.20 sh -c \
  "apk add --no-cache sqlite >/dev/null 2>&1 && \
   sqlite3 /v/config.db \".backup /v/config-$(date +%F-%H%M%S).db\" && \
   sqlite3 /v/audit.db \".backup /v/audit-$(date +%F-%H%M%S).db\""
```

  （`--user 65532` 防止卷内新文件变成 root 属主。）备选：停网关后直接
  拷贝 `.db` 文件（停写后 WAL 已 checkpoint）。后续计划：管理面暴露
  backup 端点直接调用上述 `Backup` 接口。

建议：每日定时备份两个 DB 到对象存储，保留 N 份。

## 恢复

1. 停网关（`docker compose stop aigate`）。
2. 用备份文件覆盖 `/var/lib/ssh-gateway/{audit,config}.db`（先备份当前文件）。
3. 在一次性容器内（网关镜像无 sqlite3，命令同备份节）执行
   `sqlite3 <db> "PRAGMA integrity_check;"` 通过后启动。
4. 校验：`GET /healthz`、管理面 `/v1/admin/validate` 返回 `valid: true`。

## 升级

1. 备份两个 DB（见上）。
2. **升级到非 root 镜像（uid 65532）前**：旧镜像以 root 创建的数据卷属主是
   root:root，非 root 进程无法写入。首次切换时执行一次：
   ```bash
   docker run --rm -v gateway-audit:/v alpine:3.20 \
     sh -c "apk add --no-cache sudo >/dev/null 2>&1; chown -R 65532:65532 /v"
   ```
   （新建部署无此问题，命名卷首次初始化即继承镜像内目录属主。）
3. 构建/拉取新镜像，`docker compose up -d`。
4. 迁移是向前兼容的（`schema_version` 递增，旧库自动加列/建索引）；
   回滚到旧二进制前**先恢复上一步的 DB 备份**（旧二进制不会应用/识别
   新 schema 的新增内容，但能打开旧表）。
5. `configStore: db` 且策略被写坏时，网关自动回退到 YAML 策略（日志有告警），
   管理面 `/v1/admin/validate` 可见原因。
6. **切 `configStore: db` 前**确认 YAML 已显式设置全部 `exec.*`（尤其 `exec.allow`）：
   首次导入会把 Build 缺省值固化进数据库（如 `exec.allow=false`），此后以数据库
   为准、修改 YAML 不再生效。需要放开请在管理面「设置」页修改。

## 令牌与密钥轮换

- AI principal 令牌：管理面创建新令牌（明文一次）→ 下发 AI 客户端 →
  吊销旧令牌（保留至少两个活动令牌以支持平滑轮换）。
- 管理员 token：改 `adminTokenHash`（或 secret）后重启网关。
- MCP_TOKEN / GATEWAY_TOKEN：改环境变量后重启 aigate 容器（MCP_TOKEN 留空可整层关闭 MCP）。
- SSH 私钥：替换 `keys/*` 文件即可（网关每次执行读取），建议同时更新主机指纹。

## 监控建议

- 网关 `/healthz` 探活；管理口 9091 不对外。
- 告警指标：审计 `denied=true` 速率、`exit_code=-1`（连接失败）速率、
  配置 `validate` 失败、`config.db`/`audit.db` 备份失败、磁盘占用（保留期）。
- 审计 CSV 导出供合规留档（公式注入已防护）。
