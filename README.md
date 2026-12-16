# eos-sniper

[eoscloud.io](https://eoscloud.io)（netcup EOS Cloud）自动抢机与初始化工具，纯 Python 3.9+ 标准库实现（**零第三方依赖**），围绕 `eosctl` 提供**安全控制、风控防呆、配额自停与全生命周期 CLI 管理**。

> **免责声明 / Notice**：请遵守 EOS Cloud 官方服务条款与接口速率限制。本工具默认开启保守轮询间隔（`>= 3s` + 随机抖动）、429 指数退避、组织配额满自动停机及 `--dry-run` 演练模式，请勿用于恶意刷接口或破坏性用途。

---

## 核心特性与控制机制

### 1. 敏感信息与安全控制
- **零敏感硬编码**：所有路径通过 `--workdir` / `--config`（支持放在子命令之前或之后）或调用环境中的 `EOS_SNIPER_HOME` / `EOS_SNIPER_CONFIG` 动态解析；配置、凭据、状态、日志与隔离的 `eosctl-config/` 全部纳入 `.gitignore`。
- **环境变量优先覆盖**：支持通过 `EOS_SNIPER_ROOT_PASSWORD`、`EOS_SNIPER_SSH_PUBLIC_KEYS`、`EOS_SNIPER_SSH_PUBLIC_KEY_FILE`、`EOS_SNIPER_TELEGRAM_BOT_TOKEN`、`EOS_SNIPER_TELEGRAM_CHAT_ID`、`EOS_SNIPER_WEBHOOK_URL` 注入敏感配置，自动写回新发现的 Block 时**绝不把环境变量中的密钥落盘**到 `config.json`；调用 `eosctl` / `systemctl` / `journalctl` 等子进程时自动剥离 `EOS_SNIPER_*` 密钥变量。
- **SSH 公钥优先 & 防命令注入**：
  - 支持配置 `ssh.authorized_keys` / `ssh.authorized_keys_file`；`ssh.allow_password_auth` 支持 `null`（自动模式：配置了公钥（含环境变量）时自动关闭密码登录，仅配置 `root_password` 时自动开启密码登录，防止新机 SSH 锁死），也可显式设为 `true` / `false`。
  - Root 密码与公钥全部经 Base64 编码后通过 `base64 -d` 管道写入，并使用 `00-eos-sniper.conf` 高优先级 drop-in + `sshd -t` 校验，兼顾 Debian / Ubuntu / RHEL / Alpine。
- **可控的密码通知与日志脱敏**：
  - 抢机成功通知默认附带已配置的 Root 密码（`notifications.include_password: true`，方便手机端直接 SSH 连接）；若推送到共享群组/公开 Webhook，可设为 `false` 隐藏明文密码。
  - `provisioned.json` 默认不保存明文密码（`safety.store_password_in_state: false`），`status` 命令默认掩码密码（需 `--show-secrets` 显式查看）。
  - 日志格式器（覆盖异常堆栈）自动脱敏 Telegram Bot URL、Bearer Token 与敏感字面量（含 Base64 形态），`sniper.log` 自动以 `0600` 权限创建；`validate --fix-perms` 自动检查并修复 `config.json`、`credentials.env`、`provisioned.json`、`sniper.log`（`0600`）与 `eosctl-config/`（`0700`/`0600`）权限。

### 2. 抢机风控与防呆控制
- **限流下限与抖动退避**：
  - 强制轮询间隔安全下限（`>= 1.5s`，默认 `3.0s`）与随机抖动（`jitter_ratio: 0.15`）。
  - 遇 HTTP `429` 自动按 `Retry-After`（保证实际休眠不低于 `Retry-After`）或指数退避至 `max_backoff_sec`（默认 `60s`）。
  - `direct_probe_interval_sec` 默认关闭（`0`），开启时强制下限 `>= 30s` 且每周期仅轮询探测单个符合条件的 Block，避免批量探测撞 429。
- **配额满自动停机 (`orgMemoryLimitReached` / `quotaExceeded`)**：
  - 实时解析 `remainingMemoryGib`：若剩余内存足以容纳候选降级规格，自动降级尝试更小规格；若剩余内存为 0 或无适配规格，立即触发 `stop_on_quota_exhausted` 优雅停机并推送通知，不再无休止刷 422。
- **下架/不可用规格自动冷却 (`productUnavailable`)**：
  - 遇到 `compute.vms.errors.productUnavailable` 自动标记冷却（默认 `1800s`）并立即切到下一个候选规格，避免死磕已下架 SKU。
- **认证熔断 (`auth_error`，退出码 `4`)**：连续认证失败达到阈值（默认 3 次）自动告警并以退出码 `4` 停机；systemd unit 默认配置 `RestartPreventExitStatus=4`，避免认证失效时死循环重启。
- **两段式优雅停机**：
  - 首次收到 `SIGTERM` / `SIGINT` 时停止继续抢机，但会等待已创建成功的 VM 完成公网 IP 绑定与 SSH 初始化（systemd 默认 `TimeoutStopSec=180`），避免中途放弃导致孤立 IP 或未配置 SSH。
  - 再次收到 `SIGTERM` / `SIGINT` 时强制中断剩余等待循环并记录 `stage="interrupted"`。
- **单实例文件锁 & 运行时软暂停**：
  - `fcntl.flock` 文件锁防止手动执行与 `systemd` 重复启动造成双倍请求或超开。
  - 支持 `pause` / `resume` 在不杀进程、不打断已创建 VM 初始化的前提下随时暂停或恢复抢机循环。
- **精细化范围与建网开关**：
  - `filters.allowed_architectures` / `include_blocks` / `exclude_blocks` 精准限定目标范围。
  - `bootstrap.auto_discover_blocks` 与 `bootstrap.auto_bootstrap_network` 默认 `false`（按需显式开启）；开启 `auto_bootstrap_network` 后，预配置但缺少 `network_id` 的 Block 也会自动初始化网络并写回 `config.json`。
  - `bootstrap.acl_policy` 支持 `none` / `ssh_only`（默认，仅放行 TCP SSH 端口）/ `allow_all`。
  - 支持 `count_mode`（`total` / `new`）、`max_new_vms_per_run` 与 `max_runtime_sec` 硬上限。
- **零写操作演练模式 (`--dry-run`)**：所有写 API 调用统一经由 `EosctlClient.run_mutating()` 闸门拦截，确保 `--dry-run` 绝不触发任何云端变更。

### 3. 运行与交互控制（全套 CLI）

全局参数（可放在子命令前或子命令后）：`--version`、`--workdir DIR`（覆盖 `EOS_SNIPER_HOME`）、`--config PATH`（覆盖 `EOS_SNIPER_CONFIG`）。

| 命令 | 作用 |
| :--- | :--- |
| `python3 sniper.py init [--from-example] [--force]` | 交互式配置向导（实时拉取 Blocks / Networks / 规格 / 镜像，自动匹配架构并生成 `0600` 配置）或复制示例模板 |
| `python3 sniper.py discover [--json]` | 只读巡检当前账号的 Blocks（含 `vms:_create` 实时状态）、网络、在售规格、镜像和现有 VM |
| `python3 sniper.py validate [--online] [--fix-perms]` | 离线/在线体检配置、占位符、文件权限及云端资源 ID / 网络归属 / 过滤器一致性 |
| `python3 sniper.py run [--dry-run] [--once] [--max-runtime SEC] [--log-level LEVEL] [--no-file-log]` | 前台运行抢机（支持演练模式、单轮执行、运行时长上限与日志级别） |
| `python3 sniper.py status [--offline] [--show-secrets] [--lines N] [--service-name NAME]` | 查看实例锁、暂停状态、systemd 状态、实时 Block 开放情况、已开 VM 与日志 |
| `python3 sniper.py pause [--reason "..."]` / `resume` | 运行时优雅暂停 / 恢复抢机循环 |
| `python3 sniper.py install-service [--service-name NAME] [--user USER] [--enable] [--start] [--dry-run]` | 自动生成并安装 systemd 服务（含路径转义、`UMask=0077`、`RestartPreventExitStatus=4`、`TimeoutStopSec=180`） |
| `python3 sniper.py uninstall-service [--service-name NAME]` | 停止、禁用并卸载已安装的 systemd 服务 |
| `python3 sniper.py start \| stop \| restart [--service-name NAME]` | 一键控制已安装的 systemd 服务 |
| `python3 sniper.py logs [-n/--lines N] [-f/--follow] [--file] [--service-name NAME]` | 查看 systemd journal 日志（未安装 unit 或传入 `--file` 时自动读取 `sniper.log`） |

---

## 快速开始

### 1. 环境准备
- Linux / macOS，Python `>= 3.9`
- 已安装官方 [`eosctl`](https://eoscloud.io) CLI（确认 `eosctl version` 可执行）

```bash
git clone https://github.com/beiqi7/eos-sniper.git
cd eos-sniper
```

### 2. 配置 EOS 认证
方式 A（推荐，适合后台常驻）：配置 OAuth Service Client 凭据
```bash
cp credentials.example.env credentials.env
chmod 600 credentials.env
# 编辑 credentials.env，取消注释并填入 EOS_CLIENT_ID 与 EOS_CLIENT_SECRET
```

方式 B：使用隔离目录交互登录
```bash
mkdir -p ./eosctl-config && chmod 700 ./eosctl-config
XDG_CONFIG_HOME="$PWD/eosctl-config" EOS_NO_TELEMETRY=1 eosctl login
```

### 3. 生成配置并校验
```bash
# 交互式向导（推荐，自动拉取当前账号真实 Block/规格/镜像 ID）
python3 sniper.py init

# 体检配置 + 权限检查 + 在线验证 ID 与登录态
python3 sniper.py validate --online --fix-perms
```

### 4. 先演练，再正式运行
```bash
# 零写操作演练一轮（绝不创建任何云资源）
python3 sniper.py run --dry-run --once

# 前台运行
python3 sniper.py run
```

### 5. 部署为 systemd 后台服务
```bash
# 先预览渲染出的 unit 文件
python3 sniper.py install-service --dry-run

# 正式安装并启用启动（默认 User=root；如需非 root 运行请传 --user <username>）
sudo python3 sniper.py install-service --enable --start

# 日常控制（如服务以 root 运行，建议用 sudo 查看锁与 0600 状态文件）
sudo python3 sniper.py status
sudo python3 sniper.py pause --reason "临时维护"
sudo python3 sniper.py resume
sudo python3 sniper.py logs -f
sudo python3 sniper.py stop
sudo python3 sniper.py uninstall-service
```

---

## 配置说明（`config.json`）

完整模板见 [config.example.json](config.example.json)。同时向后兼容早期扁平结构（`root_password`、`poll_interval_sec`、`telegram_bot_token` 等顶层键）。若通过环境变量指定运行路径，请在调用 Shell 中导出 `EOS_SNIPER_HOME` / `EOS_SNIPER_CONFIG`（不要写在 `credentials.env` 内）。

核心控制项速查：
- `target_count` / `count_mode`：`total` 表示组织内总 VM 达标即停；`new` 表示仅计本次运行新开台数。
- `max_new_vms_per_run`：单次运行最大新开台数硬上限（`0` 为不限）。
- `products`：按优先级排序的规格列表（主规格 -> 降级规格），遇 `productUnavailable` 或剩余内存不足时自动按序降级。
- `filters`：`allowed_architectures`、`include_blocks`、`exclude_blocks`。
- `bootstrap`：`auto_discover_blocks`、`auto_bootstrap_network`、`acl_policy`（`none` / `ssh_only` / `allow_all`）。
- `rate_limit`：`poll_interval_sec`（下限 `1.5`）、`jitter_ratio`（上限 `0.5`）、`direct_probe_interval_sec`（`0` 关闭，开启时下限 `30`）、`max_backoff_sec`、`create_cooldown_sec`、`max_create_attempts_per_cycle`、`product_unavailable_cooldown_sec`。
- `safety`：`stop_on_quota_exhausted`、`stop_on_auth_error`、`auth_error_threshold`、`max_runtime_sec`、`store_password_in_state`。
- `ssh`：`configure_ssh`、`authorized_keys`、`authorized_keys_file`、`root_password`、`allow_password_auth`（`null` 自动模式 / `true` / `false`）、`sshd_port`。
- `notifications`：`webhook_url`、`telegram_bot_token`、`telegram_chat_id`、`include_password`（默认 `true`，共享渠道可设为 `false`）、`notify_on_start`、`notify_on_stop`。

---

## 开发与测试

```bash
python3 -m unittest discover -s tests -v
```

---

## License

[MIT](LICENSE)
