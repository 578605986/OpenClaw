# ClawArmor v8.0 — 增量取证与可信出口感知版

## 为什么要升级

v6.3.2 是报表脚本（依赖 fail2ban），v7.0 已修复注入/SSL/加密问题，但存在两个生产级缺陷：

1. **重复计数**：v7 每 5 秒重复扫描最后 1000 行日志，同一条 `Failed password` 会被反复计数，实际 1 次失败也可能触发封禁。
2. **从未启用**：服务器实际运行的是 v6.3.2 的 cron 任务，v7 的 systemd 服务没有启用，加固代码没有生效。

v8 针对这两个根因重写了处置链路，并适配「内网穿透 / 动态出口 IP」场景。

## 核心改动

| 项 | v7 | v8 |
|:--|:--|:--|
| 日志读取 | 每轮 tail 最后 1000 行 | 按 inode + offset + 头部哈希增量读取，仅处理新增行 |
| 失败计数 | 每轮重复累加 | 时间窗内去重计数，达到阈值只封禁一次 |
| 可信出口 | 固定内网段 | IP/CIDR 文件 + 内网段 + 学习到的成功登录 IP |
| 成功登录 | 无感知 | 陌生 IP 成功登录只告警，不自动封禁 |
| 防火墙 | `iptables -A INPUT` 追加 | 独立链 `CLAWARMOR` / `CLAWARMOR6`，`-C` 去重，置顶跳转 |
| 地理位置 | 内存缓存、v6 曾禁用证书校验 | 持久化缓存 + 2 秒限速 + 保持 TLS 校验 |
| 状态写入 | 直接覆盖 | 临时文件 + fsync + 原子替换，权限 0600 |
| 运行方式 | systemd（未启用） | systemd，安装时备份并注释旧 cron |

## 安装

```bash
git clone https://github.com/578605986/OpenClaw.git
cd OpenClaw
sudo bash install_v8.sh
```

安装器会自动把当前 SSH 客户端公网 IP 写入 `/etc/clawarmor/trusted_ips.txt`。**内网穿透用户必须把穿透服务器的出口 IP 段也写入该文件**，否则会收到陌生登录告警（告警不会封禁）。

## 常用命令

```bash
clawarmor diagnose            # 配置与状态
clawarmor once                # 单轮扫描（调试用）
clawarmor list                # 封禁列表
clawarmor trust 1.2.3.4 备注   # 加入可信出口
clawarmor ban 1.2.3.4         # 手动封禁
clawarmor unban 1.2.3.4       # 手动解封
clawarmor digest              # 立即生成并发送一次汇总邮件
clawarmor init-offset         # 偏移定位到日志末尾（安装时自动执行，防历史回放）
clawarmor key-init            # 从历史日志提取密钥指纹基线（安装时自动执行）
clawarmor trust-key SHA256:xx # 登记新密钥指纹
clawarmor expire              # 立即执行到期解封检查
```

## 封禁策略：临时 + 递增（借鉴 CrowdSec）

- 首次封禁默认 1 小时，监控循环每轮检查到期并**自动解封**，封禁链不会无限膨胀。
- 同一 IP 反复违规，时长按 `1h → 2h → 4h → …` 翻倍，上限 7 天。
- 违规次数持久化在 `/opt/clawarmor/v8_strikes.json`，解封后不清零，下次直接按更高档位封禁。
- `clawarmor ban <IP>` 手动封禁标记为 `manual`，**永远不自动解封**，需人工 `unban`。

## 动态出口 IP：按密钥指纹信任（推荐）

内网穿透 / 代理软件测试会导致出口 IP 随时变化，维护 IP 白名单不可行。v8.1 改为**按密钥指纹信任**：

- 安装时 `key-init` 从历史 `Accepted publickey` 日志提取 `SHA256:` 指纹，写入 `/etc/clawarmor/known_keys.txt`。
- 已知密钥从任意 IP 成功登录 → **完全静默**，不告警、不记录为陌生出口。
- 未知密钥或密码登录成功 → 立即告警，包含密钥指纹与归属地。
- 合法新密钥用 `clawarmor trust-key SHA256:xxx 备注` 登记。
- IP 白名单只保留内网段与真正固定的可信 IP；动态出口不要写入。

借鉴了 CrowdSec 的分层白名单思路（parser 层 IP/CIDR、postoverflow 层表达式），把「昂贵/易变的判断」放到事件层之后。

## 汇总邮件推送（替代旧 clawarmor-monitor.py）

v8 内置 `digest` 命令，安装器会配置每 3 小时执行一次，生成与旧版同类的安全汇总报表并发送邮件：

- 统计窗口内失败尝试、攻击源、成功登录来源、封禁清单（含剩余时长与违规次数）、可信出口数量。
- 数据来源为 `/var/log/auth.log` 尾部与 v8 本地状态，**不依赖 `lastb`**。
- 趋势图按**真实 24 小时滑窗**过滤（v8.3 之前按小时号聚合却忽略日期，跨天同一小时会被叠加）；窗口外的失败次数单独标注，不掺进趋势。
- 归属地在发信前补齐：`ip-api` → `ipwho.is` → `ipapi.co` 三级回退，成功缓存 7 天、失败负缓存 30 分钟，监控热路径不发起网络请求。
- 柱状图采用「空白行在上、色块在下」实现贴底对齐（邮件客户端普遍不支持 `valign`），0 值画 2px 灰色基线。
- 封禁清单与成功登录来源改为**整行多列**，不再用 50% 双栏，避免长文本挤压换行。
- 成功登录来源显示**最近登录时间**与密钥/密码标签；密码登录用红色标签，密钥登录用蓝色标签。
- 保留密码登录时，邮件输出的是**补偿措施**（强度、来源限制、封禁阈值、定期复核），不引导关闭密码认证。
- 邮件正文全部 HTML 转义；SMTP 使用 `ssl.create_default_context()`，**不再禁用证书校验**。
- 凭证从 `/etc/clawarmor/config.enc` 解密读取，兼容旧版字段；支持可选 `smtp_server` / `smtp_port`，默认 `smtp.qq.com:465`。
- 旧版明文 `/opt/clawarmor/config.py` 迁移后会被替换为从加密配置读取的兼容 shim，权限 600。

手动发送一次：

```bash
CLAWARMOR_EMAIL_ENABLED=1 clawarmor digest
```

## 环境变量

| 变量 | 默认值 | 说明 |
|:--|:--|:--|
| `CLAWARMOR_BAN_THRESHOLD` | 3 | 时间窗内失败次数阈值 |
| `CLAWARMOR_WINDOW` | 300 | 计数时间窗（秒） |
| `CLAWARMOR_BAN_TIME` | 3600 | 首次封禁时长（秒），重复违规按 2 的幂递增 |
| `CLAWARMOR_MAX_BAN_TIME` | 604800 | 单次封禁时长上限（秒，默认 7 天） |
| `CLAWARMOR_INTERVAL` | 5 | 扫描间隔（秒） |
| `CLAWARMOR_ALERT_COOLDOWN` | 86400 | 同一 IP 告警冷却（秒） |
| `CLAWARMOR_DRY_RUN` | 0 | 1 = 只记录不封禁 |
| `CLAWARMOR_EMAIL_ENABLED` | 0 | 1 = 启用邮件告警 |
| `CLAWARMOR_TRUSTED` | /etc/clawarmor/trusted_ips.txt | 可信出口清单 |

## 测试

所有测试在 Docker 内执行，禁止本地运行：

```bash
docker build -f tests/Dockerfile -t clawarmor-v8-test .
docker run --rm clawarmor-v8-test
```

当前结果：**10/10 PASS**（增量读取、日志轮转、阈值封禁去重、可信 CIDR、成功登录仅告警、防火墙链去重、非法 IP 拒绝、无 TLS 绕过）。

## 与 fail2ban / CrowdSec 的关系

- ClawArmor v8 自管独立链，可与 fail2ban 并存；但两者同时封禁同一 IP 时规则可能重复，建议二选一作为主处置器。
- fail2ban 官方明确指出：它只能降低错误认证速率，不能消除弱口令风险，仍应使用密钥或双因素认证。
- CrowdSec 提供社区协作威胁情报与 firewall bouncer（iptables/nftables/ipset），适合后续升级为跨主机情报联动；当前单机场景 v8 已覆盖核心需求。

## 配套加固建议（与阿里云官方一致）

1. 修改 `/etc/ssh/sshd_config.d/99-hardening.conf`：`PasswordAuthentication no`、`PermitRootLogin prohibit-password`、`MaxAuthTries 3`。
2. 安全组仅放行可信 IP 访问 2222；内网穿透场景优先使用 WireGuard/Tailscale 等组网，减少公网暴露。
3. 阿里云账号绑定 MFA；开启异常登录检查与自动快照策略。
4. 轮换曾在聊天中明文出现的 root 密码与 ED25519 私钥。

## 回滚

```bash
systemctl disable --now clawarmor
cp /etc/clawarmor/crontab.backup /tmp/crontab.old && crontab /tmp/crontab.old
```
