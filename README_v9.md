# ClawArmor v9.0 — 主机受攻破检测 + 中文归属地 + 封禁自锁保险

> 在 v8.4 的增量日志取证 / 密钥指纹信任 / 递增封禁基础上，v9 补齐了
> **主机侧「被攻破/植入恶意程序」检测**，并把告警信息全面中文化。
>
> ⚠️ **重要设计**：受攻破检测**只告警、绝不自动封禁/杀进程/改配置**——把决策留给
> 运维；配合「最近成功登录出口自动豁免封禁」的自锁保险，即使代理出口 IP 随时
> 变化也不会把自己锁在服务器外。

---

## v9 新增能力一览

| 能力 | 说明 |
| --- | --- |
| 🕵️ 主机受攻破检测 | 8 大维度基线比对 + 特征扫描，发现异动立即发独立告警邮件 |
| 🛡️ 封禁自锁保险 | 最近 7 天成功登录过的出口 IP 永不封禁（代理/VPN 动态 IP 安全） |
| 🌏 归属地中文显示 | ip-api 请求 `lang=zh-CN`；回退源英文结果内置映射转中文 |
| 📧 邮件新增「主机健康」区块 | 汇总邮件展示特权账号 / 密钥基线 / crontab / 关键文件状态 |
| 🔧 `scan` / `scan-reset` 命令 | 手动触发检测 / 重建干净基线 |

---

## 主机受攻破检测（CompromiseScanner）

共 **8 个检测维度**，全部**只读**，运行间隔默认 600 秒（`CLAWARMOR_SCAN_INTERVAL`）：

| 维度 | 检测内容 | 典型告警 |
| --- | --- | --- |
| `accounts` | /etc/passwd UID 0 账号、新增用户名、可登录 shell 用户 | 「新增 UID 0 特权账号: backdoor」 |
| `authorized_keys` | /root 及各 home 的 authorized_keys 哈希基线 | 「authorized_keys 发生变化（可能被植入新密钥）」 |
| `cron` | root crontab 与 /etc/cron.* 新增任务 | 「root crontab 新增任务: */5 * * * * /tmp/m.sh」 |
| `systemd_timers` | /etc/systemd/system 新增 *.timer / *.service | 「新增 systemd 单元」 |
| `malicious_process` | 进程名/命令行特征（挖矿、反弹 shell、常见马） | 「可疑进程特征 'xmrig': ...」 |
| `suspicious_binaries` | /tmp、/var/tmp、/dev/shm 新增可执行文件 | 「/tmp 新增可执行文件: xmrig」 |
| `file_integrity` | 关键系统文件 sha256 基线 | 「关键文件被修改: /etc/ssh/sshd_config」 |
| `outbound` | 高危外连端口（反向 shell、矿池端口） | 「检测到可疑外连端口: 4444」 |

**工作方式**：首次运行建立基线（当前状态视为「干净」），后续每次比对差异；
差异项进入告警邮件，同样的异常 1 小时内不重复轰炸（可配置冷却）。

**开关全部可环境变量控制**：`CLAWARMOR_SCAN_ACCOUNTS/KEYS/CRON/TIMERS/PROCESS/BINARIES/FILES/OUTBOUND`
设为 `0` 关闭，或用 `CLAWARMOR_SCAN_EXCLUDE="PROCESS BINARIES"` 一次排除多个。

### 部署后必做：重建基线

v9 升级后第一次运行会在当前状态上建立基线。如果希望把**当前状态**当作干净基线
（而不是安装时自动建的），执行：

```bash
clawarmor scan-reset
```

> 上线初期可能有一些「疑似」告警（比如你本来就有的计划任务脚本），
> 核对是本人操作后执行 `scan-reset` 即可。

### 手动跑一次检测

```bash
clawarmor scan
```

---

## 封禁自锁保险（LastSuccessTracker）

**背景**：你的服务器做内网穿透转发，出口 IP 随时变化，不能靠 IP 白名单。

**v9 解决方案**：
1. 已知密钥指纹从任意出口登录 → 静默（v8.1 已有）
2. **最近 7 天内成功登录过的出口 IP → 封禁豁免**（v9 新增）
3. trusted_ips.txt / CIDR → 永久白名单（仍保留）

关键代码路径：`handle_failed()` 在封禁前先检查 `last_success.recently_logged_in(ip)`，
成功登录过则该 IP 的失败尝试不会被计分封禁。这意味即使你用某个新代理出口
登录成功后忘记加白名单，它也不会被 ClawArmor 封掉；只有「从未成功登录过」
却出现爆破失败的 IP 才会进封禁队列——那种情况本身就高度可疑。

状态文件：`/opt/clawarmor/last_success.json`（权限 600，上限 200 条，7 天过期）。

---

## 归属地中文化

- **主源 ip-api**：请求参数 `lang=zh-CN`，直接返回中文国家/省/市。
- **回退源 ipwho / ipapi**：英文国家名经内置 `COUNTRY_ZH` 映射表转中文
  （覆盖 150+ 国家/地区，含「台湾→中国台湾」「香港→中国香港」等地区归一）。
- 缓存结构不变（`geo_cache.json`），旧缓存自动兼容。

---

## 汇总邮件新增「主机健康」区块

邮件在「成功登录来源」之后新增「主机健康（受攻破检测）」区块：

- UID 0 特权账号列表
- authorized_keys 基线文件数
- root crontab 任务行数
- 关键文件完整性基线数
- 最近扫描时间

并保留原有 24h 攻击趋势、攻击来源 TOP10、封禁清单、登录来源、密钥信任提示等。

---

## 命令速查（v9 新增用 ★ 标注）

| 命令 | 作用 |
| --- | --- |
| `clawarmor scan` ★ | 手动跑一次受攻破检测并输出结果 |
| `clawarmor scan-reset` ★ | 重建受攻破检测基线（系统当前为「干净」时用） |
| `clawarmor monitor` | 启动守护（systemd 已托管） |
| `clawarmor once` | 单轮扫描（新日志 + 受攻破检测） |
| `clawarmor list` | 查看封禁列表 |
| `clawarmor diagnose` | 诊断（含自锁保险记录数、扫描间隔、基线项） |
| `clawarmor digest` | 立即发送汇总邮件 |
| `clawarmor trust-key SHA256:xx` | 登记已知密钥指纹 |
| `clawarmor trust <IP> [备注]` | 加入可信白名单（动态代理一般不需要） |

---

## 受攻破检测告警处置

收到「⚠️ 主机受攻破/恶意程序检测异常」邮件时，按 **EMERGENCY_RESPONSE.md**
处置：**先确认 → 再隔离 → 取证 → 清除 → 加固 → 复盘**。

核心原则：
1. 先判断是不是自己干的（装了新东西 / 改了配置）；
2. 保全证据（进程快照、连接、passwd、crontab、auth.log）；
3. 给自己留后路（多开 SSH、确认 ClawArmor 没封自己出口）；
4. 确认入侵才清除；清除后 `scan-reset` 重建基线；
5. 事后轮换密码与密钥、收紧安全组、更新补丁。

---

## 升级到 v9

```bash
# 服务器上拉取新版本（jsdelivr CDN，避开 raw.githubusercontent 被 reset）
SHA256_NEW=$(curl -sL https://cdn.jsdelivr.net/gh/578605986/OpenClaw@main/clawarmor_v8.py | sha256sum | awk '{print $1}')
# 与本地计算值比对，一致后：
cp -a /opt/clawarmor/src/clawarmor_v8.py /opt/clawarmor/src/clawarmor_v8.py.bak.8.4.1
install -m 755 /tmp/clawarmor_v8.py /opt/clawarmor/src/clawarmor_v8.py
clawarmor scan-reset   # 重建受攻破检测基线
systemctl restart clawarmor
```

---

## 安全性说明

- 受攻破检测**只读**（getent / ps / ss / crontab -l / 文件哈希），不落盘敏感内容；
  `/etc/shadow` 不做哈希基线（避免把哈希写进状态文件）。
- 告警邮件含处置指引与「未自动处置」声明，防止误以为已自动修复。
- 自锁保险只在**封禁前豁免**生效，不影响陌生 IP 成功登录的告警。
- 所有状态文件 600 权限、原子写入，检测状态独立于封禁库。

---

*ClawArmor v9 · 基于 v8.4.1（27/27 测试）扩展，v9 共 41/41 测试全绿（Docker 验证）*