# ClawArmor 受攻破应急响应手册（中文版）

> 适用版本：ClawArmor v9.0.0+（含主机受攻破/恶意程序检测）
> 目的：当收到「⚠️ 主机受攻破/恶意程序检测异常」告警邮件时，按本手册快速、正确地处置。
> 原则：**先隔离取证，再清除加固，最后复盘**。全程保持冷静，不要慌乱删文件——证据是后续追踪入侵来源的唯一依据。

---

## 0. 告警邮件长什么样

收到邮件主题：
```
⚠️ 主机受攻破/恶意程序检测异常
```

正文异常项示例：
- 新增 UID 0 特权账号: backdoor
- authorized_keys 发生变化（可能被植入新密钥）: /root/.ssh/authorized_keys
- 检测到挖矿进程 xmrig
- /tmp 新增可执行文件: xmrig
- root crontab 新增任务: */5 * * * * /tmp/malware.sh
- 检测到可疑外连端口: 4444
- 关键文件被修改: /etc/ssh/sshd_config

> ⚠️ **重要**：ClawArmor 检测异常时**只告警、不自动封禁、不杀进程、不改任何配置**。
> 收到告警后系统仍在按原状态运行，处置节奏由你掌控。

---

## 1. 第一步：冷静确认（5 分钟内）

**1.1 判断是自己操作还是入侵**
先自问：过去 24 小时我有没有：
- 新增/删除过 Linux 用户？
- 改过 authorized_keys、sshd_config、crontab？
- 装过新软件、往 /tmp 放过可执行文件、部署过新进程？

如果有 → 大概率是本人操作，更新基线即可：
```bash
clawarmor scan-reset   # 重新建立受攻破检测基线
```

如果没有 → 按以下流程走。

**1.2 立即保全证据（只读快照）**
```bash
mkdir -p /root/incident-$(date +%F-%H%M)
cd /root/incident-$(date +%F-%H%M)

# 当前进程快照（找挖矿/反弹 shell）
ps -eo pid,ppid,user,comm,args --sort=-%cpu | head -40 > 01-processes.txt

# 网络连接（找可疑外连）
ss -tunp > 02-connections.txt

# 登录记录
last -n 50 > 03-last.log
journalctl -u ssh -n 200 --no-pager > 04-ssh-journal.txt 2>/dev/null || journalctl -u sshd -n 200 --no-pager > 04-ssh-journal.txt

# 账号与密钥
cat /etc/passwd > 05-passwd.txt
cat /etc/group > 06-group.txt
md5sum /root/.ssh/authorized_keys 2>/dev/null
for h in /home/*/.ssh/authorized_keys; do echo "== $h"; cat "$h"; done > 07-all-keys.txt

# 计划任务
crontab -l > 08-root-crontab.txt 2>&1
cat /etc/cron.d/* > 09-etc-crond.txt 2>/dev/null

# ClawArmor 自身日志与状态
tail -200 /var/log/clawarmor_v8.log > 10-clawarmor.log
cat /var/log/auth.log | grep Accepted | tail -50 > 11-auth-accepted.txt
```

---

## 2. 第二步：隔离（10 分钟内）

> 隔离目的是**切断攻击者继续操作与数据外泄**，同时确保**你自己还能登进来**修复。

**2.1 先给自己留后路（极其重要，防被锁在外面）**
- 确认你的**另一个登录通道**登录着（多开一个 SSH 会话，不要关了当前这个没验证就折腾）。
- 如果改防火墙，**先验证**：
```bash
iptables -L CLAWARMOR -n   # 先看 ClawArmor 链有没有误封你当前出口
clawarmor list             # 如果看到你的出口被误封：clawarmor unban <你的IP>
```

**2.2 紧急切断外连（保守方案，保留 SSH）**
```bash
# 用 fail2ban / ClawArmor 已封的不管，只针对明确的可疑外连 IP 断连：
# 找到可疑连接的对端 IP，用 ClawArmor 手动封禁（自动解封不需要，用 unban 解开）
clawarmor ban <可疑IP>

# 如需临时拒绝所有外连方向（自己也没法出网，慎用）：
# iptables -I OUTPUT 1 -m state --state NEW -j REJECT   # 谨慎
```

**2.3 锁定可疑账号**
```bash
# 看到告警里新增的 uid0 账号（如 backdoor），先锁住再查证：
passwd -l backdoor 2>/dev/null
usermod -s /usr/sbin/nologin backdoor 2>/dev/null
# 不要急着删——先取证，确认是入侵者账号再删
```

**2.4 备份 ClawArmor 状态**
```bash
cp -a /opt/clawarmor /root/incident-*/clawarmor-state-backup 2>/dev/null
```

---

## 3. 第三步：取证定位（30 分钟内）

**3.1 查是谁登录的**
```bash
# 最近成功登录
last -a | head -30
# auth.log 中所有 Accepted
grep -E "Accepted" /var/log/auth.log | tail -100
# 特定用户
grep -E "backdoor|root" /var/log/auth.log | grep Accepted
```

**3.2 查可疑进程完整信息**
```bash
# 找到告警里的进程名（如 xmrig）
ps aux | grep -i xmrig
ls -la /proc/$(pgrep xmrig | head -1)/exe 2>/dev/null   # 可执行文件真实路径
cat /proc/$(pgrep xmrig | head -1)/cgroup 2>/dev/null   # 是否容器/隐藏
ss -tunp | grep $(pgrep xmrig | head -1)
```

**3.3 查持久化植入**
```bash
# 常见植入位置
ls -la /tmp /var/tmp /dev/shm
cat /etc/rc.local 2>/dev/null
systemctl list-units --type=service --state=running | grep -vE "systemd|ssh|fail2ban|clawarmor|nginx|tuned|agetty|dbus|multipath|networkd|resolved|journald|logind|polkit|udisks|user@|(systemd-|chrony|rsyslog|cron|atd)"
systemctl list-timers --all | head
```

**3.4 查登录凭据是否泄露/被改**
```bash
# 当前 root 登录方式里有没有多出的未知密钥
cat /root/.ssh/authorized_keys
# 对照 ClawArmor 已知密钥
cat /etc/clawarmor/known_keys.txt
```

---

## 4. 第四步：清除（确认入侵后）

> 以下命令会**真实改动系统**，务必逐条确认目标无误后执行。

**4.1 删除恶意账号**
```bash
# 确认取证完毕后再删
userdel -r backdoor 2>/dev/null   # -r 同时删 home，确认无误再用
```

**4.2 清掉 authorized_keys 中的未知密钥**
```bash
# 先备份
cp /root/.ssh/authorized_keys /root/incident-*/authorized_keys.attacker.bak
# 编辑去掉攻击者密钥（只留你自己的）
vi /root/.ssh/authorized_keys
```

**4.3 杀掉挖矿/恶意进程**
```bash
kill -9 $(pgrep xmrig) 2>/dev/null
# 如果杀不掉或重启又出现 → 有持久化，回到 3.3 找植入点，或直接考虑重装
```

**4.4 删除恶意定时任务**
```bash
crontab -e    # 删除攻击者的行
rm -f /etc/cron.d/malware  # 按取证结果删
```

**4.5 重建受攻破检测基线**
```bash
clawarmor scan-reset   # 清理完毕后，把当前「干净」状态设为新基线
```

---

## 5. 第五步：加固（入侵后必做）

| 动作 | 命令/说明 |
| --- | --- |
| 轮换 root 密码 | `passwd`（新密码要强、从未出现在任何聊天/文档） |
| 轮换 SSH 密钥 | 重新 `ssh-keygen -t ed25519`，服务器 `known_keys.txt` 更新 |
| 检查 fail2ban 生效 | `fail2ban-client status sshd`（应显示 banned 列表非空） |
| 确认 ClawArmor 正常运行 | `systemctl status clawarmor`；`clawarmor diagnose` |
| 收紧安全组 / 防火墙来源 | 阿里云安全组只放行你的固定出口或常用来源 |
| 更新系统补丁 | `apt update && apt upgrade -y`（及时修已知 CVE） |
| 启用 ufw 兜底 | 若未使用云安全组：`ufw allow 2222/tcp && ufw enable`（用你自己的 SSH 端口） |

---

## 6. 被误封/登不进来的自救（防锁死预案）

> 你说过最担心的就是把自己锁在服务器外。这里有**三层保底**，按序使用。

**6.0 为什么不推荐直接关 ClawArmor**
- ClawArmor 的「自锁保险」逻辑：**最近 7 天成功登录过的出口 IP 永不封禁**。
- 你的代理测试出口 IP 会变，但只要是「登录成功过了」的出口，就不会被封。
- 只有当出口从未成功登录过、却出现爆破失败时才会被计分封禁——这种情况说明该出口本身可疑。

**6.1 最快：阿里云控制台 VNC**
- 阿里云 ECS 控制台 → 实例 → 远程连接 → VNC 登录（不依赖 SSH/防火墙）。
- VNC 进去后执行：`clawarmor unban <你的出口IP>` 或 `iptables -F CLAWARMOR`。

**6.2 次快：安全组自救**
- 你在阿里云安全组里用的来源限制可能误伤了自己新出口 → 去安全组把来源临时放开为 0.0.0.0/0（或加入你当前出口），连上后再收紧。

**6.3 兜底：重启清空 iptables？**
- ⚠️ 不建议重启来解决（ClawArmor 封禁在内存 iptables，重启会清空，但**进程还在**，会重新封）。
- 更稳：VNC 进去后 `pkill -f clawarmor_v8.py` 停掉监控，确认登录通道，再 `systemctl start clawarmor`。

**6.4 fail2ban 误封自救**
```bash
fail2ban-client unban <你的IP>
```

---

## 7. 复盘与长期化

入侵处置完毕后：
1. **写一份简短复盘**：攻击入口、时间线、根因（弱密码？密钥泄露？0day？）、已做清除与加固。
2. **把复盘写入 /root/incident-*/ 目录**，备查。
3. **考虑上 CrowdSec / Wazuh**：社区情报联动 + 文件完整性监控（Wazuh FIM），ClawArmor 负责 SSH 维度，两者互补。
4. **把应急手册保存到本地**：本文件已随仓库一起交付。

---

## 附：ClawArmor v9 常用命令速查

| 命令 | 作用 |
| --- | --- |
| `clawarmor monitor` | 启动守护进程（systemd 已托管） |
| `clawarmor once` | 手动单轮扫描（读新日志+受攻破检测） |
| `clawarmor list` | 查看封禁列表 |
| `clawarmor diagnose` | 查看诊断信息 |
| `clawarmor digest` | 立即生成并发送汇总邮件 |
| `clawarmor scan` | 手动跑一次受攻破检测（并输出结果） |
| `clawarmor scan-reset` | 重建受攻破检测基线（系统当前为「干净」时用） |
| `clawarmor trust <IP> [备注]` | 把 IP 加入可信出口（动态代理 IP 不需要，靠自锁保险） |
| `clawarmor trust-key SHA256:xx` | 登记已知密钥指纹 |
| `clawarmor ban/unban <IP>` | 手动封禁/解封 |
| `clawarmor expire` | 手动检查并执行到期解封 |

**环境变量（受攻破检测开关）**：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `CLAWARMOR_SCAN_INTERVAL` | 600 | 扫描间隔秒数 |
| `CLAWARMOR_SCAN_ACCOUNTS` | 1 | 账号/UID0 检测 |
| `CLAWARMOR_SCAN_KEYS` | 1 | authorized_keys 检测 |
| `CLAWARMOR_SCAN_CRON` | 1 | crontab 检测 |
| `CLAWARMOR_SCAN_TIMERS` | 1 | systemd timer/service 检测 |
| `CLAWARMOR_SCAN_PROCESS` | 1 | 恶意进程特征扫描 |
| `CLAWARMOR_SCAN_BINARIES` | 1 | /tmp 等可执行文件监控 |
| `CLAWARMOR_SCAN_FILES` | 1 | 关键文件完整性 |
| `CLAWARMOR_SCAN_OUTBOUND` | 1 | 高危外连端口 |
| `CLAWARMOR_SCAN_EXCLUDE` | - | 空格分隔的维度名（如 `PROCESS BINARIES`） |

---

*ClawArmor v9 · 应急响应手册 · 保持冷静，先取证再动手*