#!/bin/bash
# =============================================================================
# ClawArmor v8.0 安装器（增量取证 + 可信出口感知）
# 仅在确认目标机器后运行；会备份旧 crontab，不删除任何业务配置。
# =============================================================================
set -euo pipefail

CLAWARMOR_DIR="/opt/clawarmor"
CONFIG_DIR="/etc/clawarmor"
SERVICE="/etc/systemd/system/clawarmor.service"

log() { echo "[$(date +'%F %T')] $1"; }
die() { echo "[ERROR] $1" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "请使用 root 运行"

command -v python3 >/dev/null || die "Python3 未安装"
python3 -m pip install --quiet cryptography certifi || true

mkdir -p "$CLAWARMOR_DIR/src" "$CLAWARMOR_DIR/logs" "$CONFIG_DIR"
chmod 750 "$CLAWARMOR_DIR"
chmod 700 "$CONFIG_DIR"

install -m 755 clawarmor_v8.py "$CLAWARMOR_DIR/src/clawarmor_v8.py"

# 可信出口清单：保留已有内容，仅追加当前 SSH 客户端 IP
TRUSTED="$CONFIG_DIR/trusted_ips.txt"
touch "$TRUSTED"
chmod 600 "$TRUSTED"
CLIENT_IP=""
if [[ -n "${SSH_CONNECTION:-}" ]]; then
    CLIENT_IP=$(awk '{print $1}' <<<"$SSH_CONNECTION")
elif [[ -n "${SSH_CLIENT:-}" ]]; then
    CLIENT_IP=$(awk '{print $1}' <<<"$SSH_CLIENT")
fi
if [[ -n "$CLIENT_IP" ]] && ! grep -qw "$CLIENT_IP" "$TRUSTED"; then
    echo "$CLIENT_IP  # 安装时客户端出口" >> "$TRUSTED"
    log "已加入可信出口: $CLIENT_IP"
fi

cat > /usr/local/bin/clawarmor <<'EOF'
#!/bin/bash
exec python3 /opt/clawarmor/src/clawarmor_v8.py "$@"
EOF
chmod 755 /usr/local/bin/clawarmor

cat > "$SERVICE" <<'EOF'
[Unit]
Description=ClawArmor v8.0 - Incremental SSH Defense
After=network.target

[Service]
Type=simple
User=root
Environment=CLAWARMOR_LOG=/var/log/clawarmor_v8.log
Environment=CLAWARMOR_STATE=/opt/clawarmor/v8_state.json
Environment=CLAWARMOR_BAN_DB=/opt/clawarmor/v8_ban_db.json
Environment=CLAWARMOR_GEO_CACHE=/opt/clawarmor/geo_cache.json
Environment=CLAWARMOR_TRUSTED=/etc/clawarmor/trusted_ips.txt
Environment=CLAWARMOR_KEYS=/etc/clawarmor/known_keys.txt
Environment=CLAWARMOR_AUTH_LOGS=/var/log/auth.log,/var/log/secure
Environment=CLAWARMOR_SERVER_NAME=%H
ExecStart=/usr/bin/python3 /opt/clawarmor/src/clawarmor_v8.py monitor
Restart=always
RestartSec=10
StandardOutput=append:/var/log/clawarmor_v8.log
StandardError=append:/var/log/clawarmor_v8.log

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

# 旧版定时任务备份后停用，避免与 systemd 服务重复处置
crontab -l > "$CONFIG_DIR/crontab.backup" 2>/dev/null || true
if crontab -l 2>/dev/null | grep -q 'clawarmor'; then
    crontab -l 2>/dev/null | sed '/clawarmor/s/^/# DISABLED-BY-V8 /' | crontab -
    log "旧 ClawArmor 定时任务已注释，备份: $CONFIG_DIR/crontab.backup"
fi

# 定时汇总邮件：替代旧 clawarmor-monitor.py（每 3 小时）
if ! crontab -l 2>/dev/null | grep -q 'clawarmor digest'; then
    (crontab -l 2>/dev/null; echo "0 */3 * * * /usr/local/bin/clawarmor digest >> /var/log/clawarmor_v8.log 2>&1") | crontab -
    log "已配置每 3 小时汇总邮件 (clawarmor digest)"
fi

# 首次安装先把偏移定位到日志末尾，禁止回放历史失败记录
python3 /opt/clawarmor/src/clawarmor_v8.py init-offset
# 以历史成功登录中的密钥指纹作为信任基线（动态出口 IP 不再误报）
python3 /opt/clawarmor/src/clawarmor_v8.py key-init

systemctl enable clawarmor
systemctl restart clawarmor
sleep 2
systemctl is-active --quiet clawarmor || die "服务启动失败，请检查 /var/log/clawarmor_v8.log"

log "ClawArmor v8.0 安装完成"
echo "常用命令:"
echo "  clawarmor diagnose          查看运行状态"
echo "  clawarmor once              单轮扫描"
echo "  clawarmor list              查看封禁列表"
echo "  clawarmor trust <IP> [备注] 加入可信出口（内网穿透必做）"
echo "  clawarmor ban/unban <IP>    手动封禁/解封"
