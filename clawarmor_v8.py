#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ClawArmor v8.0 - 增量取证与可信出口感知版

相对 v7 的核心修复：
1. 增量日志读取：按 inode + offset 只读新增行，杜绝同一条失败记录被反复计数。
2. 可信出口白名单：支持 IP/CIDR 文件，内网穿透出口变动不再误报、误封。
3. 成功登录感知：陌生 IP 成功登录只告警不自动封禁，避免把自己锁在外面。
4. 专用防火墙链：CLAWARMOR / CLAWARMOR6，禁止重复规则，不污染 INPUT 主链。
5. 持久化地理位置缓存 + 速率限制，禁用 SSL 验证的行为已彻底移除。
6. 所有状态写入原子化、权限 0600，配置可全部通过环境变量覆盖。

Author: 小灵通
Version: 8.0.0
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import logging
import os
import re
import signal
import smtplib
import ssl
import stat
import subprocess
import sys
import threading
import time
import urllib.request
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple

try:
    from cryptography.fernet import Fernet
except ImportError:  # 邮件加密为可选项，缺失时仅禁用邮件通知
    Fernet = None  # type: ignore

__version__ = "8.0.0"

LOCAL_NETWORKS = (
    "127.0.0.0/8", "::1/128",
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "fe80::/10",
)

# 单行日志正则：同时覆盖 IPv4 与 IPv6，且限制长度防止 ReDoS
IP_PATTERN = r"(?P<ip>(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9A-Fa-f:]{2,45})"
FAILED_RE = re.compile(
    r"(?:Failed password|Invalid user|authentication failure).*?from\s+" + IP_PATTERN + r"(?:\s+port\s+\d+)?"
)
ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+" + IP_PATTERN + r"\s+port\s+\d+"
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def parse_time(value: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def atomic_write_json(path: str, data: Any) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
    os.replace(tmp, target)


def load_json(path: str, default: Any) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def valid_ip(value: str) -> Optional[str]:
    """返回规范化 IP 字符串；非法输入返回 None。"""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except (ValueError, AttributeError):
        return None


@dataclass
class SecurityConfig:
    log_file: str = field(default_factory=lambda: os.environ.get(
        "CLAWARMOR_LOG", "/var/log/clawarmor_v8.log"))
    state_file: str = field(default_factory=lambda: os.environ.get(
        "CLAWARMOR_STATE", "/opt/clawarmor/v8_state.json"))
    trusted_file: str = field(default_factory=lambda: os.environ.get(
        "CLAWARMOR_TRUSTED", "/etc/clawarmor/trusted_ips.txt"))
    ban_db: str = field(default_factory=lambda: os.environ.get(
        "CLAWARMOR_BAN_DB", "/opt/clawarmor/v8_ban_db.json"))
    geo_cache: str = field(default_factory=lambda: os.environ.get(
        "CLAWARMOR_GEO_CACHE", "/opt/clawarmor/geo_cache.json"))
    config_dir: str = field(default_factory=lambda: os.environ.get(
        "CLAWARMOR_CONFIG_DIR", "/etc/clawarmor"))
    auth_logs: Tuple[str, ...] = field(default_factory=lambda: tuple(
        p.strip() for p in os.environ.get(
            "CLAWARMOR_AUTH_LOGS", "/var/log/auth.log,/var/log/secure"
        ).split(",") if p.strip()
    ))

    ban_threshold: int = int(os.environ.get("CLAWARMOR_BAN_THRESHOLD", "3"))
    window_seconds: int = int(os.environ.get("CLAWARMOR_WINDOW", "300"))
    monitor_interval: int = int(os.environ.get("CLAWARMOR_INTERVAL", "5"))
    alert_cooldown: int = int(os.environ.get("CLAWARMOR_ALERT_COOLDOWN", "86400"))
    max_ban_list: int = int(os.environ.get("CLAWARMOR_MAX_BANS", "10000"))
    max_log_size: int = 10 * 1024 * 1024
    email_enabled: bool = os.environ.get("CLAWARMOR_EMAIL_ENABLED", "0") == "1"
    dry_run: bool = os.environ.get("CLAWARMOR_DRY_RUN", "0") == "1"

    def __post_init__(self) -> None:
        if self.ban_threshold < 1:
            self.ban_threshold = 3
        if self.window_seconds < 30:
            self.window_seconds = 300
        if self.monitor_interval < 1:
            self.monitor_interval = 5


class SecureLogger:
    def __init__(self, log_file: str, max_bytes: int = 10 * 1024 * 1024) -> None:
        target = Path(log_file)
        target.parent.mkdir(parents=True, mode=0o750, exist_ok=True)
        self.logger = logging.getLogger(f"clawarmor.v8.{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.handlers = []
        self.logger.propagate = False
        handler = RotatingFileHandler(
            log_file, maxBytes=max_bytes, backupCount=5, encoding="utf-8")
        handler.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S"))
        self.logger.addHandler(handler)
        try:
            os.chmod(target, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
        except OSError:
            pass
        console = logging.StreamHandler(sys.stdout)
        console.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        self.logger.addHandler(console)

    @staticmethod
    def clean(message: Any) -> str:
        text = html.escape(str(message))
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
        return text.replace("\n", " ").replace("\r", " ")[:1000]

    def info(self, message: Any) -> None:
        self.logger.info(self.clean(message))

    def warning(self, message: Any) -> None:
        self.logger.warning(self.clean(message))

    def error(self, message: Any) -> None:
        self.logger.error(self.clean(message))


class IncrementalLogReader:
    """按 inode + offset 读取新增日志，解决 v7 重复计数根因。"""

    def __init__(self, paths: Iterable[str], state_file: str, logger: SecureLogger) -> None:
        self.paths = list(paths)
        self.state_file = state_file
        self.logger = logger
        self.state: Dict[str, dict] = load_json(state_file, {})

    @staticmethod
    def _stat(path: str) -> Optional[Tuple[int, int]]:
        try:
            st = os.stat(path)
            return st.st_ino, st.st_size
        except OSError:
            return None

    @staticmethod
    def _head_hash(path: str, length: int) -> str:
        try:
            with open(path, "rb") as fh:
                return hashlib.sha256(fh.read(max(length, 0))).hexdigest()
        except OSError:
            return ""

    def new_lines(self) -> List[str]:
        collected: List[str] = []
        for path in self.paths:
            info = self._stat(path)
            if info is None:
                continue
            inode, size = info
            previous = self.state.get(path, {})
            offset = int(previous.get("offset", 0))
            # 用「上次记录的头部片段」判断是否被原地截断重写；纯追加时该片段不变
            check_len = int(previous.get("head_len", 0))
            check_head = self._head_hash(path, check_len) if check_len else ""
            if (previous.get("inode") != inode or size < offset
                    or (previous.get("head") and previous["head"] != check_head)):
                offset = 0  # 日志轮转或截断重写，从头开始本轮读取
            if size == offset:
                head_len = min(256, size)
                self.state[path] = {
                    "inode": inode, "offset": offset,
                    "head": self._head_hash(path, head_len) if head_len else "",
                    "head_len": head_len,
                }
                continue
            try:
                with open(path, "rb") as fh:
                    fh.seek(offset)
                    chunk = fh.read(max(size - offset, 0))
                    new_offset = fh.tell()
                    lines = chunk.decode("utf-8", errors="replace").splitlines()
            except OSError as exc:
                self.logger.error(f"读取日志失败 {path}: {exc}")
                continue
            collected.extend(line for line in lines if line.strip())
            head_len = min(256, new_offset)
            self.state[path] = {
                "inode": inode, "offset": new_offset,
                "head": self._head_hash(path, head_len) if head_len else "",
                "head_len": head_len,
            }
        atomic_write_json(self.state_file, self.state)
        return collected

    def reset(self) -> None:
        self.state = {}
        atomic_write_json(self.state_file, self.state)


class TrustedIPs:
    """内网穿透感知：可信出口清单 = 内网段 + 文件配置 + 学习到的成功登录 IP。"""

    def __init__(self, trusted_file: str, learned_file: str, logger: SecureLogger) -> None:
        self.trusted_file = trusted_file
        self.learned_file = learned_file
        self.logger = logger
        self.networks: List[ipaddress._BaseNetwork] = []
        self.learned: Dict[str, dict] = load_json(learned_file, {})
        self.reload()

    def reload(self) -> None:
        self.networks = []
        for cidr in LOCAL_NETWORKS:
            self.networks.append(ipaddress.ip_network(cidr, strict=False))
        try:
            with open(self.trusted_file, "r", encoding="utf-8") as fh:
                for raw in fh:
                    item = raw.split("#", 1)[0].strip()
                    if not item:
                        continue
                    try:
                        self.networks.append(ipaddress.ip_network(item, strict=False))
                    except ValueError:
                        self.logger.warning(f"忽略无效可信条目: {item[:80]}")
        except FileNotFoundError:
            self.logger.warning(f"可信出口文件不存在，使用默认内网段: {self.trusted_file}")

    def is_trusted(self, ip: str) -> bool:
        normalized = valid_ip(ip)
        if normalized is None:
            return True  # 无法解析的地址一律不处置，遵循 fail-safe
        address = ipaddress.ip_address(normalized)
        return any(address in network for network in self.networks)

    def add(self, ip: str, note: str = "") -> bool:
        normalized = valid_ip(ip)
        if normalized is None:
            return False
        os.makedirs(os.path.dirname(self.trusted_file) or ".", mode=0o700, exist_ok=True)
        with open(self.trusted_file, "a", encoding="utf-8") as fh:
            fh.write(f"{normalized}  # {note or 'manual'}\n")
        os.chmod(self.trusted_file, stat.S_IRUSR | stat.S_IWUSR)
        self.reload()
        return True

    def learn(self, ip: str, user: str) -> bool:
        normalized = valid_ip(ip)
        if normalized is None or self.is_trusted(normalized):
            return False
        now = iso(utc_now())
        record = self.learned.get(normalized)
        if record is None:
            self.learned[normalized] = {
                "first_seen": now, "last_seen": now, "users": [user], "events": 1
            }
        else:
            record["last_seen"] = now
            record["events"] = int(record.get("events", 0)) + 1
            if user not in record.setdefault("users", []):
                record["users"].append(user)
        atomic_write_json(self.learned_file, self.learned)
        return True

    def first_sighting(self, ip: str) -> bool:
        return valid_ip(ip) not in self.learned


class FirewallManager:
    """独立链封禁；所有命令均为参数列表，禁止经过 shell 解释。"""

    def __init__(self, logger: SecureLogger, runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
                 dry_run: bool = False) -> None:
        self.logger = logger
        self.runner = runner or self._system_runner
        self.dry_run = dry_run
        self.ensured: Set[str] = set()

    @staticmethod
    def _system_runner(argv: List[str], timeout: int = 10) -> subprocess.CompletedProcess:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)

    @staticmethod
    def _binary(ip: str) -> Tuple[str, str]:
        address = ipaddress.ip_address(ip)
        if address.version == 6:
            return "ip6tables", "CLAWARMOR6"
        return "iptables", "CLAWARMOR"

    def _run(self, argv: List[str]) -> bool:
        if self.dry_run:
            self.logger.info(f"[DRY-RUN] {' '.join(argv)}")
            return True
        try:
            result = self.runner(argv, 10)
        except Exception as exc:  # noqa: BLE001 - 防火墙异常不能中断监控
            self.logger.error(f"防火墙命令异常: {exc}")
            return False
        return int(getattr(result, "returncode", 1)) == 0

    def ensure_chain(self, ip: str) -> bool:
        binary, chain = self._binary(ip)
        if chain in self.ensured:
            return True
        if not self._run([binary, "-n", "-L", chain]):
            if not self._run([binary, "-N", chain]):
                return False
        if not self._run([binary, "-C", "INPUT", "-j", chain]):
            if not self._run([binary, "-I", "INPUT", "1", "-j", chain]):
                return False
        self.ensured.add(chain)
        return True

    def ban(self, ip: str) -> bool:
        normalized = valid_ip(ip)
        if normalized is None:
            return False
        binary, chain = self._binary(normalized)
        if not self.ensure_chain(normalized):
            return False
        rule = ["-s", normalized, "-j", "DROP"]
        if self._run([binary, "-C", chain] + rule):
            self.logger.info(f"IP 已在封禁链中: {normalized}")
            return True
        ok = self._run([binary, "-A", chain] + rule)
        if ok:
            self.logger.info(f"已封禁 IP: {normalized}")
        return ok

    def unban(self, ip: str) -> bool:
        normalized = valid_ip(ip)
        if normalized is None:
            return False
        binary, chain = self._binary(normalized)
        rule = ["-s", normalized, "-j", "DROP"]
        if not self._run([binary, "-C", chain] + rule):
            return False
        ok = self._run([binary, "-D", chain] + rule)
        if ok:
            self.logger.info(f"已解封 IP: {normalized}")
        return ok


class GeoLocationService:
    """持久化缓存、限速、保持证书校验。"""

    def __init__(self, cache_file: str, logger: SecureLogger,
                 opener: Optional[Callable[..., Any]] = None) -> None:
        self.cache_file = cache_file
        self.logger = logger
        self.cache: Dict[str, dict] = load_json(cache_file, {})
        self.opener = opener or urllib.request.urlopen
        self.last_request = 0.0

    def get(self, ip: str) -> Dict[str, str]:
        normalized = valid_ip(ip)
        if normalized is None:
            return {}
        cached = self.cache.get(normalized)
        if cached and utc_now().timestamp() - float(cached.get("ts", 0)) < 7 * 86400:
            return {k: str(v) for k, v in cached.items() if k != "ts"}
        if time.time() - self.last_request < 2.0:
            return {}
        self.last_request = time.time()
        try:
            context = ssl.create_default_context()  # 不禁用证书验证
            url = f"https://ipapi.co/{normalized}/json/"
            req = urllib.request.Request(url, headers={"User-Agent": "ClawArmor/8.0"})
            with self.opener(req, timeout=6, context=context) as response:
                data = json.loads(response.read().decode("utf-8", errors="replace"))
            if "error" in data:
                return {}
            result = {
                "country": str(data.get("country_name", "-")),
                "region": str(data.get("region", "-")),
                "city": str(data.get("city", "-")),
                "isp": str(data.get("org", "-"))[:60],
            }
            result["ts"] = utc_now().timestamp()
            self.cache[normalized] = result
            atomic_write_json(self.cache_file, self.cache)
            return {k: str(v) for k, v in result.items() if k != "ts"}
        except Exception as exc:  # noqa: BLE001 - 地理位置查询失败不影响主流程
            self.logger.error(f"IP 归属查询失败 {normalized}: {exc}")
            return {}


class SecureConfigManager:
    """沿用 v7 的加密凭证格式，保持向后兼容。"""

    def __init__(self, config_dir: str) -> None:
        self.key_file = os.path.join(config_dir, ".master.key")
        self.config_file = os.path.join(config_dir, "config.enc")

    def load(self) -> Optional[Dict[str, str]]:
        if Fernet is None or not os.path.exists(self.config_file) or not os.path.exists(self.key_file):
            return None
        try:
            with open(self.key_file, "rb") as fh:
                key = fh.read()
            with open(self.config_file, "rb") as fh:
                encrypted = fh.read()
            return json.loads(Fernet(key).decrypt(encrypted).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            logging.getLogger("clawarmor").error(f"加载加密凭证失败: {exc}")
            return None


class Notifier:
    def __init__(self, config: SecurityConfig, logger: SecureLogger,
                 sender: Optional[Callable[[str, str], bool]] = None) -> None:
        self.config = config
        self.logger = logger
        self.sender = sender or self._send_email
        self._lock = threading.Lock()

    def _send_email(self, subject: str, body: str) -> bool:
        credentials = SecureConfigManager(self.config.config_dir).load()
        if not credentials:
            return False
        sender = str(credentials.get("sender_email", ""))
        password = str(credentials.get("sender_password", ""))
        receiver = str(credentials.get("receiver_email", ""))
        if not all([sender, password, receiver]):
            return False
        message = MIMEMultipart("alternative")
        message["From"] = sender
        message["To"] = receiver
        message["Subject"] = subject
        message.attach(MIMEText(body, "html", "utf-8"))
        try:
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL("smtp.qq.com", 465, context=context) as server:
                server.login(sender, password)
                server.sendmail(sender, [receiver], message.as_string())
            return True
        except Exception as exc:  # noqa: BLE001
            self.logger.error(f"邮件发送失败: {exc}")
            return False

    def notify(self, title: str, fields: Dict[str, Any]) -> None:
        if not self.config.email_enabled:
            return
        safe_title = html.escape(title)
        rows = "".join(
            f"<tr><td style='padding:6px 12px;color:#666'>{html.escape(str(k))}</td>"
            f"<td style='padding:6px 12px'>{html.escape(str(v))}</td></tr>"
            for k, v in fields.items()
        )
        body = (
            "<div style='font-family:sans-serif'><h2>🛡️ ClawArmor 安全事件</h2>"
            f"<h3>{safe_title}</h3><table style='border-collapse:collapse'>{rows}</table>"
            "<p style='color:#999'>ClawArmor v8.0 · 自动生成，请勿直接回复</p></div>"
        )
        with self._lock:
            self.sender(safe_title, body)


@dataclass
class SecurityEvent:
    kind: str
    ip: str
    user: str = "-"
    method: str = "-"
    count: int = 0
    at: str = field(default_factory=lambda: iso(utc_now()))


class ClawArmorV8:
    def __init__(self, config: Optional[SecurityConfig] = None,
                 logger: Optional[SecureLogger] = None,
                 firewall: Optional[FirewallManager] = None,
                 geo: Optional[GeoLocationService] = None,
                 notifier: Optional[Notifier] = None) -> None:
        self.config = config or SecurityConfig()
        self.logger = logger or SecureLogger(self.config.log_file, self.config.max_log_size)
        self.firewall = firewall or FirewallManager(
            self.logger, dry_run=self.config.dry_run)
        self.geo = geo or GeoLocationService(self.config.geo_cache, self.logger)
        self.notifier = notifier or Notifier(self.config, self.logger)
        self.reader = IncrementalLogReader(self.config.auth_logs, self.config.state_file, self.logger)
        self.trusted = TrustedIPs(
            self.config.trusted_file,
            os.path.join(os.path.dirname(self.config.state_file), "learned_ips.json"),
            self.logger,
        )
        self.bans: Dict[str, dict] = load_json(self.config.ban_db, {})
        self.attempts: Dict[str, Deque[datetime]] = defaultdict(deque)
        self.events: Dict[str, datetime] = {}
        self._running = False

    @staticmethod
    def parse_events(lines: Iterable[str]) -> List[SecurityEvent]:
        events: List[SecurityEvent] = []
        for line in lines:
            if len(line) > 4000:
                continue
            failed = FAILED_RE.search(line)
            if failed:
                ip = valid_ip(failed.group("ip"))
                if ip:
                    events.append(SecurityEvent("failed", ip))
                continue
            accepted = ACCEPTED_RE.search(line)
            if accepted:
                ip = valid_ip(accepted.group("ip"))
                if ip:
                    events.append(SecurityEvent(
                        "accepted", ip,
                        user=accepted.group("user"),
                        method=accepted.group("method")))
        return events

    def _save_bans(self) -> None:
        if len(self.bans) > self.config.max_ban_list:
            oldest = sorted(self.bans.items(), key=lambda kv: kv[1].get("banned_at", ""))[
                :len(self.bans) - self.config.max_ban_list]
            for key, _ in oldest:
                self.bans.pop(key, None)
        atomic_write_json(self.config.ban_db, self.bans)

    def _cooldown_ok(self, key: str) -> bool:
        previous = self.events.get(key)
        if previous is None or utc_now() - previous > timedelta(seconds=self.config.alert_cooldown):
            self.events[key] = utc_now()
            return True
        return False

    def handle_failed(self, event: SecurityEvent) -> None:
        if self.trusted.is_trusted(event.ip) or event.ip in self.bans:
            return
        now = utc_now()
        queue = self.attempts[event.ip]
        queue.append(now)
        cutoff = now - timedelta(seconds=self.config.window_seconds)
        while queue and queue[0] < cutoff:
            queue.popleft()
        if len(queue) < self.config.ban_threshold:
            return
        if not self._cooldown_ok(f"ban:{event.ip}"):
            return
        if not self.firewall.ban(event.ip):
            self.logger.error(f"封禁执行失败，未写入数据库: {event.ip}")
            return
        location = self.geo.get(event.ip)
        self.bans[event.ip] = {
            "banned_at": iso(now),
            "reason": "SSH 暴力破解",
            "attempt_count": len(queue),
            "window_seconds": self.config.window_seconds,
            "location": location,
        }
        self._save_bans()
        self.logger.warning(
            f"触发封禁 {event.ip} | {len(queue)} 次失败 / {self.config.window_seconds}s | "
            f"归属: {location.get('country', '-')}/{location.get('city', '-')}")
        self.notifier.notify("SSH 暴力破解已封禁", {
            "IP": event.ip,
            "失败次数": len(queue),
            "时间窗": f"{self.config.window_seconds}s",
            "归属地": f"{location.get('country', '-')} {location.get('city', '-')}",
            "运营商": location.get("isp", "-"),
        })
        queue.clear()

    def handle_accepted(self, event: SecurityEvent) -> None:
        if self.trusted.is_trusted(event.ip):
            return
        first = self.trusted.first_sighting(event.ip)
        self.trusted.learn(event.ip, event.user)
        if not first or not self._cooldown_ok(f"login:{event.ip}"):
            return
        location = self.geo.get(event.ip)
        self.logger.warning(
            f"陌生 IP 成功登录 {event.ip} | 用户: {event.user} | 方式: {event.method} | "
            f"归属: {location.get('country', '-')}/{location.get('city', '-')}")
        self.notifier.notify("陌生 IP 成功登录（未自动封禁）", {
            "IP": event.ip,
            "用户": event.user,
            "认证方式": event.method,
            "时间": event.at,
            "归属地": f"{location.get('country', '-')} {location.get('city', '-')}",
            "运营商": location.get("isp", "-"),
            "处置建议": "如为内网穿透出口，请用 clawarmor_v8.py trust <IP> 加入白名单",
        })

    def run_once(self) -> int:
        lines = self.reader.new_lines()
        events = self.parse_events(lines)
        for event in events:
            if event.kind == "failed":
                self.handle_failed(event)
            elif event.kind == "accepted":
                self.handle_accepted(event)
        return len(events)

    def monitor_loop(self) -> None:
        self._running = True
        self.logger.info(f"ClawArmor v{__version__} 启动 | 阈值 {self.config.ban_threshold}/{self.config.window_seconds}s")
        self.logger.info(f"日志源: {', '.join(self.config.auth_logs)}")

        def stop(_signum: int, _frame: Any) -> None:
            self._running = False
            self.logger.info("收到停止信号，退出监控")

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        while self._running:
            try:
                self.run_once()
            except Exception as exc:  # noqa: BLE001
                self.logger.error(f"监控循环异常: {exc}")
            time.sleep(self.config.monitor_interval)

    def list_banned(self) -> None:
        print("=" * 70)
        print(f"封禁列表（{len(self.bans)}）")
        print("=" * 70)
        for ip, data in self.bans.items():
            loc = data.get("location", {})
            print(f"{ip} | {data.get('banned_at', '-')} | {data.get('reason', '-')} | "
                  f"{loc.get('country', '-')}/{loc.get('city', '-')}")

    def diagnose(self) -> None:
        print(f"ClawArmor v{__version__}")
        print(f"日志源: {', '.join(self.config.auth_logs)}")
        print(f"状态文件: {self.config.state_file}")
        print(f"可信清单: {self.config.trusted_file}")
        print(f"已封禁: {len(self.bans)}")
        print(f"已学习出口: {len(self.trusted.learned)}")
        print(f"干跑模式: {self.config.dry_run}")
        print(f"邮件通知: {self.config.email_enabled}")


def build_parser() -> Any:
    import argparse
    parser = argparse.ArgumentParser(description=f"ClawArmor v{__version__}")
    parser.add_argument("command", choices=[
        "monitor", "once", "list", "ban", "unban", "trust", "diagnose", "reset-offset"])
    parser.add_argument("ip", nargs="?", default="")
    parser.add_argument("note", nargs="?", default="")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    armor = ClawArmorV8()
    command = args.command
    if command == "monitor":
        armor.monitor_loop()
    elif command == "once":
        count = armor.run_once()
        print(f"处理事件: {count}")
    elif command == "list":
        armor.list_banned()
    elif command in ("ban", "unban"):
        ip = valid_ip(args.ip)
        if ip is None:
            print(f"无效 IP: {args.ip}")
            return 2
        ok = armor.firewall.ban(ip) if command == "ban" else armor.firewall.unban(ip)
        if ok and command == "ban":
            armor.bans[ip] = {"banned_at": iso(utc_now()), "reason": "手动封禁", "location": {}}
            armor._save_bans()
        elif ok and command == "unban":
            armor.bans.pop(ip, None)
            armor._save_bans()
        print(f"{'封禁' if command == 'ban' else '解封'}{ip}: {'成功' if ok else '失败'}")
        return 0 if ok else 1
    elif command == "trust":
        ip = valid_ip(args.ip)
        if ip is None:
            print(f"无效 IP: {args.ip}")
            return 2
        ok = armor.trusted.add(ip, args.note)
        print(f"加入可信清单 {ip}: {'成功' if ok else '失败'}")
        return 0 if ok else 1
    elif command == "diagnose":
        armor.diagnose()
    elif command == "reset-offset":
        armor.reader.reset()
        print("日志读取偏移已重置")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
