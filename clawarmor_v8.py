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

__version__ = "8.3.0"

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
    r"(?:\s+.*?(?P<fingerprint>SHA256:[A-Za-z0-9+/=]+))?"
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
    key_file: str = field(default_factory=lambda: os.environ.get(
        "CLAWARMOR_KEYS", "/etc/clawarmor/known_keys.txt"))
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
    ban_time: int = int(os.environ.get("CLAWARMOR_BAN_TIME", "3600"))
    max_ban_time: int = int(os.environ.get("CLAWARMOR_MAX_BAN_TIME", "604800"))
    monitor_interval: int = int(os.environ.get("CLAWARMOR_INTERVAL", "5"))
    alert_cooldown: int = int(os.environ.get("CLAWARMOR_ALERT_COOLDOWN", "86400"))
    max_ban_list: int = int(os.environ.get("CLAWARMOR_MAX_BANS", "10000"))
    max_log_size: int = 10 * 1024 * 1024
    server_name: str = os.environ.get("CLAWARMOR_SERVER_NAME", "Server-1")
    email_enabled: bool = os.environ.get("CLAWARMOR_EMAIL_ENABLED", "0") == "1"
    dry_run: bool = os.environ.get("CLAWARMOR_DRY_RUN", "0") == "1"

    def __post_init__(self) -> None:
        if self.ban_threshold < 1:
            self.ban_threshold = 3
        if self.window_seconds < 30:
            self.window_seconds = 300
        if self.monitor_interval < 1:
            self.monitor_interval = 5
        if self.ban_time < 60:
            self.ban_time = 3600
        if self.max_ban_time < self.ban_time:
            self.max_ban_time = self.ban_time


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

    def initialize(self) -> None:
        """把当前日志末尾标记为已读，避免首次启动回放历史记录造成误封。"""
        for path in self.paths:
            info = self._stat(path)
            if info is None:
                continue
            inode, size = info
            head_len = min(256, size)
            self.state[path] = {
                "inode": inode, "offset": size,
                "head": self._head_hash(path, head_len) if head_len else "",
                "head_len": head_len,
            }
        atomic_write_json(self.state_file, self.state)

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


class KnownKeys:
    """按密钥指纹信任，彻底摆脱动态出口 IP 白名单。"""

    def __init__(self, key_file: str, logger: SecureLogger) -> None:
        self.key_file = key_file
        self.logger = logger
        self.keys: Dict[str, str] = {}
        self._load()

    def _load(self) -> None:
        try:
            with open(self.key_file, "r", encoding="utf-8") as fh:
                for raw in fh:
                    item = raw.split("#", 1)[0].strip()
                    if not item.startswith("SHA256:"):
                        continue
                    self.keys[item] = raw.split("#", 1)[1].strip() if "#" in raw else "known"
        except FileNotFoundError:
            pass

    def is_known(self, fingerprint: str) -> bool:
        return bool(fingerprint) and fingerprint in self.keys

    def add(self, fingerprint: str, note: str = "manual") -> bool:
        fingerprint = fingerprint.strip()
        if not fingerprint.startswith("SHA256:"):
            return False
        os.makedirs(os.path.dirname(self.key_file) or ".", mode=0o700, exist_ok=True)
        with open(self.key_file, "a", encoding="utf-8") as fh:
            fh.write(f"{fingerprint}  # {note}\n")
        os.chmod(self.key_file, stat.S_IRUSR | stat.S_IWUSR)
        self.keys[fingerprint] = note
        return True

    def init_from_logs(self, paths: Iterable[str]) -> int:
        """从历史成功登录中提取密钥指纹作为基线。"""
        found: Set[str] = set()
        for path in paths:
            try:
                with open(path, "rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    size = fh.tell()
                    fh.seek(max(0, size - 4 * 1024 * 1024))
                    text = fh.read().decode("utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                if "Accepted publickey" not in line:
                    continue
                match = re.search(r"(SHA256:[A-Za-z0-9+/=]+)", line)
                if match:
                    found.add(match.group(1))
        os.makedirs(os.path.dirname(self.key_file) or ".", mode=0o700, exist_ok=True)
        with open(self.key_file, "w", encoding="utf-8") as fh:
            for fingerprint in sorted(found):
                fh.write(f"{fingerprint}  # 初始化基线\n")
        os.chmod(self.key_file, stat.S_IRUSR | stat.S_IWUSR)
        self.keys = {fp: "初始化基线" for fp in found}
        return len(found)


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
    """多源回退 + 持久化缓存 + 失败负缓存，全程保持证书校验。

    v8.2 修复：v8.1 在 2 秒冷却期内直接丢弃查询，导致汇总邮件里
    绝大多数 IP 显示为「- -」；且只依赖单一服务商，超时即永久缺失。
    """

    MIN_INTERVAL = 1.2      # ip-api 免费额度约 45 次/分钟
    NEGATIVE_TTL = 1800     # 解析失败后 30 分钟内不重试，避免打爆配额
    TTL = 7 * 86400         # 成功结果缓存 7 天

    PROVIDERS = (
        ("ip-api", "http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp"),
        ("ipwho", "https://ipwho.is/{ip}"),
        ("ipapi", "https://ipapi.co/{ip}/json/"),
    )

    def __init__(self, cache_file: str, logger: SecureLogger,
                 opener: Optional[Callable[..., Any]] = None) -> None:
        self.cache_file = cache_file
        self.logger = logger
        self.cache: Dict[str, dict] = load_json(cache_file, {})
        self.opener = opener or urllib.request.urlopen
        self.last_request = 0.0
        try:
            self.min_interval = max(0.0, float(os.environ.get(
                "CLAWARMOR_GEO_INTERVAL", self.MIN_INTERVAL)))
        except ValueError:
            self.min_interval = self.MIN_INTERVAL

    @staticmethod
    def _parse(source: str, data: Dict[str, Any]) -> Optional[Dict[str, str]]:
        """按不同服务商的字段结构归一化；识别失败直接返回 None。"""
        if not isinstance(data, dict):
            return None
        if source == "ip-api":
            if data.get("status") != "success":
                return None
            country = data.get("country") or "-"
            region = data.get("regionName") or "-"
            city = data.get("city") or "-"
            isp = data.get("isp") or "-"
        elif source == "ipwho":
            if not data.get("success"):
                return None
            country = data.get("country") or "-"
            region = data.get("region") or "-"
            city = data.get("city") or "-"
            isp = (data.get("connection") or {}).get("isp") or "-"
        else:  # ipapi.co
            if data.get("error") or not data.get("country_name"):
                return None
            country = data.get("country_name") or "-"
            region = data.get("region") or "-"
            city = data.get("city") or "-"
            isp = data.get("org") or "-"
        return {
            "country": str(country),
            "region": str(region),
            "city": str(city),
            "isp": str(isp)[:60],
        }

    def _fetch(self, normalized: str) -> Optional[Dict[str, str]]:
        context = ssl.create_default_context()  # 不禁用证书验证
        last_error: Optional[str] = None
        for source, template in self.PROVIDERS:
            url = template.format(ip=normalized)
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": f"ClawArmor/{__version__}"})
                with self.opener(req, timeout=6, context=context) as response:
                    payload = response.read().decode("utf-8", errors="replace")
                result = self._parse(source, json.loads(payload))
                if result:
                    return result
                last_error = f"{source} 无有效数据"
            except Exception as exc:  # noqa: BLE001 - 单一源失败继续回退
                last_error = f"{source}: {exc}"
                continue
        if last_error:
            self.logger.error(f"IP 归属查询全部失败 {normalized} ({last_error})")
        return None

    def get(self, ip: str, allow_wait: bool = True) -> Dict[str, str]:
        normalized = valid_ip(ip)
        if normalized is None:
            return {}
        cached = self.cache.get(normalized)
        if cached:
            age = utc_now().timestamp() - float(cached.get("ts", 0))
            if cached.get("failed"):
                if age < self.NEGATIVE_TTL:
                    return {}  # 负缓存期内不再重试
            elif age < self.TTL:
                return {k: str(v) for k, v in cached.items() if k != "ts"}

        gap = time.time() - self.last_request
        if gap < self.min_interval:
            if not allow_wait:
                return {}  # 监控热路径不阻塞，等下一轮
            time.sleep(self.min_interval - gap)
        self.last_request = time.time()

        result = self._fetch(normalized)
        now = utc_now().timestamp()
        if result:
            self.cache[normalized] = dict(result, ts=now)
        else:
            self.cache[normalized] = {"ts": now, "failed": True}
        try:
            atomic_write_json(self.cache_file, self.cache)
        except OSError as exc:
            self.logger.error(f"写入地理缓存失败: {exc}")
        return result or {}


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
        smtp_server = str(credentials.get("smtp_server", "smtp.qq.com") or "smtp.qq.com")
        try:
            smtp_port = int(credentials.get("smtp_port", 465) or 465)
        except (TypeError, ValueError):
            smtp_port = 465
        if not all([sender, password, receiver]):
            return False
        message = MIMEMultipart("alternative")
        message["From"] = sender
        message["To"] = receiver
        message["Subject"] = subject
        message.attach(MIMEText(body, "html", "utf-8"))
        try:
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(smtp_server, smtp_port, context=context) as server:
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

    def send_html(self, subject: str, body: str) -> bool:
        """发送完整 HTML 报表（用于定时汇总邮件）。"""
        if not self.config.email_enabled:
            return False
        with self._lock:
            return bool(self.sender(html.escape(subject), body))


@dataclass
class SecurityEvent:
    kind: str
    ip: str
    user: str = "-"
    method: str = "-"
    fingerprint: str = ""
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
        self.known_keys = KnownKeys(self.config.key_file, self.logger)
        self.bans: Dict[str, dict] = load_json(self.config.ban_db, {})
        # 违规计数独立持久化：解封后仍保留，用于递增封禁时长
        self.strikes_file = os.path.join(
            os.path.dirname(self.config.ban_db) or ".", "v8_strikes.json")
        self.strikes: Dict[str, int] = load_json(self.strikes_file, {})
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
                        method=accepted.group("method"),
                        fingerprint=accepted.group("fingerprint") or ""))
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
        location = self.geo.get(event.ip, allow_wait=False)
        # 递增封禁：同一 IP 反复违规，时长按 1x/2x/4x… 翻倍，上限 max_ban_time
        strikes = int(self.strikes.get(event.ip, 0)) + 1
        duration = min(self.config.ban_time * (2 ** (strikes - 1)),
                       self.config.max_ban_time)
        self.bans[event.ip] = {
            "banned_at": iso(now),
            "expire_at": iso(now + timedelta(seconds=duration)),
            "duration": duration,
            "strikes": strikes,
            "reason": "SSH 暴力破解",
            "attempt_count": len(queue),
            "window_seconds": self.config.window_seconds,
            "location": location,
        }
        self._save_bans()
        self.logger.warning(
            f"触发封禁 {event.ip} | {len(queue)} 次失败 / {self.config.window_seconds}s | "
            f"时长 {duration}s（第 {strikes} 次违规）| "
            f"归属: {location.get('country', '-')}/{location.get('city', '-')}")
        self.notifier.notify("SSH 暴力破解已封禁", {
            "IP": event.ip,
            "失败次数": len(queue),
            "时间窗": f"{self.config.window_seconds}s",
            "封禁时长": f"{duration}s（第 {strikes} 次违规，到期自动解封）",
            "归属地": f"{location.get('country', '-')} {location.get('city', '-')}",
            "运营商": location.get("isp", "-"),
        })
        queue.clear()

    def expire_bans(self) -> int:
        """到期自动解封，并把违规次数结转到 strikes，供下次递增。"""
        now = utc_now()
        released = 0
        for ip, data in list(self.bans.items()):
            if data.get("manual"):
                continue  # 手动封禁不自动解除
            expire = parse_time(str(data.get("expire_at", "")))
            if expire is None or expire > now:
                continue
            if not self.firewall.unban(ip):
                self.logger.error(f"到期解封失败，保留记录待下次重试: {ip}")
                continue
            self.strikes[ip] = int(data.get("strikes", 1))
            self.bans.pop(ip, None)
            released += 1
            self.logger.info(
                f"封禁到期自动解封: {ip}（累计违规 {self.strikes[ip]} 次，"
                f"下次时长 {min(self.config.ban_time * (2 ** self.strikes[ip]), self.config.max_ban_time)}s）")
        if released:
            self._save_bans()
            atomic_write_json(self.strikes_file, self.strikes)
        return released

    def handle_accepted(self, event: SecurityEvent) -> None:
        if self.trusted.is_trusted(event.ip):
            return
        # 已知密钥从任意出口登录均视为本人，彻底消除代理/VPN 动态 IP 误报
        if event.method == "publickey" and self.known_keys.is_known(event.fingerprint):
            return
        first = self.trusted.first_sighting(event.ip)
        self.trusted.learn(event.ip, event.user)
        if not first or not self._cooldown_ok(f"login:{event.ip}"):
            return
        location = self.geo.get(event.ip, allow_wait=False)
        self.logger.warning(
            f"陌生 IP 成功登录 {event.ip} | 用户: {event.user} | 方式: {event.method} | "
            f"归属: {location.get('country', '-')}/{location.get('city', '-')}")
        self.notifier.notify("陌生 IP 成功登录（未自动封禁）", {
            "IP": event.ip,
            "用户": event.user,
            "认证方式": event.method,
            "密钥指纹": event.fingerprint or "无（密码登录）",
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
        self.expire_bans()
        return len(events)

    def monitor_loop(self) -> None:
        self._running = True
        self.logger.info(
            f"ClawArmor v{__version__} 启动 | 阈值 {self.config.ban_threshold}/"
            f"{self.config.window_seconds}s | 封禁 {self.config.ban_time}s 起，"
            f"递增上限 {self.config.max_ban_time}s")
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
        now = utc_now()
        for ip, data in self.bans.items():
            loc = data.get("location", {})
            expire = parse_time(str(data.get("expire_at", "")))
            if data.get("manual"):
                remain = "手动（不自动解封）"
            elif expire is None:
                remain = "永久"
            else:
                left = int((expire - now).total_seconds())
                remain = f"剩余 {left}s" if left > 0 else "待解封"
            print(f"{ip} | {data.get('banned_at', '-')} | {data.get('reason', '-')} | "
                  f"{remain} | 第 {data.get('strikes', 1)} 次 | "
                  f"{loc.get('country', '-')}/{loc.get('city', '-')}")

    def collect_digest_stats(self, max_bytes: int = 2 * 1024 * 1024
                             ) -> Tuple[Dict[str, int], Dict[str, int], Dict[str, str], List[int]]:
        """从认证日志尾部统计失败/成功来源与 24 小时趋势，不依赖 lastb。"""
        failed: Dict[str, int] = defaultdict(int)
        accepted: Dict[str, int] = defaultdict(int)
        fingerprints: Dict[str, str] = {}
        hourly = [0] * 24
        for path in self.config.auth_logs:
            try:
                with open(path, "rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    size = fh.tell()
                    fh.seek(max(0, size - max_bytes))
                    text = fh.read().decode("utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                for event in self.parse_events([line]):
                    if event.kind == "failed":
                        failed[event.ip] += 1
                        hour = self._event_hour(line)
                        if hour is not None:
                            hourly[hour] += 1
                    elif event.kind == "accepted":
                        accepted[event.ip] += 1
                        fingerprints[event.ip] = event.fingerprint or ""
        return dict(failed), dict(accepted), fingerprints, hourly

    @staticmethod
    def _event_hour(line: str) -> Optional[int]:
        try:
            return datetime.fromisoformat(line[:19]).hour
        except (ValueError, TypeError):
            pass
        try:
            return datetime.strptime(line[:15], "%b %d %H:%M:%S").hour
        except (ValueError, TypeError):
            return None

    def build_digest_html(self) -> str:
        """响应式、表格布局、内联 CSS 的汇总邮件（兼容 Gmail/Outlook/Apple Mail）。"""
        failed, accepted, fingerprints, hourly = self.collect_digest_stats()
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        top_failed = sorted(failed.items(), key=lambda kv: kv[1], reverse=True)[:10]
        top_accepted = sorted(accepted.items(), key=lambda kv: kv[1], reverse=True)[:10]
        # 发信前补齐归属地：多源回退 + 限速内自动排队（离线时最多等 min_interval）
        for addr in {a for a, _ in top_failed} | {a for a, _ in top_accepted}:
            self.geo.get(addr, allow_wait=True)
        geo_cache = load_json(self.config.geo_cache, {})
        peak = max(hourly) or 1

        def location(ip: str) -> str:
            item = geo_cache.get(ip) or {}
            if item.get("failed"):
                return "—"
            parts = [str(item.get(key) or "") for key in ("country", "city")]
            text = " ".join(part for part in parts if part and part != "-")
            return text or "—"

        def esc(value: Any) -> str:
            return html.escape(str(value))

        # 24 小时柱状趋势（表格单元格 + 高度百分比，纯内联样式）
        # 0 值不再留空：画 2px 基线，避免被误读为「数据缺失」
        trend_cells = "".join(
            f"<td width='4.16%' align='center' valign='bottom' style='padding:0 1px;'>"
            f"<table role='presentation' width='100%' cellspacing='0' cellpadding='0' border='0'>"
            f"<tr><td height='{max(2, int(52 * count / peak)) if count else 2}' "
            f"bgcolor='{'#0984e3' if count else '#dfe6e9'}' "
            f"style='font-size:0;line-height:0;'>&nbsp;</td></tr>"
            f"<tr><td height='{52 - (max(2, int(52 * count / peak)) if count else 2)}' "
            f"style='font-size:0;line-height:0;'>&nbsp;</td></tr>"
            f"</table><span style='font-size:9px;color:{'#888' if count else '#ccc'};'>{h:02d}</span></td>"
            for h, count in enumerate(hourly)
        )
        rows = "".join(
            f"<tr><td style='padding:9px 8px;border-bottom:1px solid #eee;font-family:Consolas,monospace;font-size:12px;'>{esc(ip)}</td>"
            f"<td style='padding:9px 8px;border-bottom:1px solid #eee;text-align:center;color:#d63031;font-weight:700;'>{count}</td>"
            f"<td style='padding:9px 8px;border-bottom:1px solid #eee;font-size:12px;'>{esc(location(ip))}</td>"
            f"<td style='padding:9px 8px;border-bottom:1px solid #eee;font-size:12px;'>"
            f"<span style='background:{'#ffeaa7' if ip not in self.bans else '#ff7675'};padding:2px 7px;border-radius:9px;'>"
            f"{'已封禁' if ip in self.bans else '监控中'}</span></td></tr>"
            for ip, count in top_failed
        ) or "<tr><td colspan='4' style='padding:16px;color:#999;text-align:center;'>窗口内无攻击记录</td></tr>"
        def ban_remain(data: dict) -> str:
            if data.get("manual"):
                return "手动"
            expire = parse_time(str(data.get("expire_at", "")))
            if expire is None:
                return "永久"
            left = int((expire - utc_now()).total_seconds())
            if left <= 0:
                return "待解封"
            return f"{left // 3600}h{(left % 3600) // 60}m 后解封"

        ban_rows = "".join(
            f"<tr><td style='padding:7px 0;border-bottom:1px solid #f1f2f6;font-family:Consolas,monospace;font-size:12px;'>{esc(ip)}</td>"
            f"<td style='padding:7px 0;border-bottom:1px solid #f1f2f6;font-size:12px;color:#666;'>"
            f"{esc(ban_remain(data))}<br><span style='color:#aaa;font-size:11px;'>第 {data.get('strikes', 1)} 次 · {esc(location(ip))}</span></td>"
            f"<td style='padding:7px 0;border-bottom:1px solid #f1f2f6;font-size:12px;color:#666;'>{esc(data.get('reason', '-'))}</td></tr>"
            for ip, data in list(self.bans.items())[:10]
        ) or "<tr><td colspan='3' style='padding:12px;color:#999;'>暂无封禁记录</td></tr>"
        def auth_badge(ip: str) -> str:
            """有指纹标注为密钥登录，无指纹则明确标红为密码登录。"""
            fp = str(fingerprints.get(ip) or "")
            if fp:
                short = fp if len(fp) <= 24 else fp[:21] + "…"
                return ("<span style='background:#dff9fb;color:#0984e3;padding:2px 7px;"
                        f"border-radius:9px;font-size:11px;'>密钥 {esc(short)}</span>")
            return ("<span style='background:#ff7675;color:#ffffff;padding:2px 7px;"
                    "border-radius:9px;font-size:11px;'>密码登录</span>")

        password_logins = [ip for ip in accepted if not fingerprints.get(ip)]
        accepted_rows = "".join(
            f"<tr><td style='padding:7px 0;border-bottom:1px solid #f1f2f6;font-family:Consolas,monospace;font-size:12px;'>{esc(ip)}</td>"
            f"<td style='padding:7px 0;border-bottom:1px solid #f1f2f6;font-size:12px;color:#666;'>{count} 次<br>"
            f"<span style='color:#888;font-size:11px;'>{esc(location(ip))}</span></td>"
            f"<td style='padding:7px 0;border-bottom:1px solid #f1f2f6;text-align:right;'>{auth_badge(ip)}</td></tr>"
            for ip, count in top_accepted
        ) or "<tr><td colspan='3' style='padding:12px;color:#999;'>窗口内无成功登录</td></tr>"
        hardening_block = (
            "<tr><td style='padding:4px 30px 16px;'>"
            "<table role='presentation' width='100%' cellspacing='0' cellpadding='0' border='0' bgcolor='#ffeaea' "
            "style='background-color:#ffeaea;border-left:4px solid #d63031;'>"
            "<tr><td style='padding:14px 16px;font-size:12px;color:#8b0000;'>"
            "<b>加固建议：仍在接受密码登录</b><br>"
            f"窗口内有 {len(password_logins)} 个来源通过密码方式成功登录。"
            "密码登录是暴力破解唯一可能的成功路径，建议改为仅密钥认证："
            "<code>PasswordAuthentication no</code> 后重启 sshd，并确认密钥可正常登录再断开当前会话。"
            "</td></tr></table></td></tr>"
        ) if password_logins else ""

        return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<style>
@media only screen and (max-width:600px) {{
  .container {{ width:100% !important; }}
  .kpi {{ display:block !important; width:100% !important; padding:8px 0 !important; }}
  .stack {{ display:block !important; width:100% !important; }}
}}
@media (prefers-color-scheme:dark) {{
  .card {{ background-color:#1e272e !important; }}
  .text {{ color:#d2dae2 !important; }}
  .muted {{ color:#a4b0be !important; }}
}}
</style></head>
<body style="margin:0;padding:0;background-color:#f1f2f6;font-family:Arial,Helvetica,sans-serif;">
<span style="display:none;font-size:1px;color:#f1f2f6;line-height:1px;max-height:0;max-width:0;opacity:0;">
ClawArmor 安全汇总 · {esc(sum(failed.values()))} 次失败尝试 · {esc(len(self.bans))} 个封禁
</span>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#f1f2f6">
<tr><td align="center" style="padding:24px 12px;">
<table role="presentation" class="container card" width="600" cellspacing="0" cellpadding="0" border="0"
       bgcolor="#ffffff" style="width:600px;max-width:600px;background-color:#ffffff;border-radius:14px;overflow:hidden;">
<tr><td bgcolor="#0b3d64" style="background-color:#0b3d64;padding:26px 30px;color:#ffffff;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"><tr>
    <td style="font-size:22px;font-weight:bold;">🛡️ ClawArmor 安全汇总</td>
    <td align="right" style="font-size:11px;color:#b8e0ff;">AUTO REPORT</td>
  </tr></table>
  <div style="font-size:13px;color:#cfe8ff;padding-top:8px;">{esc(self.config.server_name)} · {esc(now)} · v{__version__}</div>
</td></tr>
<tr><td bgcolor="#f8f9fa" style="background-color:#f8f9fa;padding:18px 14px;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"><tr>
    <td class="kpi" width="25%" align="center" style="padding:6px;">
      <div style="font-size:28px;font-weight:bold;color:#d63031;">{sum(failed.values())}</div>
      <div class="muted" style="font-size:12px;color:#636e72;">失败尝试</div></td>
    <td class="kpi" width="25%" align="center" style="padding:6px;">
      <div style="font-size:28px;font-weight:bold;color:#e17055;">{len(failed)}</div>
      <div class="muted" style="font-size:12px;color:#636e72;">攻击源</div></td>
    <td class="kpi" width="25%" align="center" style="padding:6px;">
      <div style="font-size:28px;font-weight:bold;color:#00b894;">{len(accepted)}</div>
      <div class="muted" style="font-size:12px;color:#636e72;">登录来源</div></td>
    <td class="kpi" width="25%" align="center" style="padding:6px;">
      <div style="font-size:28px;font-weight:bold;color:#0984e3;">{len(self.bans)}</div>
      <div class="muted" style="font-size:12px;color:#636e72;">已封禁</div></td>
  </tr></table>
</td></tr>
<tr><td style="padding:20px 30px 6px;">
  <div class="text" style="font-size:16px;font-weight:bold;color:#2d3436;">24 小时攻击趋势</div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin-top:10px;">
  <tr>{trend_cells}</tr></table>
</td></tr>
<tr><td style="padding:16px 30px 6px;">
  <div class="text" style="font-size:16px;font-weight:bold;color:#2d3436;">攻击来源 TOP 10</div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin-top:10px;border-collapse:collapse;">
  <tr bgcolor="#0984e3" style="color:#ffffff;font-size:12px;">
    <th align="left" style="padding:9px 8px;">IP</th><th style="padding:9px 8px;">次数</th>
    <th align="left" style="padding:9px 8px;">归属地</th><th style="padding:9px 8px;">状态</th></tr>
  {rows}</table>
</td></tr>
<tr><td style="padding:16px 30px 6px;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"><tr>
    <td class="stack" width="50%" valign="top" style="padding-right:8px;">
      <div class="text" style="font-size:15px;font-weight:bold;color:#2d3436;">封禁清单</div>
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">{ban_rows}</table>
    </td>
    <td class="stack" width="50%" valign="top" style="padding-left:8px;">
      <div class="text" style="font-size:15px;font-weight:bold;color:#2d3436;">成功登录来源</div>
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">{accepted_rows}</table>
    </td>
  </tr></table>
</td></tr>
{hardening_block}
<tr><td style="padding:16px 30px;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#fff8e1"
         style="background-color:#fff8e1;border-left:4px solid #fdcb6e;">
  <tr><td style="padding:14px 16px;font-size:12px;color:#7a5b00;">
    <b>密钥信任已启用</b>：已知密钥从任意出口登录均静默，不再需要维护动态 IP 白名单。<br>
    可信 IP 段 {len(self.trusted.networks)} 条 · 已知密钥 {len(self.known_keys.keys)} 把。<br>
    新增密钥请执行 <code>clawarmor trust-key SHA256:...</code>。
  </td></tr></table>
</td></tr>
<tr><td bgcolor="#f8f9fa" style="background-color:#f8f9fa;padding:16px 30px;text-align:center;
        font-size:11px;color:#a4b0be;">ClawArmor v{__version__} 自动生成 · 请勿直接回复</td></tr>
</table>
</td></tr></table></body></html>"""

    def send_digest(self) -> Tuple[bool, str]:
        """生成并发送定时汇总邮件，返回（是否发送, HTML）。"""
        html_body = self.build_digest_html()
        subject = f"🛡️ {self.config.server_name} ClawArmor 安全汇总 - {datetime.now().strftime('%m月%d日 %H:%M')}"
        sent = self.notifier.send_html(subject, html_body)
        if self.config.email_enabled:
            self.logger.info(f"汇总邮件发送: {'成功' if sent else '失败'}")
        else:
            self.logger.info("邮件通知未启用，汇总仅输出到 stdout")
        return sent, html_body

    def diagnose(self) -> None:
        print(f"ClawArmor v{__version__}")
        print(f"日志源: {', '.join(self.config.auth_logs)}")
        print(f"状态文件: {self.config.state_file}")
        print(f"可信清单: {self.config.trusted_file}")
        print(f"已封禁: {len(self.bans)}")
        print(f"已学习出口: {len(self.trusted.learned)}")
        print(f"已知密钥指纹: {len(self.known_keys.keys)}")
        print(f"干跑模式: {self.config.dry_run}")
        print(f"邮件通知: {self.config.email_enabled}")


def build_parser() -> Any:
    import argparse
    parser = argparse.ArgumentParser(description=f"ClawArmor v{__version__}")
    parser.add_argument("command", choices=[
        "monitor", "once", "list", "ban", "unban", "trust", "trust-key", "key-init",
        "diagnose", "digest", "init-offset", "reset-offset", "expire"])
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
            armor.bans[ip] = {
                "banned_at": iso(utc_now()), "reason": "手动封禁",
                "manual": True, "strikes": 1, "location": {},
            }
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
    elif command == "trust-key":
        ok = armor.known_keys.add(args.ip, args.note or "manual")
        print(f"登记密钥指纹 {args.ip}: {'成功' if ok else '失败（格式应为 SHA256:...）'}")
        return 0 if ok else 1
    elif command == "key-init":
        count = armor.known_keys.init_from_logs(armor.config.auth_logs)
        print(f"已从历史成功登录提取 {count} 把密钥写入 {armor.config.key_file}")
    elif command == "diagnose":
        armor.diagnose()
    elif command == "digest":
        sent, html_body = armor.send_digest()
        print(html_body)
        return 0 if (sent or not armor.config.email_enabled) else 1
    elif command == "expire":
        released = armor.expire_bans()
        print(f"本次到期解封: {released} 个")
    elif command == "init-offset":
        armor.reader.initialize()
        print("日志偏移已定位到当前末尾，历史日志不会回放")
    elif command == "reset-offset":
        armor.reader.reset()
        print("日志读取偏移已重置（下次将回放全部历史日志，请谨慎）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
