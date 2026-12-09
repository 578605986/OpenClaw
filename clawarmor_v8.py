#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ClawArmor v9.0.0 - 增量取证 + 可信出口感知 + 主机受攻破检测

相对 v8 的核心增强：
1. 主机受攻破/恶意程序检测（CompromiseScanner）：账号/密钥/UID0/计划任务/
   systemd timer/关键文件哈希的基线比对 + 恶意进程特征扫描 + 高危外连检测，
   发现异动立即发独立告警邮件；只告警不自动封禁，绝不把自己锁在服务器外。
2. 封禁自锁保险（LastSuccessTracker）：最近 7 天内成功登录过的出口 IP 自动
   豁免封禁，即使忘记配白名单也不会把自己封死在服务器外（代理/VPN 动态 IP 适用）。
3. 归属地中文化：ip-api 请求 lang=zh-CN；回退源英文结果经内置国家映射转中文。
4. 汇总邮件新增「主机健康」区块与中文归属地展示。

引用 v8 特性：
- 增量日志读取：按 inode + offset 只读新增行，杜绝同一条失败记录被反复计数。
- 可信出口白名单：支持 IP/CIDR 文件，内网穿透出口变动不再误报、误封。
- 成功登录感知：陌生 IP 成功登录只告警不自动封禁，避免把自己锁在外面。
- 专用防火墙链：CLAWARMOR / CLAWARMOR6，去除重复规则，不污染 INPUT 主链。
- 持久化地理位置缓存 + 限速并保持 TLS 校验；状态写入原子化、权限 0600。
- 按密钥指纹信任：已知密钥从任意出口登录静默，动态出口 IP 不再误报。

Author: 小灵通
Version: 9.0.0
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
import socket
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

__version__ = "9.0.5"

LOCAL_NETWORKS = (
    "127.0.0.0/8", "::1/128",
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "fe80::/10",
)

# 英文国家/地区名 → 中文（回退源 ipwho/ipapi 返回英文，这里统一转中文展示）
COUNTRY_ZH = {
    "United States": "美国", "USA": "美国", "US": "美国",
    "China": "中国", "CN": "中国", "Hong Kong": "中国香港", "Macao": "中国澳门", "Taiwan": "中国台湾",
    # ip-api 中文源直接返回的中文名也要归一
    "台湾": "中国台湾", "香港": "中国香港", "澳门": "中国澳门",
    "Japan": "日本", "South Korea": "韩国", "Korea": "韩国", "Republic of Korea": "韩国",
    "Singapore": "新加坡", "Malaysia": "马来西亚", "Thailand": "泰国", "Vietnam": "越南",
    "Philippines": "菲律宾", "Indonesia": "印度尼西亚", "India": "印度", "Pakistan": "巴基斯坦",
    "Sri Lanka": "斯里兰卡", "Bangladesh": "孟加拉国", "Nepal": "尼泊尔", "Myanmar": "缅甸",
    "Cambodia": "柬埔寨", "Laos": "老挝", "Mongolia": "蒙古国", "Kazakhstan": "哈萨克斯坦",
    "Uzbekistan": "乌兹别克斯坦", "Afghanistan": "阿富汗", "Iran": "伊朗", "Iran, Islamic Republic Of": "伊朗",
    "Iraq": "伊拉克", "Saudi Arabia": "沙特阿拉伯", "United Arab Emirates": "阿联酋", "UAE": "阿联酋",
    "Qatar": "卡塔尔", "Kuwait": "科威特", "Turkey": "土耳其", "Israel": "以色列",
    "Jordan": "约旦", "Syria": "叙利亚", "Lebanon": "黎巴嫩", "Oman": "阿曼", "Yemen": "也门",
    "Germany": "德国", "France": "法国", "United Kingdom": "英国", "UK": "英国",
    "Netherlands": "荷兰", "Belgium": "比利时", "Switzerland": "瑞士", "Austria": "奥地利",
    "Italy": "意大利", "Spain": "西班牙", "Portugal": "葡萄牙", "Ireland": "爱尔兰",
    "Sweden": "瑞典", "Norway": "挪威", "Denmark": "丹麦", "Finland": "芬兰", "Iceland": "冰岛",
    "Poland": "波兰", "Czech Republic": "捷克", "Czechia": "捷克", "Slovakia": "斯洛伐克",
    "Hungary": "匈牙利", "Romania": "罗马尼亚", "Bulgaria": "保加利亚", "Greece": "希腊",
    "Ukraine": "乌克兰", "Russia": "俄罗斯", "Russian Federation": "俄罗斯", "Belarus": "白俄罗斯",
    "Lithuania": "立陶宛", "Latvia": "拉脱维亚", "Estonia": "爱沙尼亚", "Moldova": "摩尔多瓦",
    "Croatia": "克罗地亚", "Serbia": "塞尔维亚", "Slovenia": "斯洛文尼亚", "Bosnia and Herzegovina": "波黑",
    "Albania": "阿尔巴尼亚", "North Macedonia": "北马其顿", "Montenegro": "黑山",
    "Luxembourg": "卢森堡", "Monaco": "摩纳哥", "Cyprus": "塞浦路斯", "Malta": "马耳他",
    "Australia": "澳大利亚", "New Zealand": "新西兰",
    "Canada": "加拿大", "Mexico": "墨西哥", "Brazil": "巴西", "Argentina": "阿根廷",
    "Chile": "智利", "Peru": "秘鲁", "Colombia": "哥伦比亚", "Venezuela": "委内瑞拉",
    "Uruguay": "乌拉圭", "Paraguay": "巴拉圭", "Ecuador": "厄瓜多尔", "Bolivia": "玻利维亚",
    "Costa Rica": "哥斯达黎加", "Panama": "巴拿马", "Cuba": "古巴", "Jamaica": "牙买加",
    "Egypt": "埃及", "Nigeria": "尼日利亚", "South Africa": "南非", "Kenya": "肯尼亚",
    "Ethiopia": "埃塞俄比亚", "Ghana": "加纳", "Morocco": "摩洛哥", "Algeria": "阿尔及利亚",
    "Tunisia": "突尼斯", "Libya": "利比亚", "Sudan": "苏丹", "Tanzania": "坦桑尼亚",
    "Uganda": "乌干达", "Mozambique": "莫桑比克", "Angola": "安哥拉", "Zimbabwe": "津巴布韦",
    "Cameroon": "喀麦隆", "Ivory Coast": "科特迪瓦", "Cote d'Ivoire": "科特迪瓦",
    "Senegal": "塞内加尔", "Somalia": "索马里",
    "Netherlands Antilles": "荷属安的列斯", "Seychelles": "塞舌尔", "Mauritius": "毛里求斯",
}

# 常见城市英文名 → 中文（ip-api 的 lang=zh-CN 对城市名的翻译覆盖有限，
# 常见攻击源城市与国内主要城市在此补充映射；映射不到保留原文）
CITY_ZH = {
    # 中国主要城市
    "Beijing": "北京", "Beijing Shi": "北京", "Shanghai": "上海", "Shanghai Shi": "上海",
    "Guangzhou": "广州", "Shenzhen": "深圳", "Chengdu": "成都", "Chongqing": "重庆",
    "Hangzhou": "杭州", "Wuhan": "武汉", "Xi'an": "西安", "Xian": "西安",
    "Nanjing": "南京", "Tianjin": "天津", "Suzhou": "苏州", "Changsha": "长沙",
    "Zhengzhou": "郑州", "Qingdao": "青岛", "Dalian": "大连", "Shenyang": "沈阳",
    "Kunming": "昆明", "Xiamen": "厦门", "Fuzhou": "福州", "Hefei": "合肥",
    "Nanchang": "南昌", "Guiyang": "贵阳", "Nanning": "南宁", "Haikou": "海口",
    "Lanzhou": "兰州", "Urumqi": "乌鲁木齐", "Hohhot": "呼和浩特", "Yinchuan": "银川",
    "Lhasa": "拉萨", "Jinan": "济南", "Taiyuan": "太原", "Shijiazhuang": "石家庄",
    "Harbin": "哈尔滨", "Changchun": "长春", "Wuxi": "无锡", "Ningbo": "宁波",
    "Zhuhai": "珠海", "Foshan": "佛山", "Dongguan": "东莞", "Zhongshan": "中山",
    # 常见海外攻击源城市
    "Frankfurt": "法兰克福", "Frankfurt am Main": "法兰克福", "Berlin": "柏林",
    "Munich": "慕尼黑", "Hamburg": "汉堡", "Amsterdam": "阿姆斯特丹", "Rotterdam": "鹿特丹",
    "The Hague": "海牙", "London": "伦敦", "Manchester": "曼彻斯特", "Paris": "巴黎",
    "Marseille": "马赛", "Lyon": "里昂", "Roubaix": "鲁贝", "Gravelines": "格拉沃利讷",
    "Strasbourg": "斯特拉斯堡", "Madrid": "马德里", "Barcelona": "巴塞罗那",
    "Milan": "米兰", "Rome": "罗马", "Vienna": "维也纳", "Zurich": "苏黎世",
    "Geneva": "日内瓦", "Warsaw": "华沙", "Prague": "布拉格", "Bucharest": "布加勒斯特",
    "Sofia": "索菲亚", "Budapest": "布达佩斯", "Athens": "雅典", "Lisbon": "里斯本",
    "Stockholm": "斯德哥尔摩", "Oslo": "奥斯陆", "Copenhagen": "哥本哈根",
    "Helsinki": "赫尔辛基", "Dublin": "都柏林", "Dubai": "迪拜", "Istanbul": "伊斯坦布尔",
    "Tel Aviv": "特拉维夫", "Moscow": "莫斯科", "Saint Petersburg": "圣彼得堡",
    "Kyiv": "基辅", "Minsk": "明斯克",
    "New York": "纽约", "Los Angeles": "洛杉矶", "San Francisco": "旧金山",
    "San Jose": "圣何塞", "Seattle": "西雅图", "Chicago": "芝加哥", "Houston": "休斯顿",
    "Dallas": "达拉斯", "Miami": "迈阿密", "Atlanta": "亚特兰大", "Boston": "波士顿",
    "Denver": "丹佛", "Phoenix": "菲尼克斯", "Las Vegas": "拉斯维加斯",
    "Toronto": "多伦多", "Montreal": "蒙特利尔", "Vancouver": "温哥华",
    "Mexico City": "墨西哥城", "Sao Paulo": "圣保罗", "Rio de Janeiro": "里约热内卢",
    "Buenos Aires": "布宜诺斯艾利斯", "Santiago": "圣地亚哥", "Lima": "利马",
    "Bogota": "波哥大", "Sydney": "悉尼", "Melbourne": "墨尔本", "Brisbane": "布里斯班",
    "Perth": "珀斯", "Auckland": "奥克兰", "Singapore": "新加坡", "Kuala Lumpur": "吉隆坡",
    "Bangkok": "曼谷", "Jakarta": "雅加达", "Manila": "马尼拉", "Ho Chi Minh City": "胡志明市",
    "Hanoi": "河内", "Seoul": "首尔", "Busan": "釜山", "Tokyo": "东京", "Osaka": "大阪",
    "Nagoya": "名古屋", "Mumbai": "孟买", "Delhi": "德里", "Bangalore": "班加罗尔",
    "Karachi": "卡拉奇", "Tehran": "德黑兰", "Riyadh": "利雅得", "Jeddah": "吉达",
    "Cairo": "开罗", "Lagos": "拉各斯", "Nairobi": "内罗毕", "Johannesburg": "约翰内斯堡",
    "Cape Town": "开普敦", "Casablanca": "卡萨布兰卡",
    "Ashburn": "阿什本", "Phoenix": "菲尼克斯", "North Bergen": "北伯根",
    "Echt-Susteren": "埃赫特-叙斯特伦", "Augsburg": "奥格斯堡", "Brussels": "布鲁塞尔",
    "Antwerp": "安特卫普", "Helsinki": "赫尔辛基", "Tallinn": "塔林", "Riga": "里加",
    "Vilnius": "维尔纽斯", "Bratislava": "布拉迪斯拉发", "Ljubljana": "卢布尔雅那",
    "Zagreb": "萨格勒布", "Sarajevo": "萨拉热窝", "Skopje": "斯科普里", "Tirana": "地拉那",
    "Chisinau": "基希讷乌", "Tbilisi": "第比利斯", "Yerevan": "埃里温", "Baku": "巴库",
    "Almaty": "阿拉木图", "Tashkent": "塔什干",
}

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
    # v9：受攻破检测扫描间隔（秒），默认每 10 分钟；每次扫描做基线比对与特征检测
    scan_interval: int = int(os.environ.get("CLAWARMOR_SCAN_INTERVAL", "600"))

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
        # 主源 ip-api 直接请求中文（lang=zh-CN），同时返回国家代码用于回退翻译
        ("ip-api", "http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,isp&lang=zh-CN"),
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
    def _zh_country(name: Any) -> str:
        """尽量把英文国家名转成中文；映射不到的保留原文。"""
        text = str(name or "").strip()
        if not text or text == "-":
            return "-"
        return COUNTRY_ZH.get(text, text)

    @staticmethod
    def _zh_city(name: Any) -> str:
        """尽量把英文城市名转成中文；映射不到的保留原文。"""
        text = str(name or "").strip()
        if not text or text == "-":
            return "-"
        # 荷兰 ip-api 常返回 "Gemeente Xxx"（市镇前缀），剥离后再映射
        stripped = re.sub(r"^Gemeente\s+", "", text, flags=re.IGNORECASE)
        return CITY_ZH.get(text) or CITY_ZH.get(stripped, text)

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
            "country": GeoLocationService._zh_country(country),
            "region": GeoLocationService._zh_city(region),
            "city": GeoLocationService._zh_city(city),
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
            # v9：旧缓存的国家或城市若是英文且映射表里有对应中文 → 判定为旧版本遗留格式
            # （v8 全英文；v9.0.1 只有国家转中文、城市仍英文），忽略 7 天 TTL 强制重查一次
            country_value = str(cached.get("country", "") or "")
            city_value = str(cached.get("city", "") or "")
            # 剥离荷兰 "Gemeente " 前缀后判定，与 _zh_city 的映射逻辑保持一致
            city_stripped = re.sub(r"^Gemeente\s+", "", city_value, flags=re.IGNORECASE)
            legacy_english = (
                not cached.get("failed")
                and (
                    (
                        country_value not in ("-", "")
                        and country_value not in COUNTRY_ZH.values()
                        and COUNTRY_ZH.get(country_value) is not None
                    )
                    or (
                        city_value not in ("-", "")
                        and city_value not in CITY_ZH.values()
                        and (CITY_ZH.get(city_value) or CITY_ZH.get(city_stripped)) is not None
                    )
                )
            )
            if cached.get("failed"):
                if age < self.NEGATIVE_TTL:
                    return {}  # 负缓存期内不再重试
            elif age < self.TTL and not legacy_english:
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


class LastSuccessTracker:
    """最近成功登录出口记录——封禁「自锁保险」。

    场景：内网穿透/代理软件测试导致出口 IP 随时变化，即使忘记把当前出口加入
    trusted_ips，只要该 IP 在最近 N 天内成功登录过，就视为本人出口予以豁免，
    绝不允许把自己封死在服务器外。仅用于封禁前豁免；告警与日志照常记录。
    """

    FILE_VERSION = 1

    def __init__(self, path: str, logger: SecureLogger,
                 ttl_days: int = 7, max_entries: int = 200) -> None:
        self.path = path
        self.logger = logger
        self.ttl = timedelta(days=max(1, ttl_days))
        self.max_entries = max(50, max_entries)
        raw = load_json(path, {})
        if not isinstance(raw, dict):
            raw = {}
        self.records: Dict[str, dict] = raw.get("records", {}) if isinstance(raw, dict) else {}
        for key in list(self.records):
            stamp = parse_time(str(self.records[key].get("last_seen", "")))
            if stamp is None or utc_now() - stamp > self.ttl:
                self.records.pop(key, None)

    def note_login(self, ip: str, user: str = "", method: str = "") -> None:
        normalized = valid_ip(ip)
        if normalized is None:
            return
        now = utc_now()
        record = self.records.get(normalized, {})
        record["last_seen"] = iso(now)
        record["user"] = user or record.get("user", "")
        record["method"] = method or record.get("method", "")
        self.records[normalized] = record
        # 上限保护：超出时丢弃最久未见的条目
        if len(self.records) > self.max_entries:
            for key in sorted(self.records, key=lambda k: str(self.records[k].get("last_seen", ""))):
                if len(self.records) <= self.max_entries:
                    break
                self.records.pop(key, None)
        try:
            atomic_write_json(
                self.path,
                {"version": self.FILE_VERSION, "records": self.records})
        except OSError as exc:
            self.logger.error(f"写入最近登录记录失败: {exc}")

    def recently_logged_in(self, ip: str) -> bool:
        normalized = valid_ip(ip)
        if normalized is None:
            return True  # fail-safe：无法解析的地址不封
        record = self.records.get(normalized)
        if record is None:
            return False
        stamp = parse_time(str(record.get("last_seen", "")))
        return stamp is not None and utc_now() - stamp <= self.ttl

    def as_dict(self) -> Dict[str, dict]:
        return {ip: dict(rec) for ip, rec in self.records.items()}


class CompromiseScanner:
    """主机受攻破/恶意程序检测（只告警，不自动封禁任何东西）。

    检测维度（全部只读，均为基线比对 + 特征匹配）：
    - account: /etc/passwd UID 0 账号、新增用户名、可登录 shell 用户异动
    - authorized_keys: /root/.ssh/authorized_keys 或全部 home 的 authorized_keys 增删
    - cron: root crontab 与 /etc/cron.* 新增任务
    - systemd_timer: /etc/systemd/system 下新增 *.timer / *.service
    - malicious_process: 已知挖矿/反弹 shell 进程名与命令行特征
    - suspicious_binary: /tmp、/var/tmp、/dev/shm 下新增可执行文件
    - file_integrity: 关键系统文件 sha256 基线比对（缺失/被改）
    - outbound: 高危外连端口（如 3333/4444/5555/6666 与挖矿矿池端口）
    异常读取失败视为「暂不可用」，不误报；只做快照式检测，不做自动修复。
    """

    FILE_VERSION = 1

    # 进程名/命令行恶意特征（小写子串）
    PROCESS_SIGNATURES = (
        "xmrig", "minergate", "kdevtmpfsi", "kinsing", "watchdogs", "kerberods",
        "cryptonight", "kworkerds", "kthreaddi", "xmr", "monero", "minerd",
        "ccminer", "cpuminer", "ethminer", "nheqminer", "nanopool", "donate",
        "wallet", "netcat", "nc -e", "ncat", "socat", "bash -i", "sh -i",
        "python -c", "perl -e", "rbash", "php -r", "wget http", "curl http",
        "/dev/tcp/", "mkfifo", "msfconsole", "mimikatz", "keylogger", "bindshell",
    )
    # 高危可疑外连端口（常见反向/正向 shell 与矿池）
    SUSPICIOUS_PORTS = (4444, 5555, 6666, 6667, 7777, 8888, 9999, 31337, 3333, 4445)
    MINER_PORTS = (3333, 4444, 5555, 7777, 14444, 3333 + 1)
    # 默认关键文件完整性基线
    KEY_FILES = (
        "/etc/passwd", "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d/99-hardening.conf",
        "/etc/sudoers", "/root/.ssh/authorized_keys",
        "/etc/crontab", "/etc/hosts",
    )

    def __init__(self, config: SecurityConfig, logger: SecureLogger,
                 runner: Optional[Callable[..., subprocess.CompletedProcess]] = None) -> None:
        self.config = config
        self.logger = logger
        self.runner = runner or self._system_runner
        self.state_file = os.path.join(
            os.path.dirname(config.state_file) or ".", "v9_compromise.json")
        self.state = load_json(self.state_file, {})
        if not isinstance(self.state, dict):
            self.state = {}
        self._baseline = self.state.get("baseline", {})
        self._last_alert = self.state.get("last_alert", {})
        self._env_override()

    def _env_override(self) -> None:
        """允许通过环境变量覆盖检测项开关（便于收紧/放宽）。"""
        def flag(name: str, default: bool) -> bool:
            value = os.environ.get(name, "1" if default else "0")
            return value == "1"
        self.enable_accounts = flag("CLAWARMOR_SCAN_ACCOUNTS", True)
        self.enable_keys = flag("CLAWARMOR_SCAN_KEYS", True)
        self.enable_cron = flag("CLAWARMOR_SCAN_CRON", True)
        self.enable_timers = flag("CLAWARMOR_SCAN_TIMERS", True)
        self.enable_process = flag("CLAWARMOR_SCAN_PROCESS", True)
        self.enable_binaries = flag("CLAWARMOR_SCAN_BINARIES", True)
        self.enable_files = flag("CLAWARMOR_SCAN_FILES", True)
        self.enable_outbound = flag("CLAWARMOR_SCAN_OUTBOUND", True)
        # 显式排除：如 CLAWARMOR_SCAN_EXCLUDE="PROCESS BINARIES"（大小写不敏感）
        excluded = {token.strip().upper() for token in
                    os.environ.get("CLAWARMOR_SCAN_EXCLUDE", "").split() if token.strip()}
        if "ACCOUNTS" in excluded:
            self.enable_accounts = False
        if "KEYS" in excluded:
            self.enable_keys = False
        if "CRON" in excluded:
            self.enable_cron = False
        if "TIMERS" in excluded:
            self.enable_timers = False
        if "PROCESS" in excluded:
            self.enable_process = False
        if "BINARIES" in excluded:
            self.enable_binaries = False
        if "FILES" in excluded:
            self.enable_files = False
        if "OUTBOUND" in excluded:
            self.enable_outbound = False

    @staticmethod
    def _system_runner(argv: List[str], timeout: int = 15) -> subprocess.CompletedProcess:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)

    def _run(self, argv: List[str], timeout: int = 15) -> Optional[str]:
        """执行只读命令；失败返回 None（不误报）。

        命令不存在（如精简容器缺 ps/ss）属环境限制，仅记录一次 info 级提示，
        不刷 error 日志——避免监控循环每轮都打大量噪音。
        """
        try:
            result = self.runner(argv, timeout)
        except FileNotFoundError:
            return None
        except Exception as exc:  # noqa: BLE001
            self.logger.error(f"扫描命令失败 {' '.join(argv)}: {exc}")
            return None
        if int(getattr(result, "returncode", 1)) != 0:
            return None
        return str(getattr(result, "stdout", "") or "")

    def _baseline_path(self, key: str) -> str:
        return str(self._baseline.get(key, ""))

    # ---------- 各维度检测 ----------

    def scan_accounts(self) -> List[str]:
        issues: List[str] = []
        text = self._run(["getent", "passwd"])
        if text is None:
            return issues
        current_uids: Dict[str, str] = {}
        current_names: Set[str] = set()
        for line in text.splitlines():
            parts = line.split(":")
            if len(parts) >= 4:
                # passwd 格式: name:password:UID:GID:comment:home:shell —— UID 在 parts[2]
                user, uid = parts[0], parts[2]
                current_names.add(user)
                if uid == "0":
                    current_uids[user] = "uid0"
        key = "uid0_users"
        baseline = set(self._baseline.get(key, []))
        if not baseline:
            self._baseline[key] = sorted(current_uids)
            return issues
        # 新增/减少 UID 0 账号都是高危
        added = current_uids.keys() - baseline
        removed = baseline - current_uids.keys()
        for user in sorted(added):
            issues.append(f"新增 UID 0 特权账号: {user}")
        for user in sorted(removed):
            issues.append(f"UID 0 特权账号消失（可能被删或改名）: {user}")
        # 新增用户名（非系统性变化时提示）
        baseline_names = set(self._baseline.get("user_names", []))
        if baseline_names and current_names - baseline_names:
            for user in sorted(current_names - baseline_names):
                issues.append(f"新增系统用户: {user}")
        self._baseline[key] = sorted(current_uids)
        self._baseline["user_names"] = sorted(current_names)
        return issues

    def scan_authorized_keys(self) -> List[str]:
        issues: List[str] = []
        paths: List[str] = ["/root/.ssh/authorized_keys"]
        text = self._run(["getent", "passwd"])
        if text:
            for line in text.splitlines():
                parts = line.split(":")
                if len(parts) >= 7 and parts[6] and parts[6] != "/bin/false" and parts[6] != "/usr/sbin/nologin":
                    home = parts[5]
                    if home and home != "/" and home != "/root":
                        paths.append(os.path.join(home, ".ssh", "authorized_keys"))
        hashes: Dict[str, str] = {}
        for path in paths:
            try:
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            hashes[path] = hashlib.sha256(data).hexdigest() if data else ""
        key = "authorized_keys"
        baseline = self._baseline.get(key, {})
        if not baseline:
            self._baseline[key] = hashes
            return issues
        for path, digest in hashes.items():
            old = baseline.get(path)
            if old is None:
                issues.append(f"新增 authorized_keys 文件: {path}")
            elif old != digest:
                issues.append(f"authorized_keys 发生变化（可能被植入新密钥）: {path}")
        # 文件被删除
        for path in baseline.keys() - hashes.keys():
            issues.append(f"authorized_keys 被删除: {path}")
        self._baseline[key] = hashes
        return issues

    def scan_cron(self) -> List[str]:
        issues: List[str] = []
        crontab = self._run(["crontab", "-l"], timeout=10)
        current = crontab.splitlines() if crontab is not None else []
        key = "crontab"
        baseline = self._baseline.get(key, [])
        if not baseline:
            self._baseline[key] = current
        elif sorted(baseline) != sorted(current):
            for line in current:
                if line not in baseline:
                    issues.append(f"root crontab 新增任务: {line}")
            for line in baseline:
                if line not in current:
                    issues.append(f"root crontab 任务被移除: {line}")
            self._baseline[key] = current
        # /etc/cron.* 下脚本新增
        cron_dirs = ("/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
                    "/etc/cron.weekly", "/etc/cron.monthly")
        for directory in cron_dirs:
            try:
                names = sorted(os.listdir(directory))
            except OSError:
                continue
            key = f"crondir:{directory}"
            baseline = set(self._baseline.get(key, []))
            if not baseline:
                self._baseline[key] = names
            else:
                for name in names:
                    if name not in baseline:
                        issues.append(f"{directory} 新增计划任务脚本: {name}")
                self._baseline[key] = names
        return issues

    def scan_systemd_timers(self) -> List[str]:
        issues: List[str] = []
        for directory in ("/etc/systemd/system",):
            try:
                names = sorted(os.listdir(directory))
            except OSError:
                continue
            timers = [n for n in names if n.endswith(".timer") or n.endswith(".service")]
            key = "systemd:files"
            baseline = set(self._baseline.get(key, []))
            if not baseline:
                self._baseline[key] = timers
            else:
                for name in timers:
                    if name not in baseline:
                        issues.append(f"新增 systemd 单元: {name}")
                self._baseline[key] = timers
        return issues

    def scan_processes(self) -> List[str]:
        issues: List[str] = []
        text = self._run(["ps", "-eo", "pid,comm,args", "--no-headers"], timeout=10)
        if text is None:
            return issues
        lower = text.lower()
        for signature in self.PROCESS_SIGNATURES:
            if signature in lower:
                # 精确到具体行，减少误报
                for line in text.splitlines():
                    if signature in line.lower():
                        issues.append(f"可疑进程特征 '{signature}': {line.strip()[:160]}")
                        break
        return issues

    def scan_suspicious_binaries(self) -> List[str]:
        issues: List[str] = []
        for directory in ("/tmp", "/var/tmp", "/dev/shm"):
            try:
                names = sorted(os.listdir(directory))
            except OSError:
                continue
            executables = []
            for name in names:
                full = os.path.join(directory, name)
                if os.path.isfile(full) and os.access(full, os.X_OK):
                    executables.append(name)
            key = f"executables:{directory}"
            baseline = set(self._baseline.get(key, []))
            if not baseline:
                self._baseline[key] = executables
            else:
                for name in executables:
                    if name not in baseline:
                        issues.append(f"{directory} 新增可执行文件: {name}")
                self._baseline[key] = executables
        return issues

    def scan_file_integrity(self) -> List[str]:
        issues: List[str] = []
        for path in self.KEY_FILES:
            try:
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue  # 文件不存在（如 ssd_config.d 子文件）不告警
            digest = hashlib.sha256(data).hexdigest()
            key = f"file:{path}"
            baseline = self._baseline.get(key, "")
            if not baseline:
                self._baseline[key] = digest
            elif baseline != digest:
                issues.append(f"关键文件被修改: {path}")
                self._baseline[key] = digest
        return issues

    def scan_outbound(self) -> List[str]:
        issues: List[str] = []
        text = self._run(["ss", "-tunp"], timeout=10)
        if text is None:
            text = self._run(["netstat", "-tunp"], timeout=10)
        if text is None:
            return issues
        ports_seen: Set[int] = set()
        for line in text.splitlines():
            # 匹配行内所有端口（本地端口与对端端口都要看，只搜第一个会漏掉对端可疑端口）
            for match in re.finditer(r":(\d{1,5})\b", line):
                try:
                    port = int(match.group(1))
                except ValueError:
                    continue
                if port in self.SUSPICIOUS_PORTS or port in self.MINER_PORTS:
                    ports_seen.add(port)
        key = "outbound_ports"
        baseline = set(self._baseline.get(key, []))
        if not baseline:
            self._baseline[key] = sorted(ports_seen)
        else:
            new_ports = ports_seen - baseline
            if new_ports:
                issues.append(f"检测到可疑外连端口: {', '.join(str(p) for p in sorted(new_ports))}")
                self._baseline[key] = sorted(ports_seen | new_ports)
        return issues

    # ---------- 汇总与状态 ----------

    def scan_all(self) -> List[str]:
        """运行全部启用维度的检测，返回新增异常列表。"""
        issues: List[str] = []
        if self.enable_accounts:
            issues += self.scan_accounts()
        if self.enable_keys:
            issues += self.scan_authorized_keys()
        if self.enable_cron:
            issues += self.scan_cron()
        if self.enable_timers:
            issues += self.scan_systemd_timers()
        if self.enable_process:
            issues += self.scan_processes()
        if self.enable_binaries:
            issues += self.scan_suspicious_binaries()
        if self.enable_files:
            issues += self.scan_file_integrity()
        if self.enable_outbound:
            issues += self.scan_outbound()
        self._persist()
        return issues

    def _persist(self) -> None:
        self.state["baseline"] = self._baseline
        self.state["last_alert"] = self._last_alert
        try:
            atomic_write_json(self.state_file, self.state)
        except OSError as exc:
            self.logger.error(f"写入受攻破检测状态失败: {exc}")

    def should_alert(self, issue_key: str, cooldown: int = 3600) -> bool:
        previous = float(self._last_alert.get(issue_key, 0))
        if time.time() - previous >= cooldown:
            self._last_alert[issue_key] = time.time()
            return True
        return False

    def reset_baseline(self) -> None:
        """重新建立全部基线（用于安装后确认当前状态为「干净」时）。"""
        self._baseline = {}
        self.scan_all()
        self.logger.info("受攻破检测基线已重建")

    def health_report(self) -> Dict[str, Any]:
        """供汇总邮件展示的主机健康快照。"""
        accounts = self._baseline.get("uid0_users", [])
        keys = sum(1 for v in self._baseline.get("authorized_keys", {}).values() if v)
        cron_lines = len(self._baseline.get("crontab", []))
        files_checked = sum(1 for k in self._baseline if k.startswith("file:"))
        return {
            "uid0": accounts,
            "key_files": keys,
            "cron_lines": cron_lines,
            "files_checked": files_checked,
            "last_scan": iso(utc_now()),
        }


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
                 notifier: Optional[Notifier] = None,
                 scanner: Optional[CompromiseScanner] = None) -> None:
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
        # v9：最近成功登录出口记录（封禁自锁保险）
        self.last_success = LastSuccessTracker(
            os.path.join(os.path.dirname(self.config.state_file) or ".", "last_success.json"),
            self.logger,
        )
        # v9：主机受攻破/恶意程序检测
        self.scanner = scanner or CompromiseScanner(self.config, self.logger)
        self.bans: Dict[str, dict] = load_json(self.config.ban_db, {})
        # 违规计数独立持久化：解封后仍保留，用于递增封禁时长
        self.strikes_file = os.path.join(
            os.path.dirname(self.config.ban_db) or ".", "v8_strikes.json")
        self.strikes: Dict[str, int] = load_json(self.strikes_file, {})
        self.attempts: Dict[str, Deque[datetime]] = defaultdict(deque)
        self.events: Dict[str, datetime] = {}
        self._running = False
        self._last_scan_ts = 0.0  # v9：受攻破扫描时间戳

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
        # v9 自锁保险：可信清单、已封禁、最近 7 天成功登录过的出口一律豁免封禁。
        # 即使忘记配白名单，代理/VPN 动态出口也不会把自己封死在服务器外。
        if (self.trusted.is_trusted(event.ip)
                or event.ip in self.bans
                or self.last_success.recently_logged_in(event.ip)):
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
        # v9：把最近成功登录记录下来作为封禁豁免依据（代理出口自动免除误封）
        self.last_success.note_login(event.ip, event.user, event.method)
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
        self.run_compromise_scan()  # v9：周期受攻破/恶意程序检测
        return len(events)

    def run_compromise_scan(self) -> int:
        """周期性运行受攻破检测；发现新增异动立即发独立告警邮件。

        只告警不自动处置，绝不误封、不改配置、不杀进程——把决策留给运维。
        """
        now = time.time()
        previous = float(getattr(self, "_last_scan_ts", 0))
        if previous and now - previous < self.config.scan_interval:
            return 0
        self._last_scan_ts = now
        issues = self.scanner.scan_all()
        if not issues:
            return 0
        # 仅对 1 小时内未告警过的异常再次告警，避免反复轰炸
        fresh = [issue for issue in issues
                 if self.scanner.should_alert(f"issue:{issue}", cooldown=3600)]
        if not fresh:
            return len(issues)
        location_hint = ""
        self.logger.warning(f"受攻破扫描发现异常: {'; '.join(fresh)}")
        self.notifier.notify(
            "⚠️ 主机受攻破/恶意程序检测异常",
            {
                "发现时间": iso(utc_now()),
                "异常项": "\n".join(f"• {item}" for item in fresh),
                "处置指引": "请立即查看应急手册 EMERGENCY_RESPONSE.md；"
                            "隔离网络→保全证据→确认是否本人操作→清除→加固→复核。",
                "自动动作": "本工具只告警，未自动封禁/杀进程/改配置，系统按原状态继续运行。",
            })
        return len(fresh)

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
                             ) -> Tuple[Dict[str, int], Dict[str, int], Dict[str, str],
                                        List[int], Dict[str, Any]]:
        """从认证日志尾部统计失败/成功来源与最近 24 小时分布，不依赖 lastb。

        v8.4 修复：原实现按「小时号」聚合却忽略日期，跨天的同一小时会被叠加，
        且标题写「24 小时」但实际统计范围是日志尾部字节数。改为真实 24h 滑窗。
        """
        failed: Dict[str, int] = defaultdict(int)
        accepted: Dict[str, int] = defaultdict(int)
        fingerprints: Dict[str, str] = {}
        hourly = [0] * 24
        last_seen: Dict[str, datetime] = {}
        timed_out = 0
        window_start = datetime.now() - timedelta(hours=24)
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
                events = self.parse_events([line])
                if not events:
                    continue
                stamp = self._event_time(line)
                inside = stamp is not None and stamp >= window_start
                for event in events:
                    if event.kind == "failed":
                        failed[event.ip] += 1
                        if inside:
                            hourly[stamp.hour] += 1
                        elif stamp is not None:
                            timed_out += 1
                    elif event.kind == "accepted":
                        accepted[event.ip] += 1
                        fingerprints[event.ip] = event.fingerprint or ""
                        if stamp is not None:
                            previous = last_seen.get(event.ip)
                            if previous is None or stamp > previous:
                                last_seen[event.ip] = stamp
        meta: Dict[str, Any] = {
            "window_start": window_start.strftime("%m-%d %H:%M"),
            "timed_out": timed_out,
            "last_seen": {ip: value.strftime("%m-%d %H:%M") for ip, value in last_seen.items()},
        }
        return dict(failed), dict(accepted), fingerprints, hourly, meta

    @staticmethod
    def _event_time(line: str) -> Optional[datetime]:
        """解析日志行时间戳；syslog 格式无年份，按当前年份推断并处理跨年。"""
        try:
            return datetime.fromisoformat(line[:19])
        except (ValueError, TypeError):
            pass
        try:
            parsed = datetime.strptime(line[:15], "%b %d %H:%M:%S")
        except (ValueError, TypeError):
            return None
        now = datetime.now()
        candidate = parsed.replace(year=now.year)
        if candidate > now + timedelta(days=1):
            candidate = candidate.replace(year=now.year - 1)
        return candidate

    def build_digest_html(self) -> str:
        """响应式、表格布局、内联 CSS 的汇总邮件（兼容 Gmail/Outlook/Apple Mail）。"""
        failed, accepted, fingerprints, hourly, meta = self.collect_digest_stats()
        last_seen = meta.get("last_seen", {})
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        top_failed = sorted(failed.items(), key=lambda kv: kv[1], reverse=True)[:10]
        top_accepted = sorted(accepted.items(), key=lambda kv: kv[1], reverse=True)[:10]
        # 发信前补齐归属地：多源回退 + 限速内自动排队（离线时最多等 min_interval）
        for addr in {a for a, _ in top_failed} | {a for a, _ in top_accepted}:
            self.geo.get(addr, allow_wait=True)
        geo_cache = load_json(self.config.geo_cache, {})
        peak = max(hourly) or 1
        BAR_HEIGHT = 64

        def location(ip: str, limit: int = 0) -> str:
            item = geo_cache.get(ip) or {}
            if item.get("failed"):
                return "—"
            # 幂等中文化：无论缓存来自哪个版本，国家/城市统一过映射表
            country = GeoLocationService._zh_country(item.get("country", ""))
            city = GeoLocationService._zh_city(item.get("city", ""))
            parts = [country, city]
            text = " ".join(part for part in parts if part and part != "-")
            if not text:
                return "—"
            if limit and len(text) > limit:
                return text[: limit - 1] + "…"
            return text

        def esc(value: Any) -> str:
            return html.escape(str(value))

        # 24 小时柱状趋势：空白行在上、色块在下，确保柱体贴底对齐。
        # 0 值画 2px 灰色基线，避免整列空白被误读为「数据缺失」。
        trend_cells = []
        for hour, count in enumerate(hourly):
            bar = max(2, int(BAR_HEIGHT * count / peak)) if count else 2
            blank = BAR_HEIGHT - bar
            label_color = "#5f6b7a" if count else "#c3cad2"
            trend_cells.append(
                f"<td width='4.16%' align='center' style='padding:0 1px;'>"
                f"<table role='presentation' width='100%' cellspacing='0' cellpadding='0' border='0'>"
                f"<tr><td height='{blank}' style='font-size:0;line-height:0;'>&nbsp;</td></tr>"
                f"<tr><td height='{bar}' bgcolor='{'#0984e3' if count else '#dfe6e9'}' "
                f"style='font-size:0;line-height:0;'>&nbsp;</td></tr>"
                f"</table><div style='font-size:9px;color:{label_color};padding-top:3px;'>{hour:02d}</div></td>"
            )
        trend_cells = "".join(trend_cells)
        peak_label = (
            f"峰值 {peak} 次/小时 · 窗口 {esc(meta.get('window_start', '-'))} 至今"
            + (f" · 另有 {meta.get('timed_out', 0)} 次早于窗口的失败未计入趋势" if meta.get("timed_out") else "")
        )
        rows = "".join(
            f"<tr><td style='padding:9px 8px;border-bottom:1px solid #eee;font-family:Consolas,monospace;font-size:12px;'>{esc(ip)}</td>"
            f"<td style='padding:9px 8px;border-bottom:1px solid #eee;text-align:center;color:#d63031;font-weight:700;'>{count}</td>"
            f"<td style='padding:9px 8px;border-bottom:1px solid #eee;font-size:12px;'>{esc(location(ip, 28))}</td>"
            f"<td style='padding:9px 8px;border-bottom:1px solid #eee;font-size:12px;'>"
            f"<span style='background:{'#ffeaa7' if ip not in self.bans else '#ff7675'};padding:2px 7px;border-radius:9px;'>"
            f"{'已封禁' if ip in self.bans else '监控中'}</span></td></tr>"
            for ip, count in top_failed
        ) or "<tr><td colspan='4' style='padding:16px;color:#999;text-align:center;'>窗口内无攻击记录</td></tr>"

        def ban_remain(data: dict) -> str:
            if data.get("manual"):
                return "手动封禁（不自动解封）"
            expire = parse_time(str(data.get("expire_at", "")))
            if expire is None:
                return "永久"
            left = int((expire - utc_now()).total_seconds())
            if left <= 0:
                return "即将解除"
            if left < 3600:
                return f"{left // 60} 分钟后自动解除"
            return f"{left // 3600} 小时 {(left % 3600) // 60} 分后自动解除"

        # 封禁清单改为整行三列，避免 50% 宽度挤压换行
        ban_rows = "".join(
            f"<tr><td style='padding:8px 8px;border-bottom:1px solid #f1f2f6;font-family:Consolas,monospace;font-size:12px;'>{esc(ip)}</td>"
            f"<td style='padding:8px 8px;border-bottom:1px solid #f1f2f6;font-size:12px;color:#c0392b;'>{esc(ban_remain(data))}</td>"
            f"<td style='padding:8px 8px;border-bottom:1px solid #f1f2f6;font-size:12px;color:#666;'>"
            f"第 {data.get('strikes', 1)} 次 · {esc(location(ip, 24))}</td>"
            f"<td style='padding:8px 8px;border-bottom:1px solid #f1f2f6;font-size:12px;color:#888;'>{esc(data.get('reason', '-'))}</td></tr>"
            for ip, data in list(self.bans.items())[:10]
        ) or "<tr><td colspan='4' style='padding:12px;color:#999;'>暂无封禁记录</td></tr>"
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
        password_attempts = sum(count for ip, count in accepted.items()
                                if not fingerprints.get(ip))
        accepted_rows = "".join(
            f"<tr><td style='padding:8px 0;border-bottom:1px solid #f1f2f6;font-family:Consolas,monospace;font-size:12px;'>{esc(ip)}</td>"
            f"<td style='padding:8px 0;border-bottom:1px solid #f1f2f6;font-size:12px;color:#666;'>{count} 次"
            f"<br><span style='color:#888;font-size:11px;'>{esc(location(ip, 18))}</span>"
            f"<br><span style='color:#aaa;font-size:11px;'>最近 {esc(last_seen.get(ip, '-'))}</span></td>"
            f"<td style='padding:8px 0;border-bottom:1px solid #f1f2f6;text-align:right;'>{auth_badge(ip)}</td></tr>"
            for ip, count in top_accepted
        ) or "<tr><td colspan='3' style='padding:12px;color:#999;'>窗口内无成功登录</td></tr>"
        # v9：主机健康快照区块（受攻破检测基线信息）
        health = self.scanner.health_report()
        health_users = "、".join(health.get("uid0", []) or ["-"])
        v9_health_block = (
            "<tr><td style='padding:16px 30px 6px;'>"
            "<div class='text' style='font-size:16px;font-weight:bold;color:#2d3436;'>主机健康（受攻破检测）</div>"
            "<div class='muted' style='font-size:11px;color:#8a94a0;padding-top:3px;'>"
            "基线比对 + 特征扫描，仅告警不自动处置 · 最近扫描 "
            f"{esc(health.get('last_scan', '-'))}</div>"
            "<table role='presentation' width='100%' cellspacing='0' cellpadding='0' border='0' "
            "style='margin-top:10px;border-collapse:collapse;'>"
            "<tr bgcolor='#f1f2f6' style='color:#5f6b7a;font-size:11px;'>"
            "<th align='left' style='padding:8px;'>监控项</th><th align='left' style='padding:8px;'>状态</th></tr>"
            f"<tr><td style='padding:8px;border-bottom:1px solid #eee;font-size:12px;'>UID 0 特权账号</td>"
            f"<td style='padding:8px;border-bottom:1px solid #eee;font-size:12px;color:#2d3436;'>{esc(health_users)}</td></tr>"
            f"<tr><td style='padding:8px;border-bottom:1px solid #eee;font-size:12px;'>authorized_keys（含哈希基线）</td>"
            f"<td style='padding:8px;border-bottom:1px solid #eee;font-size:12px;color:#0984e3;'>{health.get('key_files', 0)} 个已基线</td></tr>"
            f"<tr><td style='padding:8px;border-bottom:1px solid #eee;font-size:12px;'>root crontab 任务行</td>"
            f"<td style='padding:8px;border-bottom:1px solid #eee;font-size:12px;'>{health.get('cron_lines', 0)} 行</td></tr>"
            f"<tr><td style='padding:8px;border-bottom:1px solid #eee;font-size:12px;'>关键文件完整性基线</td>"
            f"<td style='padding:8px;border-bottom:1px solid #eee;font-size:12px;'>{health.get('files_checked', 0)} 个文件</td></tr>"
            "</table>"
            "<div class='muted' style='font-size:11px;color:#8a94a0;padding-top:6px;'>"
            "异常时立即邮件告警；可疑进程特征/高危外连/新增系统用户均在检测范围内。"
            "</div></td></tr>"
        ) if self.config.email_enabled else ""
        # 用户明确保留密码登录（运维需要），因此不做「关闭密码认证」的建议，
        # 改为在保留密码登录前提下真正可执行的补偿措施。
        hardening_block = (
            "<tr><td style='padding:4px 30px 16px;'>"
            "<table role='presentation' width='100%' cellspacing='0' cellpadding='0' border='0' bgcolor='#fff4e5' "
            "style='background-color:#fff4e5;border-left:4px solid #e17055;'>"
            "<tr><td style='padding:14px 16px;font-size:12px;color:#7a4b00;'>"
            "<b>密码登录已保留（按运维需要）</b><br>"
            f"最近 24 小时窗口内 {len(password_logins)} 个来源、共 {password_attempts} 次通过密码成功登录。"
            "在保留密码登录的前提下，请确保以下几点，否则爆破防护形同虚设：<br>"
            "1. root 密码为高强度随机串，且从未出现在聊天记录、工单、文档中；<br>"
            "2. 安全组/防火墙仅放行必要来源，SSH 端口不要对 0.0.0.0/0 全开；<br>"
            f"3. 保持封禁阈值 {self.config.ban_threshold} 次/{self.config.window_seconds} 秒，"
            "ClawArmor 与 fail2ban 双保险同时生效；<br>"
            "4. 定期执行 <code>clawarmor list</code> 复核封禁，异常登录用 <code>clawarmor trust-key</code> 区分。"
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
ClawArmor 安全汇总 · 24h 内 {esc(sum(hourly))} 次失败尝试 · {esc(len(self.bans))} 个封禁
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
      <div style="font-size:28px;font-weight:bold;color:#d63031;">{sum(hourly)}</div>
      <div class="muted" style="font-size:12px;color:#636e72;">24h 失败尝试</div></td>
    <td class="kpi" width="25%" align="center" style="padding:6px;">
      <div style="font-size:28px;font-weight:bold;color:#e17055;">{len(failed)}</div>
      <div class="muted" style="font-size:12px;color:#636e72;">攻击源（含历史）</div></td>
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
  <div class="muted" style="font-size:11px;color:#8a94a0;padding-top:3px;">{peak_label}</div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin-top:8px;">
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
  <div class="text" style="font-size:16px;font-weight:bold;color:#2d3436;">封禁清单</div>
  <div class="muted" style="font-size:11px;color:#8a94a0;padding-top:3px;">
    首次封禁 {self.config.ban_time // 3600} 小时，重复违规格按 2 倍递增，上限 {self.config.max_ban_time // 86400} 天，到期自动解除。
  </div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin-top:10px;border-collapse:collapse;">
  <tr bgcolor="#f1f2f6" style="color:#5f6b7a;font-size:11px;">
    <th align="left" style="padding:8px;">IP</th><th align="left" style="padding:8px;">解除时间</th>
    <th align="left" style="padding:8px;">违规与归属地</th><th align="left" style="padding:8px;">原因</th></tr>
  {ban_rows}</table>
</td></tr>
<tr><td style="padding:16px 30px 6px;">
  <div class="text" style="font-size:16px;font-weight:bold;color:#2d3436;">成功登录来源</div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin-top:10px;border-collapse:collapse;">
  {accepted_rows}</table>
</td></tr>
{v9_health_block}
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
        font-size:11px;color:#a4b0be;">ClawArmor v{__version__} 自动生成 · 请勿直接回复<br>
        统计口径：{', '.join(esc(p) for p in self.config.auth_logs)} 尾部最多 2MB；趋势图仅统计最近 24 小时</td></tr>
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
        print(f"最近成功登录出口(自锁保险): {len(self.last_success.records)}")
        print(f"受攻破检测: 启用，间隔 {self.config.scan_interval}s，"
              f"基线项 {len(self.scanner._baseline or {})}")
        print(f"干跑模式: {self.config.dry_run}")
        print(f"邮件通知: {self.config.email_enabled}")


def build_parser() -> Any:
    import argparse
    parser = argparse.ArgumentParser(description=f"ClawArmor v{__version__}")
    parser.add_argument("command", choices=[
        "monitor", "once", "list", "ban", "unban", "trust", "trust-key", "key-init",
        "diagnose", "digest", "init-offset", "reset-offset", "expire",
        "scan", "scan-reset"])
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
    elif command == "scan":
        issues = armor.scanner.scan_all()
        print(f"受攻破检测完成，发现 {len(issues)} 项异常:")
        for issue in issues:
            print(f"  - {issue}")
        if armor.config.email_enabled and issues:
            armor.run_compromise_scan()
    elif command == "scan-reset":
        armor.scanner.reset_baseline()
        print("受攻破检测基线已重置为当前状态（请确认系统当前是干净的）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
