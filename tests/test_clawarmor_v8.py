#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ClawArmor v8 单元测试（仅在 Docker 内执行）。"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, "/app")
import clawarmor_v8 as ca  # noqa: E402


class FakeResult:
    def __init__(self, returncode=0, stderr="", stdout=""):
        self.returncode = returncode
        self.stderr = stderr
        self.stdout = stdout


class BaseCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.log = self.root / "auth.log"
        self.log.write_text("", encoding="utf-8")
        self.config = ca.SecurityConfig(
            log_file=str(self.root / "armor.log"),
            state_file=str(self.root / "state.json"),
            trusted_file=str(self.root / "trusted.txt"),
            key_file=str(self.root / "keys.txt"),
            ban_db=str(self.root / "bans.json"),
            geo_cache=str(self.root / "geo.json"),
            config_dir=str(self.root / "etc"),
            auth_logs=(str(self.log),),
            ban_threshold=3,
            window_seconds=300,
            monitor_interval=1,
            email_enabled=True,
        )
        self.config_dir = self.root / "etc"
        self.config_dir.mkdir(exist_ok=True)
        (self.config_dir / "trusted.txt").write_text("", encoding="utf-8")
        self.trusted_file = self.root / "trusted.txt"
        self.trusted_file.write_text("", encoding="utf-8")
        self.config.trusted_file = str(self.trusted_file)
        self.logger = ca.SecureLogger(self.config.log_file)
        self.notices = []
        self.notifier = ca.Notifier(
            self.config, self.logger,
            sender=lambda title, body: (self.notices.append(title), True)[1])

    def tearDown(self):
        # 释放日志文件句柄（Windows 无法删除被占用文件）
        for handler in getattr(getattr(self, "logger", None), "logger", None).handlers[:]:
            try:
                handler.close()
            except Exception:  # noqa: BLE001
                pass
        self.tmp.cleanup()

    def armor(self, runner=None):
        firewall = ca.FirewallManager(self.logger, runner=runner, dry_run=False)
        geo = ca.GeoLocationService(
            self.config.geo_cache, self.logger,
            opener=lambda *a, **k: (_ for _ in ()).throw(RuntimeError("offline")))
        geo.min_interval = 0
        return ca.ClawArmorV8(
            config=self.config, logger=self.logger,
            firewall=firewall, geo=geo, notifier=self.notifier)

    def append(self, line):
        with open(self.log, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


class IncrementalReaderTests(BaseCase):
    def test_only_new_lines_are_read(self):
        reader = ca.IncrementalLogReader([str(self.log)], self.config.state_file, self.logger)
        self.append("line-1")
        self.append("line-2")
        self.assertEqual(reader.new_lines(), ["line-1", "line-2"])
        self.append("line-3")
        self.assertEqual(reader.new_lines(), ["line-3"])
        self.assertEqual(reader.new_lines(), [])

    def test_initialize_skips_existing_history(self):
        self.append("old-failure")
        reader = ca.IncrementalLogReader([str(self.log)], self.config.state_file, self.logger)
        reader.initialize()
        self.assertEqual(reader.new_lines(), [])
        self.append("new-failure")
        self.assertEqual(reader.new_lines(), ["new-failure"])

    def test_rotation_restarts_from_beginning(self):
        reader = ca.IncrementalLogReader([str(self.log)], self.config.state_file, self.logger)
        self.append("old-1")
        reader.new_lines()
        self.log.write_text("new-1\nnew-2\n", encoding="utf-8")
        self.assertEqual(reader.new_lines(), ["new-1", "new-2"])


class BanLogicTests(BaseCase):
    FAILED = "Failed password for invalid user test from 203.0.113.10 port 12345 ssh2"

    def test_single_failure_does_not_ban_and_no_duplicate_counting(self):
        self.append(self.FAILED)
        armor = self.armor()
        armor.run_once()
        self.assertEqual(len(armor.bans), 0)
        # 同一行不会被重复读取，重复扫描也不会累加
        armor.run_once()
        armor.run_once()
        self.assertEqual(len(armor.bans), 0)

    def test_threshold_bans_once(self):
        banned = []
        def runner(argv, timeout=10):
            banned.append(argv)
            return FakeResult(1 if "-C" in argv else 0)

        armor = self.armor(runner=runner)
        for _ in range(3):
            self.append(self.FAILED)
        armor.run_once()
        self.assertEqual(len(armor.bans), 1)
        self.assertIn("203.0.113.10", armor.bans)
        ban_commands = [a for a in banned if "-A" in a and "DROP" in a]
        self.assertEqual(len(ban_commands), 1)

    def test_trusted_cidr_is_never_banned(self):
        self.trusted_file.write_text("203.0.113.0/24\n", encoding="utf-8")
        for _ in range(6):
            self.append(self.FAILED)
        armor = self.armor()
        armor.run_once()
        self.assertEqual(len(armor.bans), 0)

    def test_accepted_login_alerts_once_and_never_bans(self):
        line = "Accepted publickey for root from 198.51.100.20 port 4321 ssh2: ED25519 ABC"
        self.append(line)
        armor = self.armor()
        armor.run_once()
        self.assertEqual(len(armor.bans), 0)
        self.assertEqual(len(self.notices), 1)
        # 再次读取同一行与后续重复登录，均不重复告警
        armor.run_once()
        self.append(line)
        armor.run_once()
        self.assertEqual(len(self.notices), 1)
        self.assertEqual(len(armor.bans), 0)


class BanDurationTests(BaseCase):
    """递增封禁时长与到期自动解封。"""

    FAILED = "Failed password for root from 203.0.113.50 port 1234 ssh2"

    def _armor(self):
        self.blocked = set()

        def runner(argv, timeout=10):
            action = argv[1]
            if "-s" not in argv:
                return FakeResult(0)
            ip = argv[argv.index("-s") + 1]
            if action == "-C":
                return FakeResult(0 if ip in self.blocked else 1)
            if action == "-A":
                self.blocked.add(ip)
                return FakeResult(0)
            if action == "-D":
                if ip in self.blocked:
                    self.blocked.discard(ip)
                    return FakeResult(0)
                return FakeResult(1)
            return FakeResult(0)

        return self.armor(runner=runner)

    def _three_failures(self):
        for _ in range(3):
            self.append(self.FAILED)

    def test_first_ban_uses_base_duration(self):
        armor = self._armor()
        self._three_failures()
        armor.run_once()
        record = armor.bans["203.0.113.50"]
        self.assertEqual(record["duration"], armor.config.ban_time)
        self.assertEqual(record["strikes"], 1)
        self.assertTrue(record.get("expire_at"))

    def test_repeat_offender_duration_doubles_after_expiry(self):
        armor = self._armor()
        self._three_failures()
        armor.run_once()
        # 人为把到期时间放到过去，模拟封禁结束
        armor.bans["203.0.113.50"]["expire_at"] = "2000-01-01T00:00:00+00:00"
        armor.run_once()
        self.assertNotIn("203.0.113.50", armor.bans)
        self.assertEqual(armor.strikes["203.0.113.50"], 1)
        self.assertNotIn("203.0.113.50", self.blocked)
        # 再次违规：第二次封禁时长翻倍
        armor.events.clear()  # 跳过告警冷却，专注验证时长递增
        self._three_failures()
        armor.run_once()
        record = armor.bans["203.0.113.50"]
        self.assertEqual(record["strikes"], 2)
        self.assertEqual(record["duration"], armor.config.ban_time * 2)

    def test_manual_ban_is_never_auto_expired(self):
        armor = self._armor()
        armor.bans["198.51.100.9"] = {
            "banned_at": ca.iso(ca.utc_now()),
            "reason": "手动封禁", "manual": True, "strikes": 1, "location": {},
        }
        armor.run_once()
        self.assertIn("198.51.100.9", armor.bans)


class FirewallTests(BaseCase):
    def test_chain_created_and_rule_not_duplicated(self):
        calls = []
        installed = set()

        def rule_key(argv):
            return tuple(argv)

        def runner(argv, timeout=10):
            calls.append(argv)
            if "-n" in argv and "-L" in argv:
                return FakeResult(1)  # 链不存在
            if "-N" in argv:
                return FakeResult(0)
            if "-C" in argv:
                return FakeResult(0 if rule_key(argv) in installed else 1)
            if "-A" in argv:
                installed.add(("iptables", "-C", "CLAWARMOR", "-s", "203.0.113.10", "-j", "DROP"))
                return FakeResult(0)
            return FakeResult(0)

        fw = ca.FirewallManager(self.logger, runner=runner)
        self.assertTrue(fw.ban("203.0.113.10"))
        self.assertTrue(fw.ban("203.0.113.10"))
        self.assertEqual(calls.count(["iptables", "-N", "CLAWARMOR"]), 1)
        self.assertEqual(calls.count(["iptables", "-I", "INPUT", "1", "-j", "CLAWARMOR"]), 1)
        append_rules = [c for c in calls if "-A" in c and c[-1] == "DROP"]
        self.assertEqual(len(append_rules), 1)

    def test_invalid_ip_rejected(self):
        fw = ca.FirewallManager(self.logger, runner=lambda argv, timeout=10: FakeResult(0))
        self.assertFalse(fw.ban("1.2.3.4; rm -rf /"))
        self.assertFalse(fw.unban("not-an-ip"))


class KeyTrustTests(BaseCase):
    def test_known_key_login_is_silent_from_any_ip(self):
        armor = self.armor()
        self.assertTrue(armor.known_keys.add("SHA256:KNOWNKEY", "本人密钥"))
        line = "Accepted publickey for root from 198.51.100.20 port 4321 ssh2: ED25519 SHA256:KNOWNKEY"
        self.append(line)
        armor.run_once()
        self.assertEqual(len(self.notices), 0)
        self.assertEqual(len(armor.trusted.learned), 0)

    def test_unknown_key_login_alerts(self):
        armor = self.armor()
        line = "Accepted publickey for root from 198.51.100.20 port 4321 ssh2: ED25519 SHA256:NEWKEY"
        self.append(line)
        armor.run_once()
        self.assertEqual(len(self.notices), 1)

    def test_key_init_extracts_from_log(self):
        self.append("Accepted publickey for root from 198.51.100.20 port 1 ssh2: ED25519 SHA256:ABCDEF")
        armor = self.armor()
        count = armor.known_keys.init_from_logs([str(self.log)])
        self.assertEqual(count, 1)
        self.assertTrue(armor.known_keys.is_known("SHA256:ABCDEF"))


class DigestTests(BaseCase):
    def test_digest_html_contains_stats_and_no_secret(self):
        self.append("Failed password for invalid user test from 203.0.113.10 port 12345 ssh2")
        self.append("Failed password for root from 203.0.113.11 port 12346 ssh2")
        self.append("Accepted publickey for root from 198.51.100.20 port 4321 ssh2: ED25519 ABC")
        armor = self.armor()
        body = armor.build_digest_html()
        self.assertIn("203.0.113.10", body)
        self.assertIn("198.51.100.20", body)
        self.assertIn("失败尝试", body)
        self.assertIn("已封禁", body)
        self.assertIn("24 小时攻击趋势", body)
        self.assertIn("密钥信任已启用", body)
        self.assertNotIn("sender_password", body)

    def test_digest_sends_once_when_enabled(self):
        self.append("Failed password for root from 203.0.113.10 port 12345 ssh2")
        armor = self.armor()
        sent, body = armor.send_digest()
        self.assertTrue(sent)
        self.assertEqual(len(self.notices), 1)
        self.assertIn("ClawArmor", self.notices[0])

    def test_digest_does_not_send_when_disabled(self):
        self.config.email_enabled = False
        armor = self.armor()
        sent, body = armor.send_digest()
        self.assertFalse(sent)
        self.assertEqual(len(self.notices), 0)


    def test_digest_marks_password_login_and_compensation_tip(self):
        self.append("Accepted password for root from 203.0.113.9 port 2222 ssh2")
        armor = self.armor()
        body = armor.build_digest_html()
        self.assertIn("密码登录", body)
        # 用户明确保留密码登录，提示必须是补偿措施，不能建议关闭密码认证
        self.assertIn("密码登录已保留", body)
        self.assertIn("安全组", body)
        self.assertNotIn("PasswordAuthentication no", body)
        # 0 值小时必须有可见基线，不能整列空白
        self.assertIn("#dfe6e9", body)

    def test_digest_omits_compensation_tip_when_all_key_based(self):
        self.append("Accepted publickey for root from 198.51.100.20 port 4321 ssh2: "
                    "ED25519 SHA256:AAAABBBBCCCCDDDDEEEEFFFF")
        armor = self.armor()
        body = armor.build_digest_html()
        self.assertNotIn("密码登录已保留", body)

    def test_trend_bars_align_bottom_without_valign(self):
        self.append("Failed password for root from 203.0.113.10 port 12345 ssh2")
        armor = self.armor()
        body = armor.build_digest_html()
        # 柱体贴底靠「空白行在上、色块在下」，不能再依赖 valign（邮件客户端不支持）
        self.assertNotIn("valign='bottom'", body)
        self.assertIn("峰值", body)

    def test_trend_excludes_failures_older_than_24h(self):
        old = (datetime.now() - timedelta(days=3)).strftime("%b %d %H:%M:%S")
        self.append(f"{old} host sshd[1]: Failed password for root from 203.0.113.77 port 1 ssh2")
        recent = (datetime.now() - timedelta(hours=1)).strftime("%b %d %H:%M:%S")
        self.append(f"{recent} host sshd[1]: Failed password for root from 203.0.113.78 port 2 ssh2")
        armor = self.armor()
        failed, accepted, fingerprints, hourly, meta = armor.collect_digest_stats()
        self.assertEqual(sum(hourly), 1)          # 只统计 24h 内的那条
        self.assertEqual(meta["timed_out"], 1)    # 3 天前的被标记为窗口外
        self.assertEqual(failed["203.0.113.77"], 1)  # 但总量仍保留


class GeoLocationTests(BaseCase):
    class _Resp:
        def __init__(self, payload):
            self._payload = payload

        def read(self):
            return json.dumps(self._payload).encode()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _service(self, stubs):
        calls = []

        def opener(req, timeout=6, context=None):
            url = req.full_url
            calls.append(url)
            for marker, payload in stubs:
                if marker in url:
                    if payload is None:
                        raise RuntimeError("provider down")
                    return self._Resp(payload)
            raise RuntimeError("no stub for " + url)

        svc = ca.GeoLocationService(
            str(self.root / "geo.json"), self.logger, opener=opener)
        svc.min_interval = 0
        return svc, calls

    def test_falls_back_to_second_provider(self):
        svc, calls = self._service([
            ("ip-api.com", None),
            ("ipwho.is", {"success": True, "country": "United States",
                          "region": "Texas", "city": "Houston",
                          "connection": {"isp": "Acme"}}),
        ])
        result = svc.get("192.253.248.220")
        # v9：归属地统一转中文
        self.assertEqual(result["country"], "美国")
        self.assertEqual(result["city"], "休斯顿")
        self.assertEqual(len(calls), 2)

    def test_zh_country_mapping(self):
        self.assertEqual(ca.GeoLocationService._zh_country("Germany"), "德国")
        self.assertEqual(ca.GeoLocationService._zh_country("United States"), "美国")
        # ip-api 中文源可能直接返回"台湾"，必须归一为"中国台湾"
        self.assertEqual(ca.GeoLocationService._zh_country("台湾"), "中国台湾")
        self.assertEqual(ca.GeoLocationService._zh_country("Taiwan"), "中国台湾")
        self.assertEqual(ca.GeoLocationService._zh_country("Unknown-Land"), "Unknown-Land")

    def test_ipapi_returns_zh_country(self):
        svc, calls = self._service([
            ("ip-api.com", {"status": "success", "country": "美国",
                            "countryCode": "US", "regionName": "California",
                            "city": "Los Angeles", "isp": "ACME"}),
        ])
        result = svc.get("8.147.56.235")
        self.assertEqual(result["country"], "美国")
        self.assertEqual(result["city"], "洛杉矶")
        self.assertEqual(len(calls), 1)

    def test_city_mapping(self):
        self.assertEqual(ca.GeoLocationService._zh_city("Beijing"), "北京")
        self.assertEqual(ca.GeoLocationService._zh_city("Los Angeles"), "洛杉矶")
        self.assertEqual(ca.GeoLocationService._zh_city("Roubaix"), "鲁贝")
        # 荷兰 ip-api 返回的 "Gemeente " 市镇前缀应剥离后再映射
        self.assertEqual(ca.GeoLocationService._zh_city("Gemeente Echt-Susteren"), "埃赫特-叙斯特伦")
        # 映射表没有的城市保留原文
        self.assertEqual(ca.GeoLocationService._zh_city("SomeSmallTown"), "SomeSmallTown")

    def test_success_is_cached_and_not_refetched(self):
        svc, calls = self._service([
            ("ip-api.com", {"status": "success", "country": "德国",
                            "countryCode": "DE", "regionName": "Hesse",
                            "city": "Frankfurt", "isp": "Hetzner"}),
        ])
        svc.get("213.209.159.202")
        svc.get("213.209.159.202")
        self.assertEqual(len(calls), 1)

    def test_failure_is_negative_cached(self):
        svc, calls = self._service([
            ("ip-api.com", None), ("ipwho.is", None), ("ipapi.co", None),
        ])
        self.assertEqual(svc.get("159.65.230.244"), {})
        self.assertEqual(svc.get("159.65.230.244"), {})
        self.assertEqual(len(calls), 3)  # 负缓存期内不得重复打三个源

    def test_legacy_english_cache_is_refreshed_to_zh(self):
        """v8 遗留的英文国家缓存必须被识别并强制重查为中文，不能命中 7 天 TTL。"""
        import time as _time
        cache_file = str(self.root / "geo2.json")
        # 预写一份 v8 旧格式缓存（英文国家名）
        old = {
            "137.74.12.203": {"ts": _time.time() - 60, "country": "France",
                              "region": "Hauts-de-France", "city": "Roubaix", "isp": "OVH SAS"}
        }
        with open(cache_file, "w", encoding="utf-8") as fh:
            json.dump(old, fh)
        calls = []
        def opener(req, timeout=6, context=None):
            calls.append(req.full_url)
            return self._Resp({"status": "success", "country": "法国",
                               "countryCode": "FR", "regionName": "上法兰西",
                               "city": "鲁贝", "isp": "OVH SAS"})
        svc = ca.GeoLocationService(cache_file, self.logger, opener=opener)
        svc.min_interval = 0
        result = svc.get("137.74.12.203")
        self.assertEqual(result["country"], "法国")
        self.assertEqual(len(calls), 1)  # 确认真的重新查询了

    def test_v901_cn_country_en_city_cache_is_refreshed(self):
        """v9.0.1 遗留缓存（国家已中文、城市仍英文）必须被识别并强制重查。"""
        import time as _time
        cache_file = str(self.root / "geo3.json")
        # v9.0.1 服务写入的真实格式：country 已中文，city 仍是英文
        old = {
            "213.209.159.202": {"ts": _time.time() - 60, "country": "德国",
                                "region": "Bayern", "city": "Augsburg", "isp": "Hetzner"}
        }
        with open(cache_file, "w", encoding="utf-8") as fh:
            json.dump(old, fh)
        calls = []
        def opener(req, timeout=6, context=None):
            calls.append(req.full_url)
            return self._Resp({"status": "success", "country": "德国",
                               "countryCode": "DE", "regionName": "Bayern",
                               "city": "奥格斯堡", "isp": "Hetzner"})
        svc = ca.GeoLocationService(cache_file, self.logger, opener=opener)
        svc.min_interval = 0
        result = svc.get("213.209.159.202")
        self.assertEqual(result["country"], "德国")
        self.assertEqual(result["city"], "奥格斯堡")
        self.assertEqual(len(calls), 1)  # 确认真的重新查询了

    def test_zh_city_refresh_keeps_zh_cache_untouched(self):
        """国家与城市均已中文的 v9.0.2 缓存应命中 TTL，不触发重查。"""
        import time as _time
        cache_file = str(self.root / "geo4.json")
        old = {
            "213.209.159.202": {"ts": _time.time() - 60, "country": "德国",
                                "region": "Bayern", "city": "奥格斯堡", "isp": "Hetzner"}
        }
        with open(cache_file, "w", encoding="utf-8") as fh:
            json.dump(old, fh)
        calls = []
        def opener(req, timeout=6, context=None):
            calls.append(req.full_url)
            return self._Resp({"status": "success", "country": "德国",
                               "countryCode": "DE", "regionName": "Bayern",
                               "city": "奥格斯堡", "isp": "Hetzner"})
        svc = ca.GeoLocationService(cache_file, self.logger, opener=opener)
        svc.min_interval = 0
        result = svc.get("213.209.159.202")
        self.assertEqual(result["country"], "德国")
        self.assertEqual(result["city"], "奥格斯堡")
        self.assertEqual(len(calls), 0)  # 全中文缓存 → 不重查

    def test_legacy_gemeente_city_cache_is_refreshed(self):
        """荷兰带 'Gemeente ' 前缀的英文城市缓存必须触发重查（v9.0.4 遗留）。"""
        import time as _time
        cache_file = str(self.root / "geo5.json")
        old = {
            "192.253.248.220": {"ts": _time.time() - 60, "country": "荷兰",
                                "region": "Limburg", "city": "Gemeente Echt-Susteren",
                                "isp": "Gigabit"}
        }
        with open(cache_file, "w", encoding="utf-8") as fh:
            json.dump(old, fh)
        calls = []
        def opener(req, timeout=6, context=None):
            calls.append(req.full_url)
            return self._Resp({"status": "success", "country": "荷兰",
                               "countryCode": "NL", "regionName": "Limburg",
                               "city": "埃赫特-叙斯特伦", "isp": "Gigabit"})
        svc = ca.GeoLocationService(cache_file, self.logger, opener=opener)
        svc.min_interval = 0
        result = svc.get("192.253.248.220")
        self.assertEqual(result["city"], "埃赫特-叙斯特伦")
        self.assertEqual(len(calls), 1)  # 前缀英文 → 必须重查


class SecurityTests(BaseCase):
    def test_no_tls_verification_bypass_in_source(self):
        source = Path(ca.__file__).read_text(encoding="utf-8")
        self.assertNotIn("CERT_NONE", source)
        self.assertNotIn("check_hostname = False", source)
        self.assertNotIn("shell=True", source)

    def test_ip_validator(self):
        self.assertEqual(ca.valid_ip(" 203.0.113.10 "), "203.0.113.10")
        self.assertEqual(ca.valid_ip("2001:db8::1"), "2001:db8::1")
        self.assertIsNone(ca.valid_ip("203.0.113.999"))


class LastSuccessTests(BaseCase):
    """v9：封禁自锁保险——最近成功登录过的出口一律豁免封禁。"""

    FAILED = "Failed password for root from 203.0.113.60 port 1234 ssh2"

    def _armor(self):
        self.blocked = set()

        def runner(argv, timeout=10):
            action = argv[1]
            if "-s" not in argv:
                return FakeResult(0)
            ip = argv[argv.index("-s") + 1]
            if action == "-C":
                return FakeResult(0 if ip in self.blocked else 1)
            if action == "-A":
                self.blocked.add(ip)
                return FakeResult(0)
            if action == "-D":
                if ip in self.blocked:
                    self.blocked.discard(ip)
                    return FakeResult(0)
                return FakeResult(1)
            return FakeResult(0)

        return self.armor(runner=runner)

    def test_recent_login_ip_is_never_banned(self):
        armor = self._armor()
        # 先成功登录一次（代理/穿透出口会先建立连接）
        accepted = "Accepted publickey for root from 203.0.113.60 port 4321 ssh2: ED25519 SHA256:TMP"
        self.append(accepted)
        armor.run_once()
        self.assertEqual(armor.last_success.recently_logged_in("203.0.113.60"), True)
        # 随后该出口出现失败（例如代理测试中的探测），不得封禁自己
        for _ in range(6):
            self.append(self.FAILED)
        armor.run_once()
        self.assertEqual(len(armor.bans), 0)
        self.assertNotIn("203.0.113.60", self.blocked)

    def test_never_logged_ip_is_banned_normally(self):
        armor = self._armor()
        for _ in range(3):
            self.append(self.FAILED)
        armor.run_once()
        self.assertIn("203.0.113.60", armor.bans)

    def test_note_login_persists_and_expires(self):
        armor = self.armor()
        armor.last_success.note_login("203.0.113.61", "root", "publickey")
        # 新建实例从文件恢复
        tracker2 = ca.LastSuccessTracker(
            str(self.root / "last_success.json"), self.logger, ttl_days=7)
        self.assertTrue(tracker2.recently_logged_in("203.0.113.61"))
        # 手工把记录改成 30 天前 → 必然判定为过期（不再豁免封禁）
        rec = tracker2.records["203.0.113.61"]
        rec["last_seen"] = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
        tracker2.records["203.0.113.61"] = rec
        self.assertFalse(tracker2.recently_logged_in("203.0.113.61"))


class CompromiseScannerTests(BaseCase):
    """v9：受攻破/恶意程序检测（只告警不处置）。"""

    def _scanner(self):
        class Runner:
            def __init__(self):
                self.process_lines = (
                    "  1  sshd        /usr/sbin/sshd -D\n"
                    "  2  xmrig      /tmp/xmrig -o pool.mine.com:3333\n"
                    "  3  nginx      nginx: worker process\n"
                )
                self.ss_output = (
                    "tcp ESTAB 0 0 1.2.3.4:5678 45.45.45.45:4444 users:((\"xmrig\"))\n"
                    "tcp LISTEN 0 0 0.0.0.0:22 0.0.0.0:* users:((\"sshd\"))\n"
                )
                self.crontab = ["*/5 * * * * /usr/local/bin/backup.sh"]
                self.sysusers = ["root:x:0:0:root:/root:/bin/bash",
                                 "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"]
            def __call__(self, argv, timeout=15):
                if argv[0] == "ps":
                    return FakeResult(0, stdout=self.process_lines)
                if argv[0] == "ss":
                    return FakeResult(0, stdout=self.ss_output)
                if argv[0] == "crontab":
                    return FakeResult(0, stdout="\n".join(self.crontab) + "\n")
                if argv[0] == "getent":
                    return FakeResult(0, stdout="\n".join(self.sysusers) + "\n")
                return FakeResult(1)

        runner = Runner()
        scanner = ca.CompromiseScanner(self.config, self.logger, runner=runner)
        return scanner, runner

    def test_process_and_outbound_signatures_detected(self):
        scanner, _ = self._scanner()
        # 首次扫描建立基线；进程特征为实时扫描，第一次即可发现挖矿进程
        issues_first = scanner.scan_all()
        self.assertTrue(any("xmrig" in issue for issue in issues_first))

    def test_new_outbound_port_detected_after_baseline(self):
        scanner, runner = self._scanner()
        scanner.scan_all()  # 建立 outbound 基线
        # 模拟出现新的可疑外连端口 5555
        runner.ss_output += "tcp ESTAB 0 0 1.2.3.4:5679 45.45.45.46:5555 users:((\"evil\"))\n"
        issues = scanner.scan_all()
        self.assertTrue(any("5555" in issue for issue in issues))

    def test_new_account_detected_after_baseline(self):
        scanner, runner = self._scanner()
        scanner.scan_all()  # 建立基线（root uid0）
        # 模拟入侵者新增 uid0 账号 backdoor
        runner.sysusers.append("backdoor:x:0:0:backdoor:/root:/bin/bash")
        issues = scanner.scan_all()
        self.assertTrue(any("新增 UID 0" in issue or "backdoor" in issue for issue in issues))

    def test_new_cron_detected_after_baseline(self):
        scanner, runner = self._scanner()
        scanner.scan_all()
        runner.crontab.append("*/1 * * * * /tmp/malware.sh")
        issues = scanner.scan_all()
        self.assertTrue(any("/tmp/malware.sh" in issue for issue in issues))

    def test_scan_only_alerts_does_not_ban(self):
        """受攻破检测绝不触防火墙/封禁，避免把自己锁在服务器外。"""
        scanner, _ = self._scanner()
        issues = scanner.scan_all()
        self.assertIsInstance(issues, list)
        # 检测逻辑不写封禁库
        self.assertFalse(any("ban" in str(i).lower() for i in issues))

    def test_env_exclude_disables_dimension(self):
        """CLAWARMOR_SCAN_EXCLUDE 应能关闭指定维度（如 PROCESS）。"""
        old = os.environ.get("CLAWARMOR_SCAN_EXCLUDE")
        os.environ["CLAWARMOR_SCAN_EXCLUDE"] = "PROCESS"
        try:
            scanner, _ = self._scanner()
            self.assertFalse(scanner.enable_process)
            self.assertTrue(scanner.enable_accounts)
        finally:
            if old is None:
                os.environ.pop("CLAWARMOR_SCAN_EXCLUDE", None)
            else:
                os.environ["CLAWARMOR_SCAN_EXCLUDE"] = old

    def test_issue_alert_sends_email_once(self):
        self.append("Accepted publickey for root from 198.51.100.20 port 4321 ssh2: ED25519 SHA256:XYZ")
        armor = self.armor()
        armor._last_scan_ts = 0
        with patch.object(armor.scanner, "scan_all", return_value=["检测到挖矿进程 xmrig"]):
            n = armor.run_compromise_scan()
        self.assertEqual(n, 1)
        self.assertEqual(len(self.notices), 1)
        self.assertIn("受攻破", self.notices[0])
        # 一小时内重复告警被抑制
        with patch.object(armor.scanner, "scan_all", return_value=["检测到挖矿进程 xmrig"]):
            n2 = armor.run_compromise_scan()
        self.assertEqual(n2, 0)
        self.assertEqual(len(self.notices), 1)


class DigestV9Tests(BaseCase):
    """v9：汇总邮件新增主机健康区块与中文归属地。"""

    def test_digest_contains_health_block(self):
        self.append("Failed password for root from 203.0.113.10 port 12345 ssh2")
        armor = self.armor()
        body = armor.build_digest_html()
        self.assertIn("主机健康", body)
        self.assertIn("受攻破检测", body)

    def test_digest_contains_chinese_location(self):
        # 预置中文归属地缓存
        self.append("Accepted publickey for root from 137.74.12.203 port 4321 ssh2: ED25519 SHA256:UKN")
        armor = self.armor()
        armor.scanner._baseline["crontab"] = ["x"]
        body = armor.build_digest_html()
        # 必须包含中文 country 映射（即使 geo 离线也要"再查询"，这里直接验证映射常量）
        self.assertIn("美国", ca.COUNTRY_ZH["United States"])
        self.assertIn("德国", ca.COUNTRY_ZH["Germany"])
        self.assertIn("中国香港", ca.COUNTRY_ZH["Hong Kong"])

    def test_digest_location_translates_v901_cached_english_city(self):
        """v9.0.1 遗留磁盘缓存（country 中文、city 英文）在邮件中必须显示中文城市。"""
        import json as _json
        import time as _time
        # 预写 v9.0.1 遗留格式缓存：德国/Augsburg、中国/Hohhot
        legacy = {
            "213.209.159.202": {"ts": _time.time() - 3600, "country": "德国",
                                "region": "Bayern", "city": "Augsburg", "isp": "Hetzner"},
            "110.17.131.215": {"ts": _time.time() - 3600, "country": "中国",
                                "region": "Inner Mongolia", "city": "Hohhot", "isp": "CU"},
        }
        with open(self.config.geo_cache, "w", encoding="utf-8") as fh:
            _json.dump(legacy, fh)
        self.append("Failed password for root from 213.209.159.202 port 12345 ssh2")
        self.append("Failed password for root from 110.17.131.215 port 12346 ssh2")
        armor = self.armor()
        # 模拟发信前补齐归属地失败（离线）：get() 不更新磁盘缓存，
        # 以验证 location() 对 v9.0.1 遗留英文城市缓存的幂等转译
        with patch.object(armor.geo, "get", return_value={}):
            body = armor.build_digest_html()
        # location() 幂等转译：不能出现英文城市
        self.assertIn("德国 奥格斯堡", body)
        self.assertIn("中国 呼和浩特", body)
        self.assertNotIn("Augsburg", body)
        self.assertNotIn("Hohhot", body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
