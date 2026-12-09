#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ClawArmor v8 单元测试（仅在 Docker 内执行）。"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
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
        self.assertEqual(result["country"], "United States")
        self.assertEqual(result["city"], "Houston")
        self.assertEqual(len(calls), 2)

    def test_success_is_cached_and_not_refetched(self):
        svc, calls = self._service([
            ("ip-api.com", {"status": "success", "country": "Germany",
                            "regionName": "Hesse", "city": "Frankfurt", "isp": "Hetzner"}),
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


class SecurityTests(BaseCase):
    def test_no_tls_verification_bypass_in_source(self):
        source = Path("/app/clawarmor_v8.py").read_text(encoding="utf-8")
        self.assertNotIn("CERT_NONE", source)
        self.assertNotIn("check_hostname = False", source)
        self.assertNotIn("shell=True", source)

    def test_ip_validator(self):
        self.assertEqual(ca.valid_ip(" 203.0.113.10 "), "203.0.113.10")
        self.assertEqual(ca.valid_ip("2001:db8::1"), "2001:db8::1")
        self.assertIsNone(ca.valid_ip("203.0.113.999"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
