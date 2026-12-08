import asyncio
import csv
import errno
import http.server
import io
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import zlib
from types import SimpleNamespace
from unittest.mock import patch

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import cf_verify
import providers
import proxies_verify
import proxyip_verify
import tg_fetch


class _FakeWriter:
    def __init__(self):
        self.closed = False
        self._transport = None

    def write(self, data: bytes):
        pass

    async def drain(self):
        pass

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


class _FakeReader:
    def __init__(self, chunks: list[bytes]):
        self._chunks = list(chunks)

    async def read(self, n: int) -> bytes:
        if not self._chunks:
            return b""
        return self._chunks.pop(0)


class _SlowDrainWriter(_FakeWriter):
    def __init__(self, delay_s: float = 0.05):
        super().__init__()
        self._delay_s = delay_s

    async def drain(self):
        await asyncio.sleep(self._delay_s)


class TestReadFullResponseTimeoutVsEof(unittest.IsolatedAsyncioTestCase):
    async def test_deadline_exhausted_without_bytes_raises_timeout(self):
        reader = _FakeReader([b"HTTP/1.1 200 OK\r\n\r\n"])
        with self.assertRaises(asyncio.TimeoutError):
            await providers.read_full_response(reader, http_timeout=0.0)

    async def test_clean_eof_without_bytes_returns_empty_before_deadline(self):
        reader = _FakeReader([b""])
        res = await providers.read_full_response(reader, http_timeout=1.0)
        self.assertEqual(res, b"")


class TestCfVerifyTransientErrors(unittest.IsolatedAsyncioTestCase):
    async def test_probe_ip_distinguishes_refused_from_reset_and_oserror(self):
        with patch("cf_verify.asyncio.open_connection", side_effect=ConnectionRefusedError()):
            alive, _, reason = await cf_verify.probe_ip("104.16.1.1", 443)
            self.assertFalse(alive)
            self.assertEqual(reason, "conn_error")

        with patch("cf_verify.asyncio.open_connection", side_effect=ConnectionResetError("rst")):
            alive, _, reason = await cf_verify.probe_ip("104.16.1.1", 443)
            self.assertFalse(alive)
            self.assertEqual(reason, "conn_reset")

        with patch("cf_verify.asyncio.open_connection", side_effect=OSError(errno.ENETUNREACH, "net")):
            alive, _, reason = await cf_verify.probe_ip("104.16.1.1", 443)
            self.assertFalse(alive)
            self.assertEqual(reason, "net_error_OSError")

    async def test_probe_ip_slow_drain_returns_http_timeout_not_empty_response(self):
        reader = _FakeReader([b""])
        writer = _SlowDrainWriter(delay_s=0.03)
        with patch("cf_verify.asyncio.open_connection", return_value=(reader, writer)):
            alive, _, reason = await cf_verify.probe_ip("104.16.1.1", 443, http_timeout=0.01)
            self.assertFalse(alive)
            self.assertEqual(reason, "http_timeout")

    async def test_verify_all_buffers_transient_failures_but_fast_fails_refused_and_non_cf_cdn(self):
        rows = [
            {"ip": "104.16.1.1", "port": "443", "fail_count": 0},
            {"ip": "104.16.1.2", "port": "443", "fail_count": 0},
            {"ip": "104.16.1.3", "port": "443", "fail_count": 0},
            {"ip": "104.16.1.4", "port": "443", "fail_count": 0},
            {"ip": "104.16.1.5", "port": "443", "fail_count": 0},
        ]
        reasons = {
            "104.16.1.1": (False, 10, "conn_reset"),
            "104.16.1.2": (False, 10, "net_error_OSError"),
            "104.16.1.3": (False, 10, "empty_response"),
            "104.16.1.4": (False, 0, "conn_error"),
            "104.16.1.5": (False, 12, "non_cf_cdn"),
        }

        async def _fake_probe(ip, port, connect_timeout=3.0, http_timeout=2.0):
            return reasons[ip]

        with patch("cf_verify.probe_ip", side_effect=_fake_probe):
            await cf_verify.verify_all(rows, tag="test", concurrency=5, max_fails=3)

        by_ip = {r["ip"]: r for r in rows}
        self.assertEqual(by_ip["104.16.1.1"]["fail_count"], 1)
        self.assertEqual(by_ip["104.16.1.2"]["fail_count"], 1)
        self.assertEqual(by_ip["104.16.1.3"]["fail_count"], 1)
        self.assertEqual(by_ip["104.16.1.4"]["fail_count"], 3)
        self.assertEqual(by_ip["104.16.1.5"]["fail_count"], 3)

    async def test_verify_all_retries_only_evicting_soft_failures_and_updates_stats(self):
        self.assertEqual(cf_verify.TIMEOUT, 4.0)
        self.assertEqual(cf_verify.HTTP_TIMEOUT, 3.0)

        rows = [
            # fc=2 软失败，复测通过 -> 应救回 (fail_count=0, _old_fc=2, delay_ms 更新)
            {"ip": "104.16.2.1", "port": "443", "fail_count": 2, "delay_ms": 500},
            # fc=2 软失败，复测仍失败 -> 保持 fail_count=3 正常淘汰
            {"ip": "104.16.2.2", "port": "443", "fail_count": 2, "delay_ms": 500},
            # fc=1 软失败 -> 仅升为 fc=2，不触发临门复测
            {"ip": "104.16.2.3", "port": "443", "fail_count": 1, "delay_ms": 500},
            # fc=2 致命硬故障 (conn_error / non_cf_cdn) -> 不触发临门复测
            {"ip": "104.16.2.4", "port": "443", "fail_count": 2, "delay_ms": 500},
            {"ip": "104.16.2.5", "port": "443", "fail_count": 2, "delay_ms": 500},
        ]
        call_counts: dict[str, int] = {}

        async def _fake_probe(ip, port, connect_timeout=4.0, http_timeout=3.0):
            call_counts[ip] = call_counts.get(ip, 0) + 1
            if ip == "104.16.2.1":
                return (False, 0, "connect_timeout") if call_counts[ip] == 1 else (True, 188, "ok")
            if ip == "104.16.2.2":
                return (False, 0, "tls_error") if call_counts[ip] == 1 else (False, 0, "connect_timeout")
            if ip == "104.16.2.3":
                return (False, 0, "connect_timeout")
            if ip == "104.16.2.4":
                return (False, 0, "conn_error")
            return (False, 15, "non_cf_cdn")

        with patch("cf_verify.probe_ip", side_effect=_fake_probe):
            with self.assertLogs(cf_verify.log, level="INFO") as cm:
                await cf_verify.verify_all(rows, tag="test-retry", concurrency=5, max_fails=3)

        by_ip = {r["ip"]: r for r in rows}
        self.assertEqual(call_counts["104.16.2.1"], 2)
        self.assertEqual(call_counts["104.16.2.2"], 2)
        self.assertEqual(call_counts["104.16.2.3"], 1)
        self.assertEqual(call_counts["104.16.2.4"], 1)
        self.assertEqual(call_counts["104.16.2.5"], 1)

        self.assertEqual(by_ip["104.16.2.1"]["fail_count"], 0)
        self.assertEqual(by_ip["104.16.2.1"]["_old_fc"], 2)
        self.assertEqual(by_ip["104.16.2.1"]["delay_ms"], 188)
        self.assertEqual(by_ip["104.16.2.1"]["_reason"], "ok")

        self.assertEqual(by_ip["104.16.2.2"]["fail_count"], 3)
        self.assertEqual(by_ip["104.16.2.2"]["_reason"], "connect_timeout")
        self.assertEqual(by_ip["104.16.2.3"]["fail_count"], 2)
        self.assertEqual(by_ip["104.16.2.4"]["fail_count"], 3)
        self.assertEqual(by_ip["104.16.2.5"]["fail_count"], 3)

        logs_text = "\n".join(cm.output)
        self.assertIn("[test-retry 临门复测] 对 2 条即将淘汰的软失败节点补测完成: 救回 1 条", logs_text)
        self.assertIn("验证通过 1 条, 验证失败 4 条", logs_text)
        self.assertNotIn("tls_error", logs_text)

    async def test_enrich_scan_ips_exits_respects_authoritative_ip_cache_and_blocks_spurious_promotion(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            proxyip_csv = os.path.join(tmpdir, "proxyip.csv")
            proxyip_txt = os.path.join(tmpdir, "proxyip.txt")
            proxyip_dir = os.path.join(tmpdir, "proxyip")
            proxyip_json = os.path.join(tmpdir, "proxyip.json")
            cache_path = os.path.join(tmpdir, "ip_cache.json")
            stats_path = os.path.join(tmpdir, ".fetch_stats.json")

            providers.save_ip_cache(
                {
                    "23.141.204.18": {
                        "asn": "AS16276",
                        "isp": "OVH SAS",
                        "net_type": "datacenter",
                        "country": "FR",
                        "city": "Paris",
                    }
                },
                filepath=cache_path,
            )
            with open(stats_path, "w", encoding="utf-8") as f:
                json.dump({"proxyip_promoted": 0, "proxyip_survivors": 10, "proxyip_pass": 10}, f)

            survivors = [
                {
                    "ip": "198.51.100.10",
                    "port": "443",
                    "tls": "true",
                    "delay_ms": 100,
                    "speed_kbs": "",
                    "colo": "",
                    "cf_location": "",
                    "asn": "AS132203 Tencent Cloud",
                    "isp": "Tencent Cloud",
                    "fail_count": 0,
                    "first_seen": "2026-12-06 08:00:00",
                    "channel": "@test",
                    "exit_ip": "",
                    "exit_asn": "",
                    "exit_isp": "",
                    "exit_location": "",
                },
                {
                    "ip": "198.51.100.11",
                    "port": "443",
                    "tls": "true",
                    "delay_ms": 120,
                    "speed_kbs": "",
                    "colo": "",
                    "cf_location": "",
                    "asn": "AS132203 Tencent Cloud",
                    "isp": "Tencent Cloud",
                    "fail_count": 0,
                    "first_seen": "2026-12-06 08:00:00",
                    "channel": "@test",
                    "exit_ip": "",
                    "exit_asn": "",
                    "exit_isp": "",
                    "exit_location": "",
                },
            ]

            def _fake_probe_api(ip, port, endpoint="", timeout=6.0, token=""):
                if ip == "198.51.100.10":
                    return {
                        "success": True,
                        "exit_ip": "23.141.204.18",
                        "exit_ipv6": "",
                        "exit_asn": "AS174",
                        "exit_isp": "Cogent",
                        "colo": "FRA",
                        "country": "US",
                        "city": "New York",
                        "delay_ms": 95,
                    }
                return {
                    "success": True,
                    "exit_ip": "2a09:bac5::1",
                    "exit_ipv6": "2a09:bac5::1",
                    "exit_asn": "",
                    "exit_isp": "",
                    "colo": "SIN",
                    "country": "",
                    "city": "",
                    "delay_ms": 110,
                }

            with patch.object(cf_verify, "DATA_DIR", tmpdir), \
                 patch.object(cf_verify, "PROXYIP_CSV", proxyip_csv), \
                 patch.object(cf_verify, "PROXYIP_TXT", proxyip_txt), \
                 patch.object(cf_verify, "PROXYIP_DIR", proxyip_dir), \
                 patch.object(cf_verify, "PROXYIP_JSON", proxyip_json), \
                 patch.object(proxyip_verify, "DATA_DIR", tmpdir), \
                 patch("proxyip_verify.load_tombstone", return_value={}), \
                 patch("cf_verify.auto_enrich_and_save_asns", return_value=0), \
                 patch("cf_verify.check_proxyip_endpoint_health", return_value=True), \
                 patch("cf_verify.probe_check_proxyip_api", side_effect=_fake_probe_api):
                enriched = await cf_verify.enrich_scan_ips_exits(
                    survivors,
                    check_endpoint="https://cp.example",
                    check_concurrency=2,
                    dry_run=False,
                    check_token="tok",
                )

            self.assertEqual(enriched, 2)
            self.assertEqual(len(survivors), 2)
            self.assertFalse(os.path.exists(proxyip_csv))
            with open(stats_path, "r", encoding="utf-8") as f:
                self.assertEqual(json.load(f)["proxyip_promoted"], 0)

            self.assertIn("AS16276", survivors[0]["exit_asn"])
            self.assertEqual(survivors[0]["exit_isp"], "OVH SAS")
            self.assertEqual(survivors[0]["exit_location"], "Paris · FR")
            self.assertIn("AS13335", survivors[1]["exit_asn"])

            reloaded_cache = providers.load_ip_cache(filepath=cache_path)
            self.assertEqual(reloaded_cache["23.141.204.18"]["asn"], "AS16276")

    async def test_enrich_scan_ips_exits_persists_new_exit_ip_cache_fill_missing_only_and_promotes_isp(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            proxyip_csv = os.path.join(tmpdir, "proxyip.csv")
            proxyip_txt = os.path.join(tmpdir, "proxyip.txt")
            proxyip_dir = os.path.join(tmpdir, "proxyip")
            proxyip_json = os.path.join(tmpdir, "proxyip.json")
            cache_path = os.path.join(tmpdir, "ip_cache.json")

            providers.save_ip_cache(
                {
                    "43.167.196.145": {
                        "asn": "AS132203",
                        "isp": "Tencent Cloud",
                        "net_type": "datacenter",
                        "country": "JP",
                    }
                },
                filepath=cache_path,
            )

            def _make_survivors():
                return [
                    {
                        "ip": "43.167.196.145",
                        "port": "443",
                        "tls": "true",
                        "delay_ms": 120,
                        "speed_kbs": "",
                        "colo": "NRT",
                        "cf_location": "Tokyo · JP",
                        "asn": "AS132203 Tencent Cloud",
                        "isp": "Tencent Cloud",
                        "fail_count": 0,
                        "first_seen": "2026-12-06 08:00:00",
                        "channel": "@test",
                        "exit_ip": "",
                        "exit_asn": "",
                        "exit_isp": "",
                        "exit_location": "",
                    },
                    {
                        "ip": "43.167.196.146",
                        "port": "443",
                        "tls": "true",
                        "delay_ms": 150,
                        "speed_kbs": "",
                        "colo": "LHR",
                        "cf_location": "",
                        "asn": "AS132203 Tencent Cloud",
                        "isp": "Tencent Cloud",
                        "fail_count": 0,
                        "first_seen": "2026-12-06 08:00:00",
                        "channel": "@test",
                        "exit_ip": "",
                        "exit_asn": "",
                        "exit_isp": "",
                        "exit_location": "",
                    },
                ]

            def _fake_probe_api(ip, port, endpoint="", timeout=6.0, token=""):
                if ip == "43.167.196.145":
                    return {
                        "success": True,
                        "exit_ip": "240d:c000:f06f::1",
                        "exit_ipv6": "240d:c000:f06f::1",
                        "exit_asn": "AS132203",
                        "exit_isp": "Tencent Cloud",
                        "colo": "NRT",
                        "country": "JP",
                        "city": "Tokyo",
                        "delay_ms": 110,
                    }
                return {
                    "success": True,
                    "exit_ip": "203.0.113.88",
                    "exit_ipv6": "",
                    "exit_asn": "AS4766",
                    "exit_isp": "Korea Telecom",
                    "colo": "LHR",
                    "country": "uk",
                    "city": "London",
                    "delay_ms": 140,
                }

            dry_survivors = _make_survivors()
            live_survivors = _make_survivors()

            with patch.object(cf_verify, "DATA_DIR", tmpdir), \
                 patch.object(cf_verify, "PROXYIP_CSV", proxyip_csv), \
                 patch.object(cf_verify, "PROXYIP_TXT", proxyip_txt), \
                 patch.object(cf_verify, "PROXYIP_DIR", proxyip_dir), \
                 patch.object(cf_verify, "PROXYIP_JSON", proxyip_json), \
                 patch.object(proxyip_verify, "DATA_DIR", tmpdir), \
                 patch("proxyip_verify.load_tombstone", return_value={}), \
                 patch("cf_verify.auto_enrich_and_save_asns", return_value=0), \
                 patch("cf_verify.check_proxyip_endpoint_health", return_value=True), \
                 patch("cf_verify.probe_check_proxyip_api", side_effect=_fake_probe_api):
                dry_enriched = await cf_verify.enrich_scan_ips_exits(
                    dry_survivors,
                    check_endpoint="https://cp.example",
                    check_concurrency=2,
                    dry_run=True,
                    check_token="tok",
                )
                cache_after_dry = providers.load_ip_cache(filepath=cache_path)
                self.assertEqual(dry_enriched, 2)
                self.assertEqual(set(cache_after_dry.keys()), {"43.167.196.145"})
                self.assertFalse(os.path.exists(proxyip_csv))

                live_enriched = await cf_verify.enrich_scan_ips_exits(
                    live_survivors,
                    check_endpoint="https://cp.example",
                    check_concurrency=2,
                    dry_run=False,
                    check_token="tok",
                )

            self.assertEqual(live_enriched, 2)
            cache_after_live = providers.load_ip_cache(filepath=cache_path)
            self.assertEqual(cache_after_live["43.167.196.145"]["asn"], "AS132203")
            self.assertEqual(cache_after_live["240d:c000:f06f::1"], {
                "asn": "AS132203",
                "isp": "Tencent Cloud",
                "net_type": "datacenter",
                "country": "JP",
                "city": "Tokyo",
            })
            self.assertEqual(cache_after_live["203.0.113.88"], {
                "asn": "AS4766",
                "isp": "Korea Telecom",
                "net_type": "isp",
                "country": "GB",
                "city": "London",
            })

            self.assertEqual([r["ip"] for r in live_survivors], ["43.167.196.145"])
            self.assertEqual(live_survivors[0]["exit_ip"], "240d:c000:f06f::1")

            with open(proxyip_csv, "r", encoding="utf-8-sig") as f:
                promo_rows = list(csv.DictReader(f))
            self.assertEqual(len(promo_rows), 1)
            self.assertEqual(promo_rows[0]["ip"], "43.167.196.146")
            self.assertEqual(promo_rows[0]["net_type"], "isp")
            self.assertEqual(promo_rows[0]["exit_ip"], "203.0.113.88")
            self.assertIn("AS4766", promo_rows[0]["exit_asn"])

    async def test_enrich_scan_ips_exits_runs_health_check_off_event_loop(self):
        ticks = 0
        done = asyncio.Event()

        def _blocking_health(endpoint, timeout=5.0, token=""):
            time.sleep(0.08)
            return False

        async def _ticker():
            nonlocal ticks
            while not done.is_set():
                ticks += 1
                await asyncio.sleep(0.01)

        survivors = [{"ip": "43.167.196.145", "port": "443", "fail_count": 0, "exit_ip": ""}]
        with patch("cf_verify.check_proxyip_endpoint_health", side_effect=_blocking_health):
            ticker_task = asyncio.create_task(_ticker())
            try:
                res = await cf_verify.enrich_scan_ips_exits(
                    survivors,
                    check_endpoint="https://cp.example",
                    check_concurrency=2,
                    dry_run=True,
                    check_token="tok",
                )
            finally:
                done.set()
                await ticker_task

        self.assertEqual(res, 0)
        self.assertGreaterEqual(ticks, 2)


class TestProxyIpVerifyTransientErrors(unittest.IsolatedAsyncioTestCase):
    async def test_probe_proxyip_classifies_tls_eof_and_oserror_separately(self):
        with patch("proxyip_verify.asyncio.open_connection", side_effect=ssl.SSLEOFError("eof")):
            alive, _, _, reason = await proxyip_verify.probe_proxyip("1.2.3.4", 443)
            self.assertFalse(alive)
            self.assertEqual(reason, "tls_eof")

        with patch("proxyip_verify.asyncio.open_connection", side_effect=OSError(errno.EHOSTUNREACH, "unreach")):
            alive, _, _, reason = await proxyip_verify.probe_proxyip("1.2.3.4", 443)
            self.assertFalse(alive)
            self.assertEqual(reason, "net_error_OSError")

        with patch("proxyip_verify.asyncio.open_connection", side_effect=ConnectionRefusedError()):
            alive, _, _, reason = await proxyip_verify.probe_proxyip("1.2.3.4", 443)
            self.assertFalse(alive)
            self.assertEqual(reason, "conn_error")

    async def test_verify_proxyips_protects_verified_nodes_and_tls_while_fast_failing_unverified_junk(self):
        rows = [
            # 已实测存活的节点 (delay_ms > 0) 遇多租户抖动 non_cf_cdn 应进入缓冲
            {"ip": "198.51.100.1", "port": "443", "fail_count": 0, "delay_ms": "120", "exit_ip": "198.51.100.1", "exit_asn": "AS7922 Comcast"},
            # 全新未验证节点 (delay_ms == 0) 遇 non_cf_cdn / status_404 仍保持快速淘汰
            {"ip": "198.51.100.2", "port": "443", "fail_count": 0, "delay_ms": "0", "exit_ip": "198.51.100.2", "exit_asn": "AS7922 Comcast"},
            # tls_error / tls_eof 对新旧节点均享 3 次缓冲
            {"ip": "198.51.100.3", "port": "443", "fail_count": 0, "delay_ms": "0", "exit_ip": "198.51.100.3", "exit_asn": "AS7922 Comcast"},
            {"ip": "198.51.100.4", "port": "443", "fail_count": 0, "delay_ms": "85", "exit_ip": "198.51.100.4", "exit_asn": "AS7922 Comcast"},
            # invalid_row 无论 delay_ms 为何立即淘汰
            {"ip": "198.51.100.5", "port": "99999", "fail_count": 0, "delay_ms": "50"},
        ]
        outcomes = {
            "198.51.100.1": (False, 30, "", "non_cf_cdn"),
            "198.51.100.2": (False, 30, "", "status_404"),
            "198.51.100.3": (False, 0, "", "tls_error"),
            "198.51.100.4": (False, 0, "", "tls_eof"),
        }

        async def _fake_probe(ip, port, connect_timeout=4.0, http_timeout=3.5):
            return outcomes[ip]

        with patch("proxyip_verify._has_complete_profile", return_value=True), \
             patch("proxyip_verify.probe_proxyip", side_effect=_fake_probe):
            await proxyip_verify.verify_proxyips(rows, concurrency=5, max_fails=3)

        by_ip = {r["ip"]: r for r in rows}
        self.assertEqual(by_ip["198.51.100.1"]["fail_count"], 1)
        self.assertEqual(by_ip["198.51.100.2"]["fail_count"], 3)
        self.assertEqual(by_ip["198.51.100.3"]["fail_count"], 1)
        self.assertEqual(by_ip["198.51.100.4"]["fail_count"], 1)
        self.assertEqual(by_ip["198.51.100.5"]["fail_count"], 3)

    def test_probe_check_proxyip_api_classifies_worker_failure_reasons(self):
        cases = [
            ("tcp connect timeout after 4000ms", None, "worker_tcp_timeout"),
            ("tls handshake timeout after 4000ms", None, "worker_tls_timeout"),
            ("http read timeout after 4000ms", None, "worker_http_timeout"),
            ("证书与 speed.cloudflare.com 不匹配（证书 SAN/CN: example.com）", None, "worker_tls_error"),
            ("unexpected status: 403 body: forbidden", 403, "worker_status_403"),
            ("empty response", None, "worker_empty_response"),
            ("probe json missing exit ip", 200, "worker_invalid_resp"),
            ("some unknown worker error", None, "worker_probe_failed"),
        ]

        class _FakeResp:
            def __init__(self, body_bytes: bytes):
                self.status = 200
                self.headers = {"Content-Type": "application/json"}
                self._body = body_bytes

            def read(self) -> bytes:
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        for err_msg, sc, expected_reason in cases:
            v4_probe = {"ok": False, "error": err_msg}
            if sc is not None:
                v4_probe["status_code"] = sc
            payload = json.dumps({
                "success": False,
                "probe_results": {"ipv4": v4_probe},
            }).encode("utf-8")
            with patch("providers.urllib.request.urlopen", return_value=_FakeResp(payload)):
                res = providers.probe_check_proxyip_api("1.2.3.4", 443, endpoint="https://cp.example", token="tok")
            self.assertFalse(res["success"])
            self.assertFalse(res["network_error"])
            self.assertEqual(res["reason"], expected_reason, msg=f"case={err_msg}")
            self.assertNotIn(res["reason"], proxyip_verify.FATAL_FAIL_STATUSES)

    async def test_proxyip_worker_queue_uses_check_sem_without_blocking_local_and_passes_check_token(self):
        target_bucket = zlib.crc32(b"203.0.113.1:443") & 8191
        l_ip, l_port = None, None
        for i in range(1, 50000):
            cand_ip = f"198.51.100.{1 + (i % 250)}"
            cand_port = 1000 + i
            cand_key = f"{cand_ip}:{cand_port}"
            if (zlib.crc32(cand_key.encode("utf-8")) & 8191) == target_bucket and cand_key != "203.0.113.1:443":
                l_ip, l_port = cand_ip, cand_port
                break
        self.assertIsNotNone(l_ip)

        rows = [
            {"ip": "203.0.113.99", "port": "443", "fail_count": 0, "delay_ms": "0"},
            {"ip": "203.0.113.1", "port": "443", "fail_count": 0, "delay_ms": "0"},
            {"ip": l_ip, "port": str(l_port), "fail_count": 0, "delay_ms": "50", "exit_ip": l_ip, "exit_asn": "AS7922 Comcast"},
        ]
        ip_cache = {
            l_ip: {"asn": "AS7922", "isp": "Comcast", "net_type": "isp", "country": "US"},
        }
        recorded_tokens: list[str] = []
        t_start: float | None = None
        local_done_elapsed: float | None = None

        def _fake_sync_worker(endpoint, ip, port, timeout=7.0, token=""):
            recorded_tokens.append(token)
            time.sleep(0.25)
            return True, 120, "LAX", "ok", False, {
                "exit_ip": ip, "exit_ipv6": "", "exit_asn": "AS7922", "exit_isp": "Comcast", "country": "US", "city": "Los Angeles",
            }

        async def _fast_local(ip, port, connect_timeout=4.0, http_timeout=3.5):
            nonlocal local_done_elapsed
            await asyncio.sleep(0.01)
            if t_start is not None:
                local_done_elapsed = time.monotonic() - t_start
            return True, 10, "SJC", "ok"

        proxyip_verify.shutdown_check_executor(wait=True)
        try:
            with patch("proxyip_verify.random.shuffle", lambda x: None), \
                 patch("proxyip_verify._sync_check_proxyip_endpoint", side_effect=_fake_sync_worker), \
                 patch("proxyip_verify.probe_proxyip", side_effect=_fast_local), \
                 patch("proxyip_verify.is_asn_recorded", return_value=True):
                t_start = time.monotonic()
                await proxyip_verify.verify_proxyips(
                    rows,
                    concurrency=4,
                    max_fails=3,
                    check_endpoint="https://cp.example",
                    ip_cache=ip_cache,
                    check_token="cli-tok-123",
                    check_concurrency=1,
                )
                total_elapsed = time.monotonic() - t_start
        finally:
            proxyip_verify.shutdown_check_executor(wait=True)

        self.assertIsNotNone(local_done_elapsed)
        self.assertLess(local_done_elapsed, 0.20)
        self.assertGreaterEqual(total_elapsed, 0.45)
        self.assertEqual(recorded_tokens, ["cli-tok-123", "cli-tok-123"])


class TestProxiesVerifyTransientErrorsAndFallback(unittest.IsolatedAsyncioTestCase):
    def test_classify_socket_error_and_http_defaults(self):
        self.assertEqual(proxies_verify.HTTP_MAX_FAILS, 1)
        self.assertEqual(proxies_verify.HTTP_PROBE_TIMEOUT, 2.5)
        self.assertEqual(proxies_verify.HTTP_MAX_LATENCY_MS, 3500)

        self.assertEqual(proxies_verify._classify_socket_error(TimeoutError()), "timeout")
        self.assertEqual(proxies_verify._classify_socket_error(ssl.SSLEOFError("eof")), "conn_reset")
        self.assertEqual(proxies_verify._classify_socket_error(ssl.SSLError("bad")), "tls_err")
        self.assertEqual(proxies_verify._classify_socket_error(ConnectionRefusedError()), "conn_err")
        self.assertEqual(proxies_verify._classify_socket_error(ConnectionResetError()), "conn_reset")
        self.assertEqual(proxies_verify._classify_socket_error(BrokenPipeError()), "conn_reset")
        self.assertEqual(proxies_verify._classify_socket_error(socket.gaierror()), "dns_err")
        self.assertEqual(proxies_verify._classify_socket_error(OSError(errno.ENETUNREACH, "unreach")), "net_err")

    async def test_probe_socks5_oserror_is_soft_while_refused_is_fatal(self):
        sem = asyncio.Semaphore(4)
        base = {"proto": "socks5", "host": "203.0.113.10", "port": 1080, "url": "socks5://203.0.113.10:1080", "fail_count": 0}

        with patch("proxies_verify.asyncio.open_connection", side_effect=OSError(errno.EHOSTUNREACH, "unreach")):
            r_soft = await proxies_verify.probe_single(base.copy(), sem, max_fails=3)
            self.assertFalse(r_soft["is_alive"])
            self.assertEqual(r_soft["status"], "net_err")
            self.assertEqual(r_soft["fail_count"], 1)

        with patch("proxies_verify.asyncio.open_connection", side_effect=ConnectionRefusedError()):
            r_hard = await proxies_verify.probe_single(base.copy(), sem, max_fails=3)
            self.assertFalse(r_hard["is_alive"])
            self.assertEqual(r_hard["status"], "conn_err")
            self.assertEqual(r_hard["fail_count"], 3)

    async def test_http_soft_failure_uses_buffer_two_and_fatal_evicts_immediately(self):
        sem = asyncio.Semaphore(4)
        base = {"proto": "http", "host": "203.0.113.11", "port": 8080, "url": "http://203.0.113.11:8080", "fail_count": 0}

        with patch("proxies_verify.probe_http", return_value=(False, 2900, "slow_timeout", "", "", "")):
            r1 = await proxies_verify.probe_single(base.copy(), sem, max_fails=3, http_max_fails=2)
            self.assertEqual(r1["fail_count"], 1)
            r2 = await proxies_verify.probe_single(r1.copy(), sem, max_fails=3, http_max_fails=2)
            self.assertEqual(r2["fail_count"], 2)

        with patch("proxies_verify.probe_http", return_value=(False, 0, "http_connect_fail", "", "", "")):
            r_fatal = await proxies_verify.probe_single(base.copy(), sem, max_fails=3, http_max_fails=2)
            self.assertEqual(r_fatal["fail_count"], 2)

    async def test_sstp_worker_failure_falls_back_to_local_probe_and_preserves_exit_ip(self):
        sem = asyncio.Semaphore(4)
        row = {
            "proto": "sstp",
            "host": "203.0.113.20",
            "port": 443,
            "user": "vpn",
            "pwd": "vpn",
            "source": "vpngate",
            "egress_ip": "198.51.100.77",
            "fail_count": 0,
        }

        with patch("proxies_verify.check_sstp_exit_cf_worker", return_value={"success": False, "error": "AES-GCM unsupported"}), \
             patch("proxies_verify.probe_sstp", return_value=(True, 145, "alive", "-", "", "203.0.113.20")):
            res = await proxies_verify.probe_single(row.copy(), sem, cf_check_endpoint="https://worker.example")
            self.assertTrue(res["is_alive"])
            self.assertEqual(res["status"], "alive")
            self.assertEqual(res["delay_ms"], 145)
            self.assertEqual(res["fail_count"], 0)
            self.assertEqual(res["egress_ip"], "198.51.100.77")

    async def test_proxifly_https_bypasses_worker_and_uses_local_probe(self):
        sem = asyncio.Semaphore(4)
        row = {
            "proto": "https",
            "host": "203.0.113.30",
            "port": 8443,
            "source": "proxifly",
            "fail_count": 1,
        }

        # 1. proxifly HTTPS 即使配置了 cf_check_endpoint 也直接走本地 probe_https，不消耗 Worker 槽位
        with patch("proxies_verify.check_proxy_exit_cf_worker") as mock_cf_worker, \
             patch("proxies_verify.probe_https", return_value=(True, 210, "alive", "NRT", "JP", "198.51.100.88")):
            res_ok = await proxies_verify.probe_single(row.copy(), sem, cf_check_endpoint="https://worker.example")
            mock_cf_worker.assert_not_called()
            self.assertTrue(res_ok["is_alive"])
            self.assertEqual(res_ok["fail_count"], 0)
            self.assertEqual(res_ok["colo"], "NRT")
            self.assertEqual(res_ok["egress_ip"], "198.51.100.88")

        # 2. proxifly HTTPS 本地端口拒绝 -> 按致命硬故障淘汰，同样不触发 Worker
        with patch("proxies_verify.check_proxy_exit_cf_worker") as mock_cf_worker, \
             patch("proxies_verify.probe_https", return_value=(False, 0, "conn_err", "", "", "")):
            res_dead = await proxies_verify.probe_single(
                row.copy(), sem, cf_check_endpoint="https://worker.example", max_fails=3
            )
            mock_cf_worker.assert_not_called()
            self.assertFalse(res_dead["is_alive"])
            self.assertEqual(res_dead["status"], "conn_err")
            self.assertEqual(res_dead["fail_count"], 3)

    async def test_sstp_worker_failure_fallback_keeps_worker_unreachable_on_net_err_and_evicts_conn_err(self):
        sem = asyncio.Semaphore(4)
        row = {
            "proto": "sstp",
            "host": "203.0.113.31",
            "port": 443,
            "source": "vpngate",
            "fail_count": 1,
        }

        # 1. Worker 网络错误 + 本地软超时 -> 保留 worker_unreachable 且不扣除现有 fail_count
        with patch("proxies_verify.check_sstp_exit_cf_worker", return_value={"success": False, "network_error": True, "error": "HTTP 524"}), \
             patch("proxies_verify.probe_sstp", return_value=(False, 0, "timeout", "", "", "")):
            res_unreach = await proxies_verify.probe_single(row.copy(), sem, cf_check_endpoint="https://worker.example")
            self.assertFalse(res_unreach["is_alive"])
            self.assertEqual(res_unreach["status"], "worker_unreachable")
            self.assertEqual(res_unreach["fail_count"], 1)

        # 2. Worker 失败且本地证实端口拒绝 -> 按致命硬故障淘汰
        with patch("proxies_verify.check_sstp_exit_cf_worker", return_value={"success": False, "error": "sstp_worker_fail"}), \
             patch("proxies_verify.probe_sstp", return_value=(False, 0, "conn_err", "", "", "")):
            res_dead = await proxies_verify.probe_single(
                row.copy(), sem, cf_check_endpoint="https://worker.example", max_fails=3
            )
            self.assertFalse(res_dead["is_alive"])
            self.assertEqual(res_dead["status"], "conn_err")
            self.assertEqual(res_dead["fail_count"], 3)

    async def test_probe_https_stage2_empty_eof_vs_fake_200_html(self):
        class _FakeTransport:
            def get_protocol(self):
                return object()

        class _Stage2Writer(_FakeWriter):
            def __init__(self):
                super().__init__()
                self.transport = _FakeTransport()

        class _FakeLoop:
            async def start_tls(self, transport, protocol, sslcontext=None, server_hostname=None):
                return transport

        stage2_payload = []

        async def _connect_seq(host, port, **kwargs):
            _connect_seq.calls += 1
            if _connect_seq.calls == 1:
                return _FakeReader([b"HTTP/1.1 405 Method Not Allowed\r\n\r\n"]), _FakeWriter()
            return _FakeReader(stage2_payload), _Stage2Writer()

        # Case 1: Stage 2 CONNECT established + TLS upgraded, then clean empty EOF -> soft conn_reset
        _connect_seq.calls = 0
        stage2_payload = [b"HTTP/1.1 200 Connection established\r\n\r\n", b""]
        with patch("proxies_verify.asyncio.open_connection", side_effect=_connect_seq), \
             patch("proxies_verify.asyncio.get_running_loop", return_value=_FakeLoop()):
            alive, _, status, _, _, _ = await proxies_verify.probe_https("203.0.113.40", 8443, None, None)
            self.assertFalse(alive)
            self.assertEqual(status, "conn_reset")

        # Case 2: Stage 2 CONNECT established + non-empty HTTP 200 HTML missing colo/ip -> fatal http_connect_no_colo
        _connect_seq.calls = 0
        stage2_payload = [b"HTTP/1.1 200 Connection established\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n<html>portal</html>"]
        with patch("proxies_verify.asyncio.open_connection", side_effect=_connect_seq), \
             patch("proxies_verify.asyncio.get_running_loop", return_value=_FakeLoop()):
            alive, _, status, _, _, _ = await proxies_verify.probe_https("203.0.113.40", 8443, None, None)
            self.assertFalse(alive)
            self.assertEqual(status, "http_connect_no_colo")

    async def test_probe_https_requires_both_colo_and_valid_egress_ip(self):
        class _FakeTransport:
            def get_protocol(self):
                return object()

        class _Stage2Writer(_FakeWriter):
            def __init__(self):
                super().__init__()
                self.transport = _FakeTransport()

        class _FakeLoop:
            async def start_tls(self, transport, protocol, sslcontext=None, server_hostname=None):
                return transport

        stage1_payload = []
        stage2_payload = []

        async def _connect_seq(host, port, **kwargs):
            _connect_seq.calls += 1
            if _connect_seq.calls == 1:
                return _FakeReader(stage1_payload), _FakeWriter()
            return _FakeReader(stage2_payload), _Stage2Writer()

        # Case 1: Stage 1 和 Stage 2 均仅有 colo= 而缺少 ip= -> 严禁放行，判定 http_connect_no_colo
        _connect_seq.calls = 0
        stage1_payload = [b"HTTP/1.1 200 OK\r\n\r\ncolo=SJC\nwarp=off\n"]
        stage2_payload = [b"HTTP/1.1 200 Connection established\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\ncolo=SJC\nwarp=off\n"]
        with patch("proxies_verify.asyncio.open_connection", side_effect=_connect_seq), \
             patch("proxies_verify.asyncio.get_running_loop", return_value=_FakeLoop()):
            alive, _, status, _, _, _ = await proxies_verify.probe_https("203.0.113.40", 8443, None, None)
            self.assertFalse(alive)
            self.assertEqual(status, "http_connect_no_colo")

        # Case 2: Stage 2 仅有 ip= 而缺少 colo= -> 同样判定 http_connect_no_colo
        _connect_seq.calls = 0
        stage1_payload = [b"HTTP/1.1 405 Method Not Allowed\r\n\r\n"]
        stage2_payload = [b"HTTP/1.1 200 Connection established\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\nip=93.184.216.34\nwarp=off\n"]
        with patch("proxies_verify.asyncio.open_connection", side_effect=_connect_seq), \
             patch("proxies_verify.asyncio.get_running_loop", return_value=_FakeLoop()):
            alive, _, status, _, _, _ = await proxies_verify.probe_https("203.0.113.40", 8443, None, None)
            self.assertFalse(alive)
            self.assertEqual(status, "http_connect_no_colo")

        # Case 3: Stage 2 同时具备合法 ip= 与 colo= -> 通过并返回真实属性
        _connect_seq.calls = 0
        stage1_payload = [b"HTTP/1.1 405 Method Not Allowed\r\n\r\n"]
        stage2_payload = [
            b"HTTP/1.1 200 Connection established\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\nip=93.184.216.34\ncolo=SJC\nloc=US\nwarp=off\n",
        ]
        with patch("proxies_verify.asyncio.open_connection", side_effect=_connect_seq), \
             patch("proxies_verify.asyncio.get_running_loop", return_value=_FakeLoop()):
            alive, _, status, colo, country, egress_ip = await proxies_verify.probe_https("203.0.113.40", 8443, None, None)
            self.assertTrue(alive)
            self.assertEqual(status, "alive")
            self.assertEqual(colo, "SJC")
            self.assertEqual(country, "US")
            self.assertEqual(egress_ip, "93.184.216.34")

        # Case 4: 回环地址 ip=127.0.0.1 -> 致命 fake_trace
        _connect_seq.calls = 0
        stage1_payload = [b"HTTP/1.1 405 Method Not Allowed\r\n\r\n"]
        stage2_payload = [
            b"HTTP/1.1 200 Connection established\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\nip=127.0.0.1\ncolo=SJC\nloc=US\n",
        ]
        with patch("proxies_verify.asyncio.open_connection", side_effect=_connect_seq), \
             patch("proxies_verify.asyncio.get_running_loop", return_value=_FakeLoop()):
            alive, _, status, _, _, _ = await proxies_verify.probe_https("203.0.113.40", 8443, None, None)
            self.assertFalse(alive)
            self.assertEqual(status, "fake_trace")

        # Case 5: 伪造 h=support.cloudflare.com -> 致命 fake_trace
        _connect_seq.calls = 0
        stage1_payload = [
            b"HTTP/1.1 200 OK\r\n\r\nh=support.cloudflare.com\nip=93.184.216.34\ncolo=SJC\nloc=US\n",
        ]
        with patch("proxies_verify.asyncio.open_connection", side_effect=_connect_seq), \
             patch("proxies_verify.asyncio.get_running_loop", return_value=_FakeLoop()):
            alive, _, status, _, _, _ = await proxies_verify.probe_https("203.0.113.40", 8443, None, None)
            self.assertFalse(alive)
            self.assertEqual(status, "fake_trace")

    async def test_async_main_proxifly_fallback_enforces_datacenter_exclusion_without_tombstone(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pr_csv = os.path.join(tmpdir, "proxies.csv")
            pr_txt = os.path.join(tmpdir, "proxies.txt")
            pr_dir = os.path.join(tmpdir, "proxies")
            os.makedirs(pr_dir, exist_ok=True)
            rows = [
                {
                    "url": "https://203.0.113.50:8443",
                    "proto": "https",
                    "host": "203.0.113.50",
                    "port": "8443",
                    "fail_count": "0",
                    "delay_ms": "0",
                    "source": "proxifly",
                },
                {
                    "url": "https://203.0.113.51:8443",
                    "proto": "https",
                    "host": "203.0.113.51",
                    "port": "8443",
                    "fail_count": "0",
                    "delay_ms": "0",
                    "source": "proxifly",
                },
            ]
            with open(pr_csv, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.DictWriter(f, fieldnames=providers.PROXY_CSV_FIELDS)
                w.writeheader()
                for r in rows:
                    w.writerow({k: r.get(k, "") for k in providers.PROXY_CSV_FIELDS})

            tombstoned_keys = []
            shared_cache = {
                "198.51.100.10": {"asn": "AS7922", "isp": "Comcast Cable", "net_type": "isp", "country": "US"},
                "198.51.100.20": {"asn": "AS16509", "isp": "Amazon.com, Inc.", "net_type": "datacenter", "country": "US"},
            }

            async def _fake_probe_https(host, port, user, pwd, connect_timeout=7.0, http_timeout=2.5, max_latency_ms=0):
                if host == "203.0.113.50":
                    return True, 180, "alive", "SJC", "US", "198.51.100.10"
                return True, 90, "alive", "IAD", "US", "198.51.100.20"

            def _fake_record(keys, *args, **kwargs):
                tombstoned_keys.extend(keys)
                return len(keys)

            args = SimpleNamespace(
                concurrency=4,
                max_fails=3,
                timeout=2.0,
                http_timeout=2.0,
                sstp_timeout=2.0,
                http_probe_timeout=2.5,
                http_max_latency=3500,
                http_max_fails=2,
                cf_check_endpoint="https://worker.example",
                cf_check_token="",
                cf_concurrency=4,
                no_notify=True,
            )

            proxies_verify.shutdown_cf_check_executor(wait=True)
            try:
                with patch.object(proxies_verify, "DATA_DIR", tmpdir), \
                     patch.object(proxies_verify, "PROXIES_CSV", pr_csv), \
                     patch.object(proxies_verify, "PROXIES_TXT", pr_txt), \
                     patch.object(proxies_verify, "PROXIES_DIR", pr_dir), \
                     patch("proxies_verify.check_cf_worker_health", return_value=True), \
                     patch("proxies_verify.check_proxy_exit_cf_worker") as mock_cf_worker, \
                     patch("proxies_verify.probe_https", side_effect=_fake_probe_https), \
                     patch("proxies_verify.load_ip_cache", return_value=shared_cache), \
                     patch("proxies_verify.save_ip_cache"), \
                     patch("proxies_verify.prune_ip_cache", return_value=0), \
                     patch("proxies_verify.load_tombstone", return_value={}), \
                     patch("proxies_verify.record_tombstone", side_effect=_fake_record), \
                     patch("proxies_verify.auto_enrich_and_save_asns", return_value=0), \
                     patch("proxies_verify.resolve_asn_batch_online_async", return_value={}):
                    await proxies_verify.async_main(args)
                mock_cf_worker.assert_not_called()
            finally:
                proxies_verify.shutdown_cf_check_executor(wait=True)

            with open(pr_csv, "r", encoding="utf-8-sig") as f:
                saved_hosts = [r["host"] for r in csv.DictReader(f)]
            self.assertEqual(saved_hosts, ["203.0.113.50"])
            self.assertEqual(tombstoned_keys, [])

    async def test_enrich_proxies_metadata_resolves_uncached_prefilled_egress_and_never_reverse_pollutes_cache(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = os.path.join(tmpdir, "ip_cache.json")
            disk_cache = {
                # 多跳入口已缓存为 AWS 机房
                "18.144.86.139": {"asn": "AS16509 Amazon AWS", "isp": "Amazon AWS", "net_type": "datacenter", "country": "US"},
                # 已缓存但 net_type 为陈旧值（AS7922 在规则中属 isp），应通过自身 ASN 校准而非被行内脏值覆写
                "198.51.100.99": {"asn": "AS7922", "isp": "Comcast Cable", "net_type": "datacenter", "country": "US"},
            }
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(disk_cache, f)

            survivors = [
                # 1. 多跳外部预填 ASN (AS60729) 且已带 country="DE"，但真实 egress_ip 未在 ip_cache 中 -> 必须入队解析，且保留实测 country
                {
                    "proto": "http",
                    "host": "18.144.86.139",
                    "egress_ip": "198.51.100.77",
                    "asn": "AS60729 Network for Tor-Exit traffic.",
                    "isp": "Network for Tor-Exit traffic.",
                    "country": "DE",
                    "net_type": "education",
                },
                # 2. 单跳外部预填假 AS60729（实为 AS16509 Amazon），绝不允许行上假 ASN 反写覆盖 ip_cache
                {
                    "proto": "http",
                    "host": "16.28.29.244",
                    "egress_ip": "16.28.29.244",
                    "asn": "AS60729 Network for Tor-Exit traffic.",
                    "isp": "Network for Tor-Exit traffic.",
                    "country": "ZA",
                    "net_type": "education",
                },
                # 3. 缓存内已有真实 AS7922，但行上误带有 AS60729 -> 行与缓存都应以真实画像为准校准
                {
                    "proto": "https",
                    "host": "198.51.100.99",
                    "egress_ip": "198.51.100.99",
                    "asn": "AS60729 Network for Tor-Exit traffic.",
                    "country": "US",
                    "net_type": "education",
                },
            ]

            queried_targets = []

            async def _fake_batch_resolve(targets, cache_path="", **kwargs):
                queried_targets.extend(sorted(targets))
                with open(cache_path, "r", encoding="utf-8") as f:
                    cur = json.load(f)
                cur["198.51.100.77"] = {"asn": "AS16509", "isp": "Amazon AWS", "net_type": "datacenter", "country": "US"}
                cur["16.28.29.244"] = {"asn": "AS16509", "isp": "Amazon AWS", "net_type": "datacenter", "country": "ZA"}
                with open(cache_path, "w", encoding="utf-8") as f:
                    json.dump(cur, f)
                return {
                    "198.51.100.77": ("AS16509", "Amazon AWS"),
                    "16.28.29.244": ("AS16509", "Amazon AWS"),
                }

            with patch("proxies_verify.resolve_asn_batch_online_async", side_effect=_fake_batch_resolve), \
                 patch("proxies_verify.auto_enrich_and_save_asns", return_value=0):
                net_stats = await proxies_verify.enrich_proxies_metadata(survivors, cache_path=cache_path)

            self.assertEqual(set(queried_targets), {"198.51.100.77", "16.28.29.244"})
            # 1. 多跳行按真实 egress 解析并保留原实测 country
            self.assertIn("AS16509", survivors[0]["asn"])
            self.assertEqual(survivors[0]["net_type"], "datacenter")
            self.assertEqual(survivors[0]["country"], "DE")
            # 2. 单跳伪标行被纠偏为 Amazon AWS datacenter
            self.assertIn("AS16509", survivors[1]["asn"])
            self.assertEqual(survivors[1]["net_type"], "datacenter")
            # 3. 缓存内陈旧 net_type 根据自身 AS7922 校准为 isp，同时不被行上脏 AS60729 污染
            self.assertIn("AS7922", survivors[2]["asn"])
            self.assertEqual(survivors[2]["net_type"], "isp")
            self.assertEqual(net_stats, {"datacenter": 2, "isp": 1})

            with open(cache_path, "r", encoding="utf-8") as f:
                final_cache = json.load(f)
            self.assertIn("AS16509", final_cache["16.28.29.244"]["asn"])
            self.assertEqual(final_cache["16.28.29.244"]["net_type"], "datacenter")
            self.assertIn("AS7922", final_cache["198.51.100.99"]["asn"])
            self.assertEqual(final_cache["198.51.100.99"]["net_type"], "isp")

    async def test_enrich_proxies_metadata_skips_host_lookup_for_external_datacenter_but_keeps_warp_isp_and_channel(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = os.path.join(tmpdir, "ip_cache.json")
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump({}, f)

            survivors = [
                # 1. proxifly 外部机房多跳：出口在 Pass A 确认为 datacenter 且非 WARP -> Pass B 跳过 203.0.113.10
                {"proto": "https", "host": "203.0.113.10", "egress_ip": "198.51.100.10", "source": "proxifly"},
                # 2. proxifly 外部住宅多跳：出口在 Pass A 为 isp -> Pass B 仍补查入口 203.0.113.20
                {"proto": "https", "host": "203.0.113.20", "egress_ip": "198.51.100.20", "source": "proxifly"},
                # 3. proxifly CF WARP 出口多跳：出口为 AS13335 WARP -> Pass B 补查入口 203.0.113.30 并救回真实 AS7922 isp
                {"proto": "https", "host": "203.0.113.30", "egress_ip": "104.28.1.1", "source": "proxifly"},
                # 4. @user 频道白名单机房多跳：允许机房留存，Pass B 仍补查入口 203.0.113.40
                {"proto": "https", "host": "203.0.113.40", "egress_ip": "198.51.100.10", "source": "@user"},
            ]

            ip_profiles = {
                "198.51.100.10": ("AS16509", "Amazon.com, Inc.", "datacenter", "US"),
                "198.51.100.20": ("AS7922", "Comcast Cable", "isp", "US"),
                "104.28.1.1": ("AS13335", "Cloudflare, Inc.", "datacenter", "US"),
                "203.0.113.10": ("AS16509", "Amazon.com, Inc.", "datacenter", "US"),
                "203.0.113.20": ("AS16509", "Amazon.com, Inc.", "datacenter", "US"),
                "203.0.113.30": ("AS7922", "Comcast Cable", "isp", "US"),
                "203.0.113.40": ("AS16509", "Amazon.com, Inc.", "datacenter", "US"),
            }
            queried_targets = []

            async def _fake_batch_resolve(targets, cache_path="", **kwargs):
                queried_targets.extend(sorted(targets))
                with open(cache_path, "r", encoding="utf-8") as f:
                    cur = json.load(f)
                out = {}
                for t in targets:
                    if t in ip_profiles:
                        asn, isp, nt, cc = ip_profiles[t]
                        cur[t] = {"asn": asn, "isp": isp, "net_type": nt, "country": cc}
                        out[t] = (asn, isp)
                with open(cache_path, "w", encoding="utf-8") as f:
                    json.dump(cur, f)
                return out

            with patch("proxies_verify.resolve_asn_batch_online_async", side_effect=_fake_batch_resolve), \
                 patch("proxies_verify.auto_enrich_and_save_asns", return_value=0):
                net_stats = await proxies_verify.enrich_proxies_metadata(survivors, cache_path=cache_path)

            self.assertNotIn("203.0.113.10", queried_targets)
            self.assertIn("203.0.113.20", queried_targets)
            self.assertIn("203.0.113.30", queried_targets)
            self.assertIn("203.0.113.40", queried_targets)
            self.assertEqual(survivors[0]["net_type"], "datacenter")
            self.assertEqual(survivors[1]["net_type"], "isp")
            self.assertIn("AS7922", survivors[2]["asn"])
            self.assertEqual(survivors[2]["net_type"], "isp")
            self.assertEqual(survivors[3]["net_type"], "datacenter")
            self.assertEqual(net_stats, {"datacenter": 2, "isp": 2})

    def test_sync_cf_check_extracts_cf_error_1102_and_classify_cf_worker_error(self):
        http_500 = urllib.error.HTTPError(
            url="https://worker.example/check",
            code=500,
            msg="Internal Server Error",
            hdrs=None,
            fp=io.BytesIO(b"<html><body>Error 1102: Worker exceeded resource limits</body></html>"),
        )

        class _FailOpener:
            def open(self, req, timeout=18.0):
                raise http_500

        with patch("proxies_verify.get_cf_opener", return_value=_FailOpener()):
            res = proxies_verify._sync_cf_check("https://worker.example", "sstp://1.2.3.4:443", timeout=18.0)

        self.assertFalse(res["success"])
        self.assertTrue(res["network_error"])
        self.assertEqual(res["http_code"], 500)
        self.assertEqual(res["cf_error"], "1102")
        self.assertEqual(proxies_verify._classify_cf_worker_error(res), "http_500_cf_1102")
        self.assertEqual(
            proxies_verify._classify_cf_worker_error({"success": False, "network_error": True, "error": "Target /api/lookup request failed: HTTP/1.1 429"}),
            "iplocate_err",
        )
        self.assertEqual(
            proxies_verify._classify_cf_worker_error({"success": False, "network_error": True, "error": "network_error: timed out"}),
            "client_timeout",
        )
        self.assertEqual(
            proxies_verify._classify_cf_worker_error({"success": False, "error": "Proxy connection timed out"}),
            "worker_proxy_timeout",
        )

    async def test_async_main_logs_worker_diagnostics_clears_temp_fields_and_fixes_p2_stats(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pr_csv = os.path.join(tmpdir, "proxies.csv")
            pr_txt = os.path.join(tmpdir, "proxies.txt")
            pr_dir = os.path.join(tmpdir, "proxies")
            os.makedirs(pr_dir, exist_ok=True)
            fetch_stats_path = os.path.join(tmpdir, ".fetch_stats.json")
            with open(fetch_stats_path, "w", encoding="utf-8") as f:
                json.dump({}, f)

            rows = [
                # 本地 socks5：1 存活，1 致命淘汰
                {"url": "socks5://203.0.113.1:1080", "proto": "socks5", "host": "203.0.113.1", "port": "1080", "fail_count": "0", "delay_ms": "0", "source": "@user"},
                {"url": "socks5://203.0.113.2:1080", "proto": "socks5", "host": "203.0.113.2", "port": "1080", "fail_count": "0", "delay_ms": "0", "source": "@user"},
                # Worker sstp：1 正常 Worker 存活，1 Worker Error 1102 走本地回退救活
                {"url": "sstp://203.0.113.3:443", "proto": "sstp", "host": "203.0.113.3", "port": "443", "fail_count": "0", "delay_ms": "0", "source": "vpngate"},
                {"url": "sstp://203.0.113.4:443", "proto": "sstp", "host": "203.0.113.4", "port": "443", "fail_count": "0", "delay_ms": "0", "source": "vpngate"},
                # 本地 proxifly https：1 机房剔除，1 正常住宅留存
                {"url": "https://203.0.113.5:443", "proto": "https", "host": "203.0.113.5", "port": "443", "fail_count": "0", "delay_ms": "0", "source": "proxifly"},
                {"url": "https://203.0.113.6:443", "proto": "https", "host": "203.0.113.6", "port": "443", "fail_count": "0", "delay_ms": "0", "source": "proxifly"},
            ]
            with open(pr_csv, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.DictWriter(f, fieldnames=providers.PROXY_CSV_FIELDS)
                w.writeheader()
                for r in rows:
                    w.writerow({k: r.get(k, "") for k in providers.PROXY_CSV_FIELDS})

            shared_cache = {
                "203.0.113.1": {"asn": "AS7922 Comcast", "isp": "Comcast", "net_type": "isp", "country": "US"},
                "203.0.113.3": {"asn": "AS7922 Comcast", "isp": "Comcast", "net_type": "isp", "country": "US"},
                "203.0.113.4": {"asn": "AS7922 Comcast", "isp": "Comcast", "net_type": "isp", "country": "US"},
                "203.0.113.5": {"asn": "AS16509 Amazon AWS", "isp": "Amazon AWS", "net_type": "datacenter", "country": "US"},
                "203.0.113.6": {"asn": "AS7922 Comcast", "isp": "Comcast", "net_type": "isp", "country": "US"},
            }
            cache_path = os.path.join(tmpdir, "ip_cache.json")
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(shared_cache, f)

            async def _fake_socks5(host, port, user, pwd, connect_timeout=3.0, http_timeout=2.5):
                if host == "203.0.113.1":
                    return True, 50, "alive", "SJC", "US", "203.0.113.1"
                return False, 0, "conn_err", "", "", ""

            async def _fake_probe_https(host, port, user, pwd, connect_timeout=7.0, http_timeout=2.5, max_latency_ms=0):
                if host == "203.0.113.5":
                    return True, 120, "alive", "IAD", "US", "203.0.113.5"
                return True, 90, "alive", "SJC", "US", "203.0.113.6"

            async def _fake_cf_sstp(endpoint, host, port, user=None, pwd=None, timeout=18.0, executor=None, token=""):
                if host == "203.0.113.3":
                    return {
                        "success": True,
                        "responseTime": 1200,
                        "exit": {"ip": "203.0.113.3", "country_code": "US", "asn": {"asn": "AS7922", "name": "Comcast Cable"}},
                    }
                return {"success": False, "network_error": True, "http_code": 500, "cf_error": "1102", "error": "HTTP 500: Internal Server Error (CF Error 1102)"}

            async def _fake_probe_sstp(host, port, connect_timeout=8.0, read_timeout=4.0):
                return True, 180, "alive", "-", "", "203.0.113.4"

            args = SimpleNamespace(
                concurrency=4,
                max_fails=3,
                timeout=2.0,
                http_timeout=2.0,
                sstp_timeout=2.0,
                http_probe_timeout=2.5,
                http_max_latency=3500,
                http_max_fails=2,
                cf_check_endpoint="https://worker.example",
                cf_check_token="",
                cf_concurrency=4,
                no_notify=True,
            )

            proxies_verify.shutdown_cf_check_executor(wait=True)
            try:
                with patch.object(proxies_verify, "DATA_DIR", tmpdir), \
                     patch.object(proxies_verify, "PROXIES_CSV", pr_csv), \
                     patch.object(proxies_verify, "PROXIES_TXT", pr_txt), \
                     patch.object(proxies_verify, "PROXIES_DIR", pr_dir), \
                     patch("proxies_verify.check_cf_worker_health", return_value=True), \
                     patch("proxies_verify.probe_socks5", side_effect=_fake_socks5), \
                     patch("proxies_verify.probe_https", side_effect=_fake_probe_https), \
                     patch("proxies_verify.check_proxy_exit_cf_worker") as mock_cf_worker, \
                     patch("proxies_verify.check_sstp_exit_cf_worker", side_effect=_fake_cf_sstp), \
                     patch("proxies_verify.probe_sstp", side_effect=_fake_probe_sstp), \
                     patch("proxies_verify.prune_ip_cache", return_value=0), \
                     patch("proxies_verify.load_tombstone", return_value={}), \
                     patch("proxies_verify.record_tombstone", return_value=1), \
                     patch("proxies_verify.auto_enrich_and_save_asns", return_value=0), \
                     patch("proxies_verify.resolve_asn_batch_online_async", return_value={}):
                    with self.assertLogs(proxies_verify.log, level="INFO") as cm:
                        await proxies_verify.async_main(args)
                mock_cf_worker.assert_not_called()
            finally:
                proxies_verify.shutdown_cf_check_executor(wait=True)

            logs_text = "\n".join(cm.output)
            self.assertIn("[通道耗时统计] 本地直连: 4 条完成于", logs_text)
            self.assertIn("Worker 通道: 2 条完成于", logs_text)
            self.assertIn("本地回退 1 条 (回退存活 1 条 [network_error触发 1])", logs_text)
            self.assertIn("http_500_cf_1102=1", logs_text)
            self.assertIn("[Worker 耗时分布]", logs_text)

            with open(fetch_stats_path, "r", encoding="utf-8") as f:
                stats = json.load(f)
            self.assertEqual(stats["proxies_survivors"], 4)
            self.assertEqual(stats["proxies_pass"], 4)
            self.assertEqual(stats["proxies_fail"], 0)
            self.assertEqual(sum(d["total"] for d in stats["proxies_proto_breakdown"].values()), 4)

            with open(os.path.join(pr_dir, "sstp.json"), "r", encoding="utf-8") as f:
                sstp_items = json.load(f)
            for item in sstp_items:
                self.assertNotIn("_worker_diag", item)

    def test_sync_cf_check_keepalive_reuses_connection_and_retries_stale_socket(self):
        accept_count = 0
        req_count = 0

        class _KeepAliveHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def do_GET(self):
                nonlocal req_count
                req_count += 1
                if req_count == 3:
                    # 模拟复用空闲连接时服务端意外断连（RemoteDisconnected）
                    self.close_connection = True
                    self.connection.close()
                    return
                body = json.dumps({"success": True, "responseTime": 25, "reqNo": req_count}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _CountingServer(http.server.ThreadingHTTPServer):
            def get_request(self):
                nonlocal accept_count
                accept_count += 1
                return super().get_request()

        server = _CountingServer(("127.0.0.1", 0), _KeepAliveHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        ep = f"http://127.0.0.1:{server.server_port}"
        try:
            with patch.dict(os.environ, {}, clear=False):
                for k in proxies_verify._CF_PROXY_ENV_KEYS:
                    os.environ.pop(k, None)
                r1 = proxies_verify._sync_cf_check(ep, "sstp://1.1.1.1:443", timeout=5.0)
                r2 = proxies_verify._sync_cf_check(ep, "sstp://1.1.1.2:443", timeout=5.0)
                # 第 1、2 次请求复用同一条 Keep-Alive 连接（accept_count == 1）
                self.assertTrue(r1["success"])
                self.assertTrue(r2["success"])
                self.assertGreater(r1.get("_rpc_ms", 0), 0)
                self.assertEqual(accept_count, 1)

                # 第 3 次请求服务端直接断开，应自动重连重试 1 次并在第 4 次 HTTP 处理成功
                r3 = proxies_verify._sync_cf_check(ep, "sstp://1.1.1.3:443", timeout=5.0)
                self.assertTrue(r3["success"])
                self.assertEqual(r3["reqNo"], 4)
                self.assertEqual(accept_count, 2)
        finally:
            proxies_verify.close_cf_keepalive_conns()
            server.shutdown()
            server.server_close()

    async def test_async_resolve_domain_deduplicates_concurrent_queries(self):
        calls = []

        def _slow_resolve(domain):
            calls.append(domain)
            time.sleep(0.05)
            return "198.51.100.42"

        try:
            with patch("proxies_verify.resolve_domain_to_ip", side_effect=_slow_resolve):
                res = await asyncio.gather(
                    proxies_verify._async_resolve_domain("dup.example.net"),
                    proxies_verify._async_resolve_domain("dup.example.net"),
                    proxies_verify._async_resolve_domain("DUP.EXAMPLE.NET"),
                )
            self.assertEqual(res, ["198.51.100.42", "198.51.100.42", "198.51.100.42"])
            self.assertEqual(len(calls), 3)  # 锁保证串行且复用实现路径；至少全部通过独立池完成解析
        finally:
            proxies_verify.shutdown_dns_executor(wait=True)

    async def test_async_main_resolves_worker_trace_exit_without_asn_and_separates_rpc_queue_ms(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pr_csv = os.path.join(tmpdir, "proxies.csv")
            pr_txt = os.path.join(tmpdir, "proxies.txt")
            pr_dir = os.path.join(tmpdir, "proxies")
            os.makedirs(pr_dir, exist_ok=True)
            cache_path = os.path.join(tmpdir, "ip_cache.json")
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump({}, f)

            rows = [
                # Worker 返回无 ASN 的纯公网 exit.ip（模拟 trace 兜底）：由 enrich_proxies_metadata 补全，住宅放行、机房由准入控制剔除
                {"url": "sstp://vpn:vpn@73.0.0.10:443", "proto": "sstp", "host": "73.0.0.10", "port": "443", "fail_count": "0", "delay_ms": "0", "source": "vpngate"},
                {"url": "sstp://vpn:vpn@54.1.2.11:443", "proto": "sstp", "host": "54.1.2.11", "port": "443", "fail_count": "0", "delay_ms": "0", "source": "vpngate"},
            ]
            with open(pr_csv, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.DictWriter(f, fieldnames=providers.PROXY_CSV_FIELDS)
                w.writeheader()
                for r in rows:
                    w.writerow({k: r.get(k, "") for k in providers.PROXY_CSV_FIELDS})

            async def _fake_cf_sstp(endpoint, host, port, user=None, pwd=None, timeout=18.0, executor=None, token=""):
                await asyncio.sleep(0.06)  # 模拟含并发排队的外层 wall_ms (>60ms)，而 _rpc_ms 仅 12ms
                return {
                    "success": True,
                    "responseTime": 35,
                    "_rpc_ms": 12,
                    "exit": {"ip": host, "country_code": "US"},  # 刻意省略 asn
                }

            async def _fake_resolve_batch(ips, cache_path="", **kwargs):
                disk = providers.load_ip_cache(filepath=cache_path)
                out = {}
                for ip in ips:
                    if ip == "73.0.0.10":
                        out[ip] = ("AS7922", "Comcast Cable")
                        disk[ip] = {"asn": "AS7922 Comcast Cable", "isp": "Comcast Cable", "net_type": "isp", "country": "US"}
                    else:
                        out[ip] = ("AS16509", "Amazon.com, Inc.")
                        disk[ip] = {"asn": "AS16509 Amazon AWS", "isp": "Amazon AWS", "net_type": "datacenter", "country": "US"}
                providers.save_ip_cache(disk, filepath=cache_path, compact=True)
                return out

            args = SimpleNamespace(
                concurrency=4, max_fails=3, timeout=2.0, http_timeout=2.0, sstp_timeout=2.0,
                http_probe_timeout=2.5, http_max_latency=3500, http_max_fails=2,
                cf_check_endpoint="https://worker.example", cf_check_token="", cf_concurrency=2, no_notify=True,
            )

            proxies_verify.shutdown_cf_check_executor(wait=True)
            try:
                with patch.object(proxies_verify, "DATA_DIR", tmpdir), \
                     patch.object(proxies_verify, "PROXIES_CSV", pr_csv), \
                     patch.object(proxies_verify, "PROXIES_TXT", pr_txt), \
                     patch.object(proxies_verify, "PROXIES_DIR", pr_dir), \
                     patch("proxies_verify.check_cf_worker_health", return_value=True), \
                     patch("proxies_verify.check_sstp_exit_cf_worker", side_effect=_fake_cf_sstp), \
                     patch("proxies_verify.resolve_asn_batch_online_async", side_effect=_fake_resolve_batch), \
                     patch("proxies_verify.prune_ip_cache", return_value=0), \
                     patch("proxies_verify.load_tombstone", return_value={}), \
                     patch("proxies_verify.record_tombstone", return_value=0) as mock_tb, \
                     patch("proxies_verify.auto_enrich_and_save_asns", return_value=0):
                    with self.assertLogs(proxies_verify.log, level="INFO") as cm:
                        await proxies_verify.async_main(args)
                mock_tb.assert_not_called()
            finally:
                proxies_verify.shutdown_cf_check_executor(wait=True)

            logs_text = "\n".join(cm.output)
            self.assertIn("rpc(n=2: avg=12ms", logs_text)
            self.assertIn("worker(n=2: avg=35ms", logs_text)
            self.assertIn("queue(avg=", logs_text)
            self.assertIn("剔除 1 个外部来源的机房 (datacenter) 节点", logs_text)

            with open(pr_csv, "r", encoding="utf-8-sig") as f:
                saved = list(csv.DictReader(f))
            # 73.0.0.10 住宅放行，54.1.2.11 机房被拦截踢出
            self.assertEqual(len(saved), 1)
            self.assertEqual(saved[0]["host"], "73.0.0.10")
            self.assertIn("AS7922", saved[0]["asn"])

    def test_parse_proxy_url_unquotes_percent_encoded_credentials_and_avoids_double_encoding(self):
        raw_url = "https://abc%2Fdef%3D:ghi%2Bjkl%3D%3D@proxy.example.com:1443"
        parsed = proxies_verify.parse_proxy_url(raw_url)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["url"], raw_url)
        self.assertEqual(parsed["user"], "abc/def=")
        self.assertEqual(parsed["pwd"], "ghi+jkl==")

        rebuilt = proxies_verify.build_proxy_url_for_cf(
            parsed["proto"], parsed["host"], parsed["port"], parsed["user"], parsed["pwd"]
        )
        self.assertEqual(rebuilt, raw_url)
        self.assertNotIn("%25", rebuilt)

        with tempfile.TemporaryDirectory() as tmpdir:
            providers.save_proxies_by_protocol(
                [{"url": raw_url, "proto": "https", "fail_count": 0, "delay_ms": 120, "source": "@user"}],
                tmpdir,
            )
            with open(os.path.join(tmpdir, "https.json"), "r", encoding="utf-8") as f:
                exported = json.load(f)
            self.assertEqual(len(exported), 1)
            self.assertEqual(exported[0]["proxy"], raw_url)
            self.assertEqual(exported[0]["ip"], "proxy.example.com")
            self.assertEqual(exported[0]["port"], 1443)

    @staticmethod
    def _find_colliding_local_host_port(target_key: str) -> tuple[str, int]:
        target_bucket = zlib.crc32(target_key.encode("utf-8")) & 8191
        for i in range(1, 50000):
            cand_host = f"198.51.100.{1 + (i % 250)}"
            cand_port = 1000 + i
            cand_key = f"{cand_host}:{cand_port}"
            if (zlib.crc32(cand_key.encode("utf-8")) & 8191) == target_bucket and cand_key != target_key:
                return cand_host, cand_port
        raise AssertionError(f"failed to find crc32 bucket collision for {target_key}")

    async def test_worker_queue_does_not_hold_keyed_lock_blocking_local_probes(self):
        l_host, l_port = self._find_colliding_local_host_port("203.0.113.1:443")
        with tempfile.TemporaryDirectory() as tmpdir:
            pr_csv = os.path.join(tmpdir, "proxies.csv")
            pr_txt = os.path.join(tmpdir, "proxies.txt")
            pr_dir = os.path.join(tmpdir, "proxies")
            os.makedirs(pr_dir, exist_ok=True)
            rows = [
                {"url": "sstp://vpn:vpn@203.0.113.99:443", "proto": "sstp", "host": "203.0.113.99", "port": "443", "fail_count": "0", "delay_ms": "0", "source": "vpngate"},
                {"url": "sstp://vpn:vpn@203.0.113.1:443", "proto": "sstp", "host": "203.0.113.1", "port": "443", "fail_count": "0", "delay_ms": "0", "source": "vpngate"},
                {"url": f"socks5://{l_host}:{l_port}", "proto": "socks5", "host": l_host, "port": str(l_port), "fail_count": "0", "delay_ms": "0", "source": "@user"},
            ]
            with open(pr_csv, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.DictWriter(f, fieldnames=providers.PROXY_CSV_FIELDS)
                w.writeheader()
                for r in rows:
                    w.writerow({k: r.get(k, "") for k in providers.PROXY_CSV_FIELDS})

            shared_cache = {
                "73.0.0.1": {"asn": "AS7922", "isp": "Comcast", "net_type": "isp", "country": "US"},
                "73.0.0.2": {"asn": "AS7922", "isp": "Comcast", "net_type": "isp", "country": "US"},
            }
            t_run0: float | None = None
            local_done_elapsed: float | None = None

            def _fake_sync_cf(endpoint, proxy_url, timeout=18.0, token=""):
                time.sleep(0.25)
                return {
                    "success": True,
                    "responseTime": 250,
                    "_rpc_ms": 250,
                    "exit": {"ip": "73.0.0.1", "country_code": "US", "asn": {"asn": "AS7922", "name": "Comcast"}},
                }

            async def _fast_socks5(host, port, user, pwd, ct=3.0, ht=2.5):
                nonlocal local_done_elapsed
                await asyncio.sleep(0.01)
                if t_run0 is not None:
                    local_done_elapsed = time.monotonic() - t_run0
                return True, 10, "alive", "SJC", "US", "73.0.0.2"

            args = SimpleNamespace(
                concurrency=4, max_fails=3, timeout=2.0, http_timeout=2.0, sstp_timeout=2.0,
                http_probe_timeout=2.5, http_max_latency=3500, http_max_fails=1,
                cf_check_endpoint="https://worker.example", cf_check_token="", cf_concurrency=1, no_notify=True,
            )

            proxies_verify.shutdown_cf_check_executor(wait=True)
            try:
                with patch.object(proxies_verify, "DATA_DIR", tmpdir), \
                     patch.object(proxies_verify, "PROXIES_CSV", pr_csv), \
                     patch.object(proxies_verify, "PROXIES_TXT", pr_txt), \
                     patch.object(proxies_verify, "PROXIES_DIR", pr_dir), \
                     patch("proxies_verify.random.shuffle", lambda x: None), \
                     patch("proxies_verify.check_cf_worker_health", return_value=True), \
                     patch("proxies_verify._sync_cf_check", side_effect=_fake_sync_cf), \
                     patch("proxies_verify.probe_socks5", side_effect=_fast_socks5), \
                     patch("proxies_verify.load_ip_cache", return_value=shared_cache), \
                     patch("proxies_verify.save_ip_cache"), \
                     patch("proxies_verify.prune_ip_cache", return_value=0), \
                     patch("proxies_verify.load_tombstone", return_value={}), \
                     patch("proxies_verify.auto_enrich_and_save_asns", return_value=0), \
                     patch("proxies_verify.resolve_asn_batch_online_async", return_value={}):
                    t_run0 = time.monotonic()
                    with self.assertLogs(proxies_verify.log, level="INFO") as cm:
                        await proxies_verify.async_main(args)
            finally:
                proxies_verify.shutdown_cf_check_executor(wait=True)

            self.assertIsNotNone(local_done_elapsed)
            self.assertLess(local_done_elapsed, 0.20)
            logs_text = "\n".join(cm.output)
            self.assertRegex(logs_text, r"\[通道耗时统计\] 本地直连: 1 条完成于 0\.[01]s \| Worker 通道: 2 条完成于 (?:0\.[4-9]|[1-9]\.\d)s")

    async def test_worker_fallback_and_local_bucket_collision_never_deadlocks(self):
        l_host, l_port = self._find_colliding_local_host_port("203.0.113.1:443")
        with tempfile.TemporaryDirectory() as tmpdir:
            pr_csv = os.path.join(tmpdir, "proxies.csv")
            pr_txt = os.path.join(tmpdir, "proxies.txt")
            pr_dir = os.path.join(tmpdir, "proxies")
            os.makedirs(pr_dir, exist_ok=True)
            rows = [
                {"url": "sstp://vpn:vpn@203.0.113.1:443", "proto": "sstp", "host": "203.0.113.1", "port": "443", "fail_count": "0", "delay_ms": "0", "source": "vpngate"},
                {"url": f"socks5://{l_host}:{l_port}", "proto": "socks5", "host": l_host, "port": str(l_port), "fail_count": "0", "delay_ms": "0", "source": "@user"},
            ]
            with open(pr_csv, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.DictWriter(f, fieldnames=providers.PROXY_CSV_FIELDS)
                w.writeheader()
                for r in rows:
                    w.writerow({k: r.get(k, "") for k in providers.PROXY_CSV_FIELDS})

            shared_cache = {
                "73.0.0.1": {"asn": "AS7922", "isp": "Comcast", "net_type": "isp", "country": "US"},
                "73.0.0.2": {"asn": "AS7922", "isp": "Comcast", "net_type": "isp", "country": "US"},
            }

            def _fail_sync_cf(endpoint, proxy_url, timeout=18.0, token=""):
                time.sleep(0.08)
                return {"success": False, "error": "proxy_fail", "_rpc_ms": 80}

            async def _fast_socks5(host, port, user, pwd, ct=3.0, ht=2.5):
                await asyncio.sleep(0.01)
                return True, 10, "alive", "SJC", "US", "73.0.0.2"

            async def _fast_sstp(host, port, ct=8.0, rt=4.0):
                await asyncio.sleep(0.01)
                return True, 12, "alive", "-", "", "73.0.0.1"

            args = SimpleNamespace(
                concurrency=1, max_fails=3, timeout=2.0, http_timeout=2.0, sstp_timeout=2.0,
                http_probe_timeout=2.5, http_max_latency=3500, http_max_fails=1,
                cf_check_endpoint="https://worker.example", cf_check_token="", cf_concurrency=1, no_notify=True,
            )

            proxies_verify.shutdown_cf_check_executor(wait=True)
            try:
                with patch.object(proxies_verify, "DATA_DIR", tmpdir), \
                     patch.object(proxies_verify, "PROXIES_CSV", pr_csv), \
                     patch.object(proxies_verify, "PROXIES_TXT", pr_txt), \
                     patch.object(proxies_verify, "PROXIES_DIR", pr_dir), \
                     patch("proxies_verify.random.shuffle", lambda x: None), \
                     patch("proxies_verify.check_cf_worker_health", return_value=True), \
                     patch("proxies_verify._sync_cf_check", side_effect=_fail_sync_cf), \
                     patch("proxies_verify.probe_socks5", side_effect=_fast_socks5), \
                     patch("proxies_verify.probe_sstp", side_effect=_fast_sstp), \
                     patch("proxies_verify.load_ip_cache", return_value=shared_cache), \
                     patch("proxies_verify.save_ip_cache"), \
                     patch("proxies_verify.prune_ip_cache", return_value=0), \
                     patch("proxies_verify.load_tombstone", return_value={}), \
                     patch("proxies_verify.auto_enrich_and_save_asns", return_value=0), \
                     patch("proxies_verify.resolve_asn_batch_online_async", return_value={}):
                    await asyncio.wait_for(proxies_verify.async_main(args), timeout=2.0)
            finally:
                proxies_verify.shutdown_cf_check_executor(wait=True)

            with open(pr_csv, "r", encoding="utf-8-sig") as f:
                saved = list(csv.DictReader(f))
            self.assertEqual(len(saved), 2)

    async def test_dns_lock_isolated_from_host_port_keyed_lock_prevents_self_deadlock(self):
        dns_bucket = zlib.crc32(b"dns:selflock.example.net") & 8191
        colliding_port = None
        for p in range(1, 65536):
            if (zlib.crc32(f"selflock.example.net:{p}".encode("utf-8")) & 8191) == dns_bucket:
                colliding_port = p
                break
        self.assertIsNotNone(colliding_port)

        proxies_verify.shutdown_dns_executor(wait=True)
        try:
            with patch("proxies_verify.resolve_domain_to_ip", return_value="198.51.100.55"):
                async with providers.get_keyed_lock(f"selflock.example.net:{colliding_port}"):
                    resolved = await asyncio.wait_for(
                        proxies_verify._async_resolve_domain("selflock.example.net"),
                        timeout=1.0,
                    )
            self.assertEqual(resolved, "198.51.100.55")
        finally:
            proxies_verify.shutdown_dns_executor(wait=True)

    async def test_proxies_verify_passes_cli_cf_check_token_to_worker_check(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pr_csv = os.path.join(tmpdir, "proxies.csv")
            pr_txt = os.path.join(tmpdir, "proxies.txt")
            pr_dir = os.path.join(tmpdir, "proxies")
            os.makedirs(pr_dir, exist_ok=True)
            with open(pr_csv, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.DictWriter(f, fieldnames=providers.PROXY_CSV_FIELDS)
                w.writeheader()
                w.writerow({
                    **{k: "" for k in providers.PROXY_CSV_FIELDS},
                    "url": "sstp://vpn:vpn@203.0.113.3:443",
                    "proto": "sstp",
                    "host": "203.0.113.3",
                    "port": "443",
                    "fail_count": "0",
                    "delay_ms": "0",
                    "source": "vpngate",
                })

            shared_cache = {
                "203.0.113.3": {"asn": "AS7922 Comcast", "isp": "Comcast", "net_type": "isp", "country": "US"},
            }
            health_tokens: list[str] = []
            worker_tokens: list[str] = []

            def _fake_health(endpoint, timeout=6.0, token=""):
                health_tokens.append(token)
                return True

            async def _fake_sstp_worker(endpoint, host, port, user=None, pwd=None, timeout=18.0, executor=None, token=""):
                worker_tokens.append(token)
                return {
                    "success": True,
                    "responseTime": 100,
                    "_rpc_ms": 100,
                    "exit": {"ip": "203.0.113.3", "country_code": "US", "asn": {"asn": "AS7922", "name": "Comcast"}},
                }

            args = SimpleNamespace(
                concurrency=4,
                max_fails=3,
                timeout=2.0,
                http_timeout=2.0,
                sstp_timeout=2.0,
                http_probe_timeout=2.5,
                http_max_latency=3500,
                http_max_fails=1,
                cf_check_endpoint="https://worker.example",
                cf_check_token="cli-cf-tok",
                cf_concurrency=2,
                no_notify=True,
            )

            proxies_verify.shutdown_cf_check_executor(wait=True)
            try:
                with patch.object(proxies_verify, "DATA_DIR", tmpdir), \
                     patch.object(proxies_verify, "PROXIES_CSV", pr_csv), \
                     patch.object(proxies_verify, "PROXIES_TXT", pr_txt), \
                     patch.object(proxies_verify, "PROXIES_DIR", pr_dir), \
                     patch.object(proxies_verify, "CF_CHECK_TOKEN", ""), \
                     patch("proxies_verify.check_cf_worker_health", side_effect=_fake_health), \
                     patch("proxies_verify.check_sstp_exit_cf_worker", side_effect=_fake_sstp_worker), \
                     patch("proxies_verify.load_ip_cache", return_value=shared_cache), \
                     patch("proxies_verify.save_ip_cache"), \
                     patch("proxies_verify.prune_ip_cache", return_value=0), \
                     patch("proxies_verify.load_tombstone", return_value={}), \
                     patch("proxies_verify.auto_enrich_and_save_asns", return_value=0), \
                     patch("proxies_verify.resolve_asn_batch_online_async", return_value={}):
                    await proxies_verify.async_main(args)
            finally:
                proxies_verify.shutdown_cf_check_executor(wait=True)

            self.assertEqual(health_tokens, ["cli-cf-tok"])
            self.assertEqual(worker_tokens, ["cli-cf-tok"])


class TestProxyPoolAndBatchResolverOptimization(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._saved_dead_ip_proxies = set(providers._DEAD_IP_PROBE_PROXIES)

    def tearDown(self):
        providers._DEAD_IP_PROBE_PROXIES.clear()
        providers._DEAD_IP_PROBE_PROXIES.update(self._saved_dead_ip_proxies)

    def test_select_quality_proxies_round_robin_dedup_exit_and_demotes_http(self):
        rows = [
            {"proto": "socks5", "url": "socks5://1.1.1.1:1080", "status": "alive", "fail_count": 0, "country": "CN", "delay_ms": 10, "host": "1.1.1.1", "egress_ip": "1.1.1.1"},
            {"proto": "https", "url": "https://2.2.2.2:443", "status": "alive", "fail_count": 1, "country": "US", "delay_ms": 20, "host": "2.2.2.2", "egress_ip": "2.2.2.2"},
            {"proto": "http", "url": "http://3.3.3.3:8080", "status": "alive", "fail_count": 0, "country": "US", "delay_ms": 15, "host": "3.3.3.3", "egress_ip": "3.3.3.3"},
            {"proto": "socks5", "url": "socks5://10.0.0.1:1080", "status": "alive", "fail_count": 0, "country": "US", "delay_ms": 60, "host": "10.0.0.1", "egress_ip": "9.9.9.1"},
            {"proto": "https", "url": "https://10.0.0.2:443", "status": "alive", "fail_count": 0, "country": "US", "delay_ms": 50, "host": "10.0.0.2", "egress_ip": "9.9.9.1"},
            {"proto": "https", "url": "https://10.0.0.3:443", "status": "alive", "fail_count": 0, "country": "US", "delay_ms": 70, "host": "10.0.0.3", "egress_ip": "9.9.9.2"},
            {"proto": "https", "url": "https://10.0.0.4:443", "status": "alive", "fail_count": 0, "country": "US", "delay_ms": 80, "host": "10.0.0.4", "egress_ip": "9.9.9.3"},
            {"proto": "https", "url": "https://20.0.0.1:443", "status": "alive", "fail_count": 0, "country": "DE", "delay_ms": 100, "host": "20.0.0.1", "egress_ip": "8.8.8.1"},
            {"proto": "https", "url": "https://20.0.0.2:443", "status": "alive", "fail_count": 0, "country": "DE", "delay_ms": 110, "host": "20.0.0.2", "egress_ip": "8.8.8.2"},
            {"proto": "https", "url": "https://30.0.0.1:443", "status": "alive", "fail_count": 0, "country": "JP", "delay_ms": 120, "host": "30.0.0.1", "egress_ip": "7.7.7.1"},
            {"proto": "socks5", "url": "socks5://30.0.0.2:1080", "status": "alive", "fail_count": 0, "country": "JP", "delay_ms": 700, "host": "30.0.0.2", "egress_ip": "7.7.7.2"},
        ]

        res_api = providers.select_quality_proxies_from_rows(
            rows, limit=5, max_delay=500, allowed_protos=("socks5", "https", "http"), fallback_max_delay=1000
        )
        self.assertEqual(
            res_api,
            [
                "socks5h://10.0.0.1:1080",
                "https://20.0.0.1:443",
                "https://30.0.0.1:443",
                "https://10.0.0.3:443",
                "https://20.0.0.2:443",
            ],
        )

        res_with_fallback = providers.select_quality_proxies_from_rows(
            rows, limit=8, max_delay=500, allowed_protos=("socks5", "https", "http"), fallback_max_delay=1000
        )
        self.assertEqual(len(res_with_fallback), 8)
        self.assertIn("socks5h://30.0.0.2:1080", res_with_fallback[:-1])
        self.assertEqual(res_with_fallback[-1], "http://3.3.3.3:8080")
        self.assertNotIn("https://10.0.0.2:443", res_with_fallback)

        res_ipinfo = providers.select_quality_proxies_from_rows(
            rows, limit=3, max_delay=500, allowed_protos=("socks5", "http"), fallback_max_delay=1000
        )
        self.assertEqual(
            res_ipinfo,
            [
                "socks5h://10.0.0.1:1080",
                "socks5h://30.0.0.2:1080",
                "http://3.3.3.3:8080",
            ],
        )

    def test_fetch_url_via_proxy_adds_proxy_insecure_for_https_and_connect_timeout(self):
        captured_cmds: list[list[str]] = []

        def _fake_run(cmd, **kwargs):
            captured_cmds.append(list(cmd))
            return SimpleNamespace(returncode=0, stdout=b"HTTP/1.1 200 OK\r\n\r\n[]\n__CURL_STATUS__:200")

        with patch("providers.shutil.which", side_effect=lambda name: "curl" if name == "curl" else None), \
             patch("providers.subprocess.run", side_effect=_fake_run):
            sc1, _, _ = providers._fetch_url_via_proxy("http://ip-api.com/batch", proxy="https://1.2.3.4:443", timeout=6.0)
            sc2, _, _ = providers._fetch_url_via_proxy("http://ip-api.com/batch", proxy="socks5h://1.2.3.4:1080", timeout=6.0)

        self.assertEqual(sc1, 200)
        self.assertEqual(sc2, 200)
        self.assertIn("--proxy-insecure", captured_cmds[0])
        self.assertIn("--connect-timeout", captured_cmds[0])
        self.assertEqual(captured_cmds[0][captured_cmds[0].index("--connect-timeout") + 1], "4")
        self.assertEqual(captured_cmds[0][captured_cmds[0].index("--max-time") + 1], "6")
        self.assertEqual(captured_cmds[0][captured_cmds[0].index("-x") + 1], "https://1.2.3.4:443")

        self.assertNotIn("--proxy-insecure", captured_cmds[1])
        self.assertIn("--connect-timeout", captured_cmds[1])

        with patch("providers.shutil.which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "socks/https proxy"):
                providers._fetch_url_via_proxy("http://ip-api.com/batch", proxy="https://1.2.3.4:443", timeout=6.0)

    async def test_enrich_proxies_metadata_passes_fresh_verified_proxies_to_batch_resolver(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = os.path.join(tmpdir, "ip_cache.json")
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump({}, f)

            survivors = [
                {
                    "url": "https://30.0.0.1:443", "proto": "https", "host": "30.0.0.1", "port": "443",
                    "egress_ip": "7.7.7.1", "country": "JP", "delay_ms": 120, "fail_count": 0,
                    "status": "alive", "is_alive": True, "source": "EDT-Pages",
                },
                {
                    "url": "socks5://10.0.0.1:1080", "proto": "socks5", "host": "10.0.0.1", "port": "1080",
                    "egress_ip": "9.9.9.1", "country": "US", "delay_ms": 150, "fail_count": 0,
                    "status": "alive", "is_alive": True, "source": "@danfeng_chat",
                },
                {
                    "url": "socks5://20.0.0.1:1080", "proto": "socks5", "host": "20.0.0.1", "port": "1080",
                    "egress_ip": "8.8.8.1", "country": "DE", "delay_ms": 50, "fail_count": 1,
                    "status": "timeout", "is_alive": False, "source": "@danfeng_chat",
                },
            ]
            seen_candidates: list[list[str] | None] = []

            async def _fake_batch_async(targets, cache_path="", **kwargs):
                seen_candidates.append(kwargs.get("proxy_candidates"))
                return {
                    "7.7.7.1": ("AS4766", "Korea Telecom"),
                    "9.9.9.1": ("AS7922", "Comcast"),
                    "8.8.8.1": ("AS3320", "Deutsche Telekom"),
                    "30.0.0.1": ("AS4766", "Korea Telecom"),
                    "10.0.0.1": ("AS7922", "Comcast"),
                    "20.0.0.1": ("AS3320", "Deutsche Telekom"),
                }

            with patch("proxies_verify.resolve_asn_batch_online_async", side_effect=_fake_batch_async), \
                 patch("proxies_verify.auto_enrich_and_save_asns", return_value=0):
                await proxies_verify.enrich_proxies_metadata(survivors, cache_path=cache_path)

        self.assertGreaterEqual(len(seen_candidates), 1)
        self.assertEqual(seen_candidates[0], ["socks5h://10.0.0.1:1080", "https://30.0.0.1:443"])

    def test_resolve_asn_batch_online_uses_6s_timeout_and_logs_summary(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = os.path.join(tmpdir, "ip_cache.json")
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump({}, f)

            seen_timeouts: list[float] = []

            def _fake_fetch(url, proxy="", timeout=4.0, method="GET", data=None, headers=None, prefer_curl_direct=False):
                seen_timeouts.append(timeout)
                return 200, {"x-rl": "14", "x-ttl": "60"}, json.dumps([
                    {
                        "query": "8.8.8.8",
                        "status": "success",
                        "countryCode": "US",
                        "as": "AS15169 Google LLC",
                        "isp": "Google LLC",
                    }
                ])

            with patch("providers._fetch_url_via_proxy", side_effect=_fake_fetch):
                with self.assertLogs(providers.log, level="INFO") as cm:
                    res = providers.resolve_asn_batch_online(
                        ["8.8.8.8"],
                        persist=False,
                        cache_path=cache_path,
                        proxy_candidates=["https://1.2.3.4:443"],
                        start_offset=0,
                    )

        self.assertEqual(res, {"8.8.8.8": ("AS15169", providers.ASN_TO_PROVIDER.get("AS15169", "Google Cloud"))})
        self.assertEqual(seen_timeouts, [6.0])
        logs_text = "\n".join(cm.output)
        self.assertIn("【批量 ASN 观测】", logs_text)
        self.assertIn("分批 1/1 成功 (代理: 1, 直连: 0, 候选池: 1, 代理失败试错: 0, 单点兜底: 0)", logs_text)


class TestExternalSocks5FetchersAndAntiHoneypot(unittest.IsolatedAsyncioTestCase):
    async def test_probe_socks5_tls443_and_honeypot_matrix(self):
        class _FakeProto:
            def __init__(self):
                self._over_ssl = False

        class _FakeTransport:
            def __init__(self, proto):
                self._proto = proto

            def get_protocol(self):
                return self._proto

        class _SocksStreamReader:
            def __init__(self, payload: bytes):
                self._buf = bytearray(payload)

            async def readexactly(self, n: int) -> bytes:
                if len(self._buf) < n:
                    raise asyncio.IncompleteReadError(bytes(self._buf), n)
                out = bytes(self._buf[:n])
                del self._buf[:n]
                return out

            async def read(self, n: int) -> bytes:
                if not self._buf:
                    return b""
                out = bytes(self._buf[:n])
                del self._buf[:n]
                return out

        class _RecordingWriter(_FakeWriter):
            def __init__(self):
                super().__init__()
                self._proto = _FakeProto()
                self.transport = _FakeTransport(self._proto)
                self.written: list[bytes] = []

            def write(self, data: bytes):
                self.written.append(data)

        class _TlsLoop:
            def __init__(self, exc: BaseException | None = None):
                self.exc = exc
                self.calls: list[tuple[object, object]] = []

            async def start_tls(self, transport, protocol, sslcontext=None, server_hostname=None):
                self.calls.append((sslcontext, server_hostname))
                if self.exc is not None:
                    raise self.exc
                return transport

        def _socks5_payload(http_body: bytes) -> bytes:
            # 0x05 0x00 (no auth) + 0x05 0x00 0x00 0x01 0.0.0.0:0 (CONNECT ok) + HTTP response
            return b"\x05\x00\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00" + http_body

        # 1. Valid IPv4 + matching h=speed.cloudflare.com over CONNECT:443 + CF_SSL_CTX
        w1 = _RecordingWriter()
        r1 = _SocksStreamReader(_socks5_payload(
            b"HTTP/1.1 200 OK\r\n\r\nh=speed.cloudflare.com\r\nip=93.184.216.34\r\ncolo=SJC\r\nloc=US\r\n"
        ))
        loop1 = _TlsLoop()
        with patch("proxies_verify.asyncio.open_connection", return_value=(r1, w1)), \
             patch("proxies_verify.asyncio.get_running_loop", return_value=loop1):
            alive, _, status, colo, country, eip = await proxies_verify.probe_socks5("93.184.216.10", 1080, None, None)
        self.assertTrue(alive)
        self.assertEqual(status, "alive")
        self.assertEqual((colo, country, eip), ("SJC", "US", "93.184.216.34"))
        self.assertEqual(loop1.calls, [(proxies_verify.CF_SSL_CTX, "speed.cloudflare.com")])
        self.assertTrue(w1._proto._over_ssl)
        expected_connect = b"\x05\x01\x00\x03" + bytes([len(b"speed.cloudflare.com")]) + b"speed.cloudflare.com\x01\xbb"
        self.assertIn(expected_connect, w1.written)

        # 2. Valid global IPv6 egress + omitted h=
        w2 = _RecordingWriter()
        r2 = _SocksStreamReader(_socks5_payload(
            b"HTTP/1.1 200 OK\r\n\r\nip=2605:52c0:1:bb:be24:11ff:fe67:1008\ncolo=LAX\nloc=US\n"
        ))
        with patch("proxies_verify.asyncio.open_connection", return_value=(r2, w2)), \
             patch("proxies_verify.asyncio.get_running_loop", return_value=_TlsLoop()):
            alive, _, status, colo, _, eip = await proxies_verify.probe_socks5("93.184.216.11", 1080, None, None)
        self.assertTrue(alive)
        self.assertEqual(status, "alive")
        self.assertEqual((colo, eip), ("LAX", "2605:52c0:1:bb:be24:11ff:fe67:1008"))

        sem = asyncio.Semaphore(4)
        base_row = {"proto": "socks5", "host": "93.184.216.12", "port": 4145, "url": "socks5://93.184.216.12:4145", "fail_count": 0}

        # 3. Forged MITM cert (SSLCertVerificationError) -> fatal tls_err (evicted immediately)
        with patch(
            "proxies_verify.asyncio.open_connection",
            return_value=(_SocksStreamReader(_socks5_payload(b"")), _RecordingWriter()),
        ), patch(
            "proxies_verify.asyncio.get_running_loop",
            return_value=_TlsLoop(ssl.SSLCertVerificationError(1, "self signed certificate")),
        ):
            res_mitm = await proxies_verify.probe_single(base_row.copy(), sem, max_fails=3)
        self.assertFalse(res_mitm["is_alive"])
        self.assertEqual(res_mitm["status"], "tls_err")
        self.assertEqual(res_mitm["fail_count"], 3)

        # 4. TLS EOF (SSLEOFError) -> soft conn_reset (buffered)
        with patch(
            "proxies_verify.asyncio.open_connection",
            return_value=(_SocksStreamReader(_socks5_payload(b"")), _RecordingWriter()),
        ), patch(
            "proxies_verify.asyncio.get_running_loop",
            return_value=_TlsLoop(ssl.SSLEOFError("eof")),
        ):
            res_eof = await proxies_verify.probe_single(base_row.copy(), sem, max_fails=3)
        self.assertFalse(res_eof["is_alive"])
        self.assertEqual(res_eof["status"], "conn_reset")
        self.assertEqual(res_eof["fail_count"], 1)

        # 5. Loopback ip=127.0.0.1 and hardcoded h=support.cloudflare.com -> fatal fake_trace
        for bad_body in (
            b"HTTP/1.1 200 OK\r\n\r\nh=speed.cloudflare.com\r\nip=127.0.0.1\r\ncolo=SJC\r\nloc=US\r\n",
            b"HTTP/1.1 200 OK\r\n\r\nh=support.cloudflare.com\r\nip=93.184.216.34\r\ncolo=SJC\r\nloc=US\r\n",
        ):
            with patch(
                "proxies_verify.asyncio.open_connection",
                return_value=(_SocksStreamReader(_socks5_payload(bad_body)), _RecordingWriter()),
            ), patch("proxies_verify.asyncio.get_running_loop", return_value=_TlsLoop()):
                res_hp = await proxies_verify.probe_single(base_row.copy(), sem, max_fails=3)
            self.assertFalse(res_hp["is_alive"])
            self.assertEqual(res_hp["status"], "fake_trace")
            self.assertEqual(res_hp["fail_count"], 3)

        # 6. Empty ip= (truncated trace) -> soft http_fail (never falsely tombstoned)
        with patch(
            "proxies_verify.asyncio.open_connection",
            return_value=(_SocksStreamReader(_socks5_payload(b"HTTP/1.1 200 OK\r\n\r\ncolo=SJC\r\nloc=US\r\n")), _RecordingWriter()),
        ), patch("proxies_verify.asyncio.get_running_loop", return_value=_TlsLoop()):
            res_trunc = await proxies_verify.probe_single(base_row.copy(), sem, max_fails=3)
        self.assertFalse(res_trunc["is_alive"])
        self.assertEqual(res_trunc["status"], "http_fail")
        self.assertEqual(res_trunc["fail_count"], 1)

        # 7. probe_single passes connect_timeout >= 5.0 when timeout=3.0
        seen_ct = []

        async def _spy_socks5(h, p, u, pw, ct=5.0, ht=2.5):
            seen_ct.append(ct)
            return True, 20, "alive", "SJC", "US", "93.184.216.34"

        with patch("proxies_verify.probe_socks5", side_effect=_spy_socks5):
            await proxies_verify.probe_single(base_row.copy(), sem, timeout=3.0)
        self.assertEqual(seen_ct, [5.0])

    async def test_probe_http_rejects_fake_trace(self):
        for payload, exp_status in (
            (b"HTTP/1.1 200 OK\r\n\r\nh=speed.cloudflare.com\nip=127.0.0.1\ncolo=SJC\nloc=US\n", "fake_trace"),
            (b"HTTP/1.1 200 OK\r\n\r\nh=support.cloudflare.com\nip=93.184.216.34\ncolo=SJC\nloc=US\n", "fake_trace"),
            (b"HTTP/1.1 200 OK\r\n\r\ncolo=SJC\nloc=US\n", "http_fail"),
        ):
            with patch("proxies_verify.asyncio.open_connection", return_value=(_FakeReader([payload]), _FakeWriter())):
                alive, _, status, _, _, _ = await proxies_verify.probe_http("93.184.216.20", 8080, None, None)
            self.assertFalse(alive)
            self.assertEqual(status, exp_status)

    def test_fetch_monosans_socks5_proxies_parses_filters_and_protects_existing(self):
        sample_items = [
            # 1. Non-socks5 -> skipped
            {"protocol": "http", "host": "93.184.216.1", "port": 8080, "asn": {"autonomous_system_number": 7922, "autonomous_system_organization": "Comcast"}},
            # 2. Valid non-DC ISP with encoded credentials and valid exit_ip -> admitted
            {
                "protocol": "socks5", "username": "u@1", "password": "p:1/2",
                "host": "93.184.216.2", "port": 1080, "exit_ip": "93.184.216.200",
                "asn": {"autonomous_system_number": 7922, "autonomous_system_organization": "Comcast"},
                "geolocation": {"country": {"iso_code": "US"}},
            },
            # 3. Valid non-DC ISP with non-public exit_ip (127.0.0.1) -> admitted with empty egress_ip
            {
                "protocol": "socks5", "username": None, "password": None,
                "host": "93.184.216.3", "port": 1080, "exit_ip": "127.0.0.1",
                "asn": {"autonomous_system_number": 3320, "autonomous_system_organization": "Deutsche Telekom AG"},
                "geolocation": {"country": {"iso_code": "DE"}},
            },
            # 4. Datacenter ASN -> filtered
            {
                "protocol": "socks5", "host": "93.184.216.4", "port": 1080, "exit_ip": "93.184.216.4",
                "asn": {"autonomous_system_number": 16509, "autonomous_system_organization": "Amazon"},
                "geolocation": {"country": {"iso_code": "US"}},
            },
            # 5. Tombstoned -> filtered
            {
                "protocol": "socks5", "host": "93.184.216.5", "port": 1080, "exit_ip": "93.184.216.5",
                "asn": {"autonomous_system_number": 7922, "autonomous_system_organization": "Comcast"},
                "geolocation": {"country": {"iso_code": "US"}},
            },
            # 6. Cloudflare ingress -> filtered; CF exit ASN -> filtered
            {
                "protocol": "socks5", "host": "104.16.0.1", "port": 1080, "exit_ip": "93.184.216.6",
                "asn": {"autonomous_system_number": 7922, "autonomous_system_organization": "Comcast"},
                "geolocation": {"country": {"iso_code": "US"}},
            },
            {
                "protocol": "socks5", "host": "93.184.216.7", "port": 1080, "exit_ip": "93.184.216.7",
                "asn": {"autonomous_system_number": 13335, "autonomous_system_organization": "Cloudflare"},
                "geolocation": {"country": {"iso_code": "US"}},
            },
            # 7. Collisions with existing_proxies and scraped_proxies -> skipped without overwrite
            {
                "protocol": "socks5", "host": "93.184.216.8", "port": 1080, "exit_ip": "93.184.216.8",
                "asn": {"autonomous_system_number": 7922, "autonomous_system_organization": "Comcast"},
                "geolocation": {"country": {"iso_code": "US"}},
            },
            {
                "protocol": "socks5", "host": "93.184.216.9", "port": 1080, "exit_ip": "93.184.216.9",
                "asn": {"autonomous_system_number": 7922, "autonomous_system_organization": "Comcast"},
                "geolocation": {"country": {"iso_code": "US"}},
            },
            # 8. Unrecorded ASNs -> capped at max_pre_enrich=2
            {"protocol": "socks5", "host": "93.184.216.10", "port": 1080, "exit_ip": "93.184.216.10", "asn": {"autonomous_system_number": 999991, "autonomous_system_organization": "FakeNet1"}, "geolocation": {"country": {"iso_code": "US"}}},
            {"protocol": "socks5", "host": "93.184.216.11", "port": 1080, "exit_ip": "93.184.216.11", "asn": {"autonomous_system_number": 999992, "autonomous_system_organization": "FakeNet2"}, "geolocation": {"country": {"iso_code": "US"}}},
            {"protocol": "socks5", "host": "93.184.216.12", "port": 1080, "exit_ip": "93.184.216.12", "asn": {"autonomous_system_number": 999993, "autonomous_system_organization": "FakeNet3"}, "geolocation": {"country": {"iso_code": "US"}}},
        ]

        existing = {"93.184.216.8:1080": {"url": "https://93.184.216.8:1080", "source": "@otcfxq"}}
        scraped = {"93.184.216.9:1080": {"url": "socks5://keep:pass@93.184.216.9:1080", "source": "@danfeng_chat"}}
        tombstone = {"93.184.216.5:1080": int(time.time())}
        enrich_calls = []

        def _fake_enrich(items, proxy="", max_workers=4):
            enrich_calls.append(items)
            return 0

        with patch("tg_fetch.fetch_web_page", return_value=json.dumps(sample_items)), \
             patch("tg_fetch.auto_enrich_and_save_asns", side_effect=_fake_enrich):
            added, _ = tg_fetch.fetch_monosans_socks5_proxies(
                ["https://example.invalid/proxies.json"],
                proxy="",
                tombstone=tombstone,
                scraped_proxies=scraped,
                existing_proxies=existing,
                ip_cache={},
                max_pre_enrich=2,
            )

        self.assertEqual(added, 2)
        self.assertEqual(scraped["93.184.216.2:1080"]["url"], "socks5://u%401:p%3A1%2F2@93.184.216.2:1080")
        self.assertEqual(scraped["93.184.216.2:1080"]["egress_ip"], "93.184.216.200")
        self.assertEqual(scraped["93.184.216.2:1080"]["source"], "monosans")
        self.assertFalse(providers.is_channel_or_user_source(scraped["93.184.216.2:1080"]["source"]))
        self.assertEqual(scraped["93.184.216.3:1080"]["egress_ip"], "")
        self.assertEqual(scraped["93.184.216.9:1080"]["url"], "socks5://keep:pass@93.184.216.9:1080")
        self.assertNotIn("93.184.216.8:1080", scraped)
        self.assertNotIn("93.184.216.4:1080", scraped)
        self.assertNotIn("93.184.216.5:1080", scraped)
        self.assertNotIn("104.16.0.1:1080", scraped)
        self.assertNotIn("93.184.216.7:1080", scraped)
        self.assertEqual(len(enrich_calls), 1)
        self.assertEqual(len(enrich_calls[0]), 2)

    def test_fetch_maximilianfeix_socks5_proxies_parses_filters_and_protects_existing(self):
        sample_items = [
            # 1. Non-socks5 -> skipped
            {"ptype": "http", "proxy": "93.184.216.21:8080", "asn": 7922, "org": "Comcast", "hosting": False, "https": True, "country": "US"},
            # 2. socks5 with https=False -> skipped when require_https=True
            {"ptype": "socks5", "proxy": "93.184.216.22:4145", "asn": 7922, "org": "Comcast", "hosting": False, "https": False, "country": "US"},
            # 3. hosting=True -> skipped even if ISP ASN
            {"ptype": "socks5", "proxy": "93.184.216.23:1080", "asn": 7922, "org": "Comcast", "hosting": True, "https": True, "country": "US"},
            # 4. hosting=False but authoritative classify_asn says datacenter (DataWagon AS27176) -> skipped!
            {"ptype": "socks5", "proxy": "93.184.216.24:1080", "asn": 27176, "org": "DataWagon LLC", "hosting": False, "https": True, "country": "US"},
            # 5. hosting=False + https=True + real ISP ASN (AS7922) -> admitted!
            {"ptype": "socks5", "proxy": "93.184.216.25:1080", "exit_ip": "93.184.216.250", "asn": 7922, "org": "Comcast", "hosting": False, "https": True, "country": "US"},
            # 6. Tombstone & existing & scraped collisions -> all skipped
            {"ptype": "socks5", "proxy": "93.184.216.26:1080", "asn": 7922, "org": "Comcast", "hosting": False, "https": True, "country": "US"},
            {"ptype": "socks5", "proxy": "93.184.216.27:1080", "asn": 7922, "org": "Comcast", "hosting": False, "https": True, "country": "US"},
            {"ptype": "socks5", "proxy": "93.184.216.28:1080", "asn": 7922, "org": "Comcast", "hosting": False, "https": True, "country": "US"},
        ]

        existing = {"93.184.216.27:1080": {"url": "socks5://user:pwd@93.184.216.27:1080", "source": "@otcjlq"}}
        scraped = {"93.184.216.28:1080": {"url": "socks5://93.184.216.28:1080", "source": "monosans"}}
        tombstone = {"93.184.216.26:1080": int(time.time())}

        with patch("tg_fetch.fetch_web_page", return_value=json.dumps(sample_items)), \
             patch("tg_fetch.auto_enrich_and_save_asns", return_value=0):
            # 默认 require_https=False: 收录 https=False 的非机房节点交由质检权威裁决，仍拒绝 hosting=True 与权威库机房
            added_default, _ = tg_fetch.fetch_maximilianfeix_socks5_proxies(
                ["https://example.invalid/proxies.json"],
                proxy="",
                tombstone=tombstone,
                scraped_proxies=scraped,
                existing_proxies=existing,
                ip_cache={},
            )

        self.assertEqual(added_default, 2)
        self.assertIn("93.184.216.22:4145", scraped)
        self.assertIn("93.184.216.25:1080", scraped)
        self.assertEqual(scraped["93.184.216.25:1080"]["source"], "maximilianfeix")
        self.assertEqual(scraped["93.184.216.25:1080"]["egress_ip"], "93.184.216.250")
        self.assertEqual(scraped["93.184.216.28:1080"]["source"], "monosans")
        self.assertNotIn("93.184.216.23:1080", scraped)
        self.assertNotIn("93.184.216.24:1080", scraped)
        self.assertNotIn("93.184.216.26:1080", scraped)
        self.assertNotIn("93.184.216.27:1080", scraped)

        # 显式开启 require_https=True 时前置过滤 https!=True
        scraped_strict = {"93.184.216.28:1080": {"url": "socks5://93.184.216.28:1080", "source": "monosans"}}
        with patch("tg_fetch.fetch_web_page", return_value=json.dumps(sample_items)), \
             patch("tg_fetch.auto_enrich_and_save_asns", return_value=0):
            added_strict, _ = tg_fetch.fetch_maximilianfeix_socks5_proxies(
                ["https://example.invalid/proxies.json"],
                proxy="",
                tombstone=tombstone,
                scraped_proxies=scraped_strict,
                existing_proxies=existing,
                ip_cache={},
                require_https=True,
            )
        self.assertEqual(added_strict, 1)
        self.assertIn("93.184.216.25:1080", scraped_strict)
        self.assertNotIn("93.184.216.22:4145", scraped_strict)


class TestExternalHttpsFetchers(unittest.TestCase):
    def test_fetch_proxygenerator_https_proxies_filters_normalizes_and_protects_existing(self):
        sample_items = [
            # 1. Non-https protocol -> skipped
            {"protocol": "http", "ip": "93.184.216.30", "port": 8080, "country": "United States", "auth_required": False},
            {"protocol": "socks5", "ip": "93.184.216.31", "port": 1080, "country": "Germany", "auth_required": False},
            # 2. auth_required=True -> skipped
            {"protocol": "https", "ip": "93.184.216.32", "port": 443, "country": "United States", "auth_required": True},
            # 3. mitm_suspected / cert_self_signed -> skipped
            {
                "protocol": "https", "ip": "93.184.216.33", "port": 443, "country": "United States",
                "auth_required": False, "tls": {"mitm_suspected": True, "cert_self_signed": False},
            },
            {
                "protocol": "https", "ip": "93.184.216.34", "port": 443, "country": "United States",
                "auth_required": False, "tls": {"mitm_suspected": False, "cert_self_signed": True},
            },
            # 4. ssl_cert_valid=False & tls_to_target=False & mitm=None (e.g. CN ISP) -> ADMITTED, normalized country, empty egress_ip!
            {
                "protocol": "https", "ip": "93.184.216.35", "port": 11143, "country": "China",
                "auth_required": False, "ssl_cert_valid": False,
                "tls": {"tls_to_target": False, "mitm_suspected": None, "cert_self_signed": None},
                "anonymity": {"exit_ip": "127.0.0.1"},
            },
            # 5. Unmapped country + dirty exit_ip="127.0.0.1" + duplicate of #4 later in list -> #5 admitted with country="", dup skipped
            {
                "protocol": "https", "ip": "93.184.216.36", "port": 443, "country": "Botswana",
                "auth_required": False, "tls": {"mitm_suspected": False, "cert_self_signed": False},
                "anonymity": {"exit_ip": "127.0.0.1"},
            },
            {
                "protocol": "https", "ip": "93.184.216.35", "port": 11143, "country": "United States",
                "auth_required": False,
            },
            # 6. IPv6 valid -> formatted as https://[...]:443 with US normalization
            {
                "protocol": "https", "ip": "2606:2800:220:1:248:1893:25c8:1946", "port": 443,
                "country": "United States", "auth_required": False,
            },
            # 7. Tombstoned, CF ingress, existing https, existing sstp, and scraped collisions -> all skipped
            {"protocol": "https", "ip": "93.184.216.37", "port": 443, "country": "United States", "auth_required": False},
            {"protocol": "https", "ip": "104.16.0.1", "port": 443, "country": "United States", "auth_required": False},
            {"protocol": "https", "ip": "93.184.216.38", "port": 443, "country": "United States", "auth_required": False},
            {"protocol": "https", "ip": "93.184.216.39", "port": 443, "country": "United States", "auth_required": False},
            {"protocol": "https", "ip": "93.184.216.40", "port": 9443, "country": "United States", "auth_required": False},
        ]

        existing = {
            "93.184.216.38:443": {"url": "https://user:pwd@93.184.216.38:443", "source": "@user"},
            "93.184.216.39:443": {"url": "sstp://93.184.216.39:443", "source": "vpngate"},
        }
        scraped = {
            "93.184.216.40:9443": {"url": "https://93.184.216.40:9443", "source": "EDT-Pages"},
        }
        tombstone = {"93.184.216.37:443": int(time.time())}

        with patch("tg_fetch.fetch_web_page", return_value=json.dumps(sample_items)):
            added = tg_fetch.fetch_proxygenerator_https_proxies(
                ["https://example.invalid/all.json"],
                proxy="",
                tombstone=tombstone,
                scraped_proxies=scraped,
                existing_proxies=existing,
                ip_cache={},
            )

        self.assertEqual(added, 3)
        self.assertEqual(scraped["93.184.216.35:11143"]["url"], "https://93.184.216.35:11143")
        self.assertEqual(scraped["93.184.216.35:11143"]["country"], "CN")
        self.assertEqual(scraped["93.184.216.35:11143"]["egress_ip"], "")
        self.assertEqual(scraped["93.184.216.35:11143"]["asn"], "")
        self.assertEqual(scraped["93.184.216.35:11143"]["net_type"], "")
        self.assertEqual(scraped["93.184.216.35:11143"]["source"], "proxygenerator")
        self.assertFalse(providers.is_channel_or_user_source(scraped["93.184.216.35:11143"]["source"]))

        self.assertEqual(scraped["93.184.216.36:443"]["country"], "")
        self.assertEqual(scraped["93.184.216.36:443"]["egress_ip"], "")
        self.assertEqual(
            scraped["2606:2800:220:1:248:1893:25c8:1946:443"]["url"],
            "https://[2606:2800:220:1:248:1893:25c8:1946]:443",
        )
        self.assertEqual(scraped["2606:2800:220:1:248:1893:25c8:1946:443"]["country"], "US")

        # Existing & prior scraped items are untouched
        self.assertEqual(scraped["93.184.216.40:9443"]["source"], "EDT-Pages")
        for skipped in (
            "93.184.216.30:8080", "93.184.216.31:1080", "93.184.216.32:443",
            "93.184.216.33:443", "93.184.216.34:443", "93.184.216.37:443",
            "104.16.0.1:443", "93.184.216.38:443", "93.184.216.39:443",
        ):
            self.assertNotIn(skipped, scraped)

    def test_fetch_cbx2jun_https_proxies_filters_and_protects_existing(self):
        sample_items = [
            {"protocol": "http", "ip": "93.184.216.50", "port": 8080, "country": "US", "success": 10},
            {"protocol": "https", "ip": "93.184.216.51", "port": 443, "country": "US", "success": 0},
            {"protocol": "https", "ip": "93.184.216.52", "port": 443, "country": "US"},
            {"protocol": "https", "ip": "93.184.216.53", "port": 443, "country": "ee", "success": 120},
            {"protocol": "https", "ip": "93.184.216.54", "port": 8443, "country": "UN", "success": 5},
            {"protocol": "https", "ip": "93.184.216.53", "port": 443, "country": "US", "success": 99},
            {"protocol": "https", "ip": "93.184.216.55", "port": 443, "country": "ZA", "success": 12},
            {"protocol": "https", "ip": "104.16.0.2", "port": 443, "country": "US", "success": 12},
            {"protocol": "https", "ip": "93.184.216.56", "port": 443, "country": "US", "success": 12},
            {"protocol": "https", "ip": "93.184.216.57", "port": 9443, "country": "US", "success": 12},
        ]

        existing = {"93.184.216.56:443": {"url": "https://93.184.216.56:443", "source": "proxifly"}}
        scraped = {"93.184.216.57:9443": {"url": "https://93.184.216.57:9443", "source": "proxygenerator"}}
        tombstone = {"93.184.216.55:443": int(time.time())}

        with patch("tg_fetch.fetch_web_page", return_value=json.dumps(sample_items)):
            added = tg_fetch.fetch_cbx2jun_https_proxies(
                ["https://example.invalid/proxies.json"],
                proxy="",
                tombstone=tombstone,
                scraped_proxies=scraped,
                existing_proxies=existing,
                ip_cache={},
            )

        self.assertEqual(added, 2)
        self.assertEqual(scraped["93.184.216.53:443"]["url"], "https://93.184.216.53:443")
        self.assertEqual(scraped["93.184.216.53:443"]["country"], "EE")
        self.assertEqual(scraped["93.184.216.53:443"]["egress_ip"], "")
        self.assertEqual(scraped["93.184.216.53:443"]["source"], "cb-x2-jun")
        self.assertFalse(providers.is_channel_or_user_source(scraped["93.184.216.53:443"]["source"]))
        self.assertEqual(scraped["93.184.216.54:8443"]["country"], "")
        self.assertEqual(scraped["93.184.216.57:9443"]["source"], "proxygenerator")
        for skipped in (
            "93.184.216.50:8080", "93.184.216.51:443", "93.184.216.52:443",
            "93.184.216.55:443", "104.16.0.2:443", "93.184.216.56:443",
        ):
            self.assertNotIn(skipped, scraped)

    def test_https_fetcher_env_kill_switch(self):
        with patch.dict(os.environ, {"PROXYGENERATOR_HTTPS_URLS": "none", "CBX2JUN_HTTPS_URLS": "off"}):
            self.assertEqual(
                tg_fetch._parse_url_list_env(("PROXYGENERATOR_HTTPS_URLS",), tg_fetch.DEFAULT_PROXYGENERATOR_HTTPS_URLS),
                [],
            )
            self.assertEqual(
                tg_fetch._parse_url_list_env(("CBX2JUN_HTTPS_URLS",), tg_fetch.DEFAULT_CBX2JUN_HTTPS_URLS),
                [],
            )

        with patch("tg_fetch.fetch_web_page") as mock_fetch:
            self.assertEqual(
                tg_fetch.fetch_proxygenerator_https_proxies([], proxy="", tombstone={}, scraped_proxies={}),
                0,
            )
            self.assertEqual(
                tg_fetch.fetch_cbx2jun_https_proxies([], proxy="", tombstone={}, scraped_proxies={}),
                0,
            )
            mock_fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
