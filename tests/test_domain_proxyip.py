#!/usr/bin/env python3
"""Unit tests for file-based domain manifests (ProxyIP & CF IPs), DoH parsing, cleanup guards, and merge preservation."""

import asyncio
import csv
import json
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import parsers  # noqa: E402
import providers  # noqa: E402
import proxyip_verify  # noqa: E402
import tg_fetch  # noqa: E402


class _FakeHTTPResponse:
    def __init__(self, payload: dict):
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestDoHAndParsers(unittest.TestCase):
    def test_clean_doh_txt_data(self):
        self.assertEqual(
            providers._clean_doh_txt_data('"218.157.145.120:10912,121.128.161.235:10002"'),
            "218.157.145.120:10912,121.128.161.235:10002",
        )
        self.assertEqual(
            providers._clean_doh_txt_data('"218.157.145.120:10912," "121.128.161.235:10002"'),
            "218.157.145.120:10912,121.128.161.235:10002",
        )
        self.assertEqual(providers._clean_doh_txt_data("plain.txt.value"), "plain.txt.value")
        self.assertEqual(providers._clean_doh_txt_data(""), "")

    def test_doh_query_dns_records_a_and_txt_with_fallback(self):
        calls = []

        class _FakeOpener:
            def open(self, req, timeout=3.5):
                url = req.full_url
                calls.append(url)
                if "1.1.1.1" in url:
                    raise OSError("network unreachable")
                if "cloudflare-dns.com" in url and "type=A" in url:
                    return _FakeHTTPResponse(
                        {
                            "Status": 0,
                            "Answer": [
                                {"type": 5, "data": "alias.example.net."},
                                {"type": 1, "data": "192.168.1.1"},
                                {"type": 1, "data": "183.101.136.209"},
                                {"type": 1, "data": "183.101.136.210"},
                                {"type": 1, "data": "183.101.136.209"},
                            ],
                        }
                    )
                if "cloudflare-dns.com" in url and "type=TXT" in url:
                    return _FakeHTTPResponse(
                        {
                            "Status": 0,
                            "Answer": [
                                {
                                    "type": 16,
                                    "data": '"218.157.145.120:10912," "121.128.161.235:10002"',
                                }
                            ],
                        }
                    )
                raise OSError("unexpected")

        with patch("providers.urllib.request.build_opener", return_value=_FakeOpener()):
            a_recs, a_ok, a_detail = providers.doh_query_dns_records("KR.William.US.CI.", record_type="A", timeout=2.0)
            self.assertEqual((a_recs, a_ok, a_detail), (["183.101.136.209", "183.101.136.210"], True, "ok"))

            txt_recs, txt_ok, txt_detail = providers.doh_query_dns_records("kr.william.us.ci", record_type="TXT", timeout=2.0)
            self.assertEqual((txt_recs, txt_ok, txt_detail), (["218.157.145.120:10912,121.128.161.235:10002"], True, "ok"))

            self.assertEqual(providers.doh_resolve_dns_records("kr.william.us.ci", record_type="A", timeout=2.0), ["183.101.136.209", "183.101.136.210"])
            self.assertEqual(providers.doh_resolve_public_ip("kr.william.us.ci", timeout=2.0), "183.101.136.209")

    def test_doh_distinguishes_confirmed_empty_vs_all_failed(self):
        seen_nx = []

        class _NxOpener:
            def open(self, req, timeout=3.5):
                seen_nx.append(req.full_url)
                return _FakeHTTPResponse({"Status": 3, "Answer": []})

        with patch("providers.urllib.request.build_opener", return_value=_NxOpener()):
            res, ok, detail = providers.doh_query_dns_records("missing.example.invalid", record_type="TXT")
        self.assertEqual((res, ok, detail), ([], True, "nxdomain"))
        self.assertEqual(len(seen_nx), 1)

        class _NoRecOpener:
            def open(self, req, timeout=3.5):
                return _FakeHTTPResponse({"Status": 0, "Answer": []})

        with patch("providers.urllib.request.build_opener", return_value=_NoRecOpener()):
            res, ok, detail = providers.doh_query_dns_records("no-txt.example.com", record_type="TXT")
        self.assertEqual((res, ok, detail), ([], True, "no_records"))

        class _FailOpener:
            def open(self, req, timeout=3.5):
                raise TimeoutError("timed out")

        with patch("providers.urllib.request.build_opener", return_value=_FailOpener()):
            res, ok, detail = providers.doh_query_dns_records("timeout.example.com", record_type="TXT")
        self.assertEqual(res, [])
        self.assertFalse(ok)
        self.assertIn("TimeoutError", detail)

        class _ServFailOpener:
            def open(self, req, timeout=3.5):
                return _FakeHTTPResponse({"Status": 2, "Answer": []})

        with patch("providers.urllib.request.build_opener", return_value=_ServFailOpener()):
            res, ok, detail = providers.doh_query_dns_records("servfail.example.com", record_type="TXT")
        self.assertEqual((res, ok, detail), ([], False, "dns_status_2"))

    def test_parse_proxyip_domain_spec(self):
        self.assertEqual(parsers.parse_proxyip_domain_spec("kr.william.us.ci"), ("kr.william.us.ci", 443))
        self.assertEqual(
            parsers.parse_proxyip_domain_spec("TW.William.US.CI.:8443 # comment"),
            ("tw.william.us.ci", 8443),
        )
        self.assertEqual(
            parsers.parse_proxyip_domain_spec("https://Sub.Test.org:2053/path"),
            ("sub.test.org", 2053),
        )
        self.assertIsNone(parsers.parse_proxyip_domain_spec("1.2.3.4"))
        self.assertIsNone(parsers.parse_proxyip_domain_spec("1.2.3.4:443"))
        self.assertIsNone(parsers.parse_proxyip_domain_spec("[2606:4700::1]:443"))
        self.assertIsNone(parsers.parse_proxyip_domain_spec("bad.domain:99999"))
        self.assertIsNone(parsers.parse_proxyip_domain_spec("bad.domain:abc"))

    def test_parse_proxyip_txt_endpoints_strict_ip_port_only(self):
        raw = [
            "218.157.145.120:10912, 121.128.161.235:10002#KT 家宽; [2606:4700:4700::1111]:8443",
            "8443, 10912",  # bare ports without IPs must never become endpoints
            "v=spf1 include:_spf.example.com ~all",
            "192.168.1.10:443, 127.0.0.1:8443, 14.52.210.173:0, 14.52.210.173:12312, 203.69.23.30",
            "218.157.145.120:10912",
        ]
        # Default allow_bare_ip=False strictly rejects bare IP 203.69.23.30 without :port
        strict_eps = parsers.parse_proxyip_txt_endpoints(raw, default_port=2096)
        self.assertEqual(
            strict_eps,
            [
                ("218.157.145.120", 10912),
                ("121.128.161.235", 10002),
                ("2606:4700:4700::1111", 8443),
                ("14.52.210.173", 12312),
            ],
        )

        # Opt-in allow_bare_ip=True appends bare IP using default_port
        permissive_eps = parsers.parse_proxyip_txt_endpoints(raw, default_port=2096, allow_bare_ip=True)
        self.assertEqual(
            permissive_eps,
            [
                ("218.157.145.120", 10912),
                ("121.128.161.235", 10002),
                ("2606:4700:4700::1111", 8443),
                ("14.52.210.173", 12312),
                ("203.69.23.30", 2096),
            ],
        )


class TestDomainManifestsAndOutputs(unittest.TestCase):
    def test_load_domain_manifest_handles_comments_ports_dups_invalid_and_missing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_path = os.path.join(tmpdir, "does_not_exist.txt")
            self.assertEqual(tg_fetch.load_domain_manifest(missing_path), [])

            manifest = os.path.join(tmpdir, "domains.txt")
            with open(manifest, "w", encoding="utf-8-sig") as f:
                f.write(
                    "\n"
                    "# Leading comment\n"
                    "  KR.William.US.CI  # Korea dynamic proxyip\n"
                    "tw.william.us.ci:8443\n"
                    "kr.william.us.ci:9999\n"  # duplicate domain, ignored
                    "not a valid domain\n"
                    "1.2.3.4:443\n"
                    "# trailing comment\n"
                )
            with self.assertLogs("tg-fetch", level="WARNING") as cm:
                specs = tg_fetch.load_domain_manifest(manifest)

            self.assertEqual(specs, ["kr.william.us.ci", "tw.william.us.ci:8443"])
            self.assertEqual(len(cm.output), 2)

    def test_repo_domain_manifests_exist_and_parse(self):
        proxyip_manifest = os.path.join(REPO_ROOT, tg_fetch.PROXYIP_DOMAINS_FILE)
        cf_manifest = os.path.join(REPO_ROOT, tg_fetch.CF_IP_DOMAINS_FILE)
        self.assertTrue(os.path.isfile(proxyip_manifest))
        self.assertTrue(os.path.isfile(cf_manifest))
        self.assertEqual(tg_fetch.load_domain_manifest(proxyip_manifest), ["kr.william.us.ci", "tw.william.us.ci"])
        self.assertEqual(tg_fetch.load_domain_manifest(cf_manifest), [])

    def test_save_proxyip_by_country_preserves_domains_txt_nonempty_and_empty(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            domains_path = os.path.join(tmpdir, "domains.txt")
            gitkeep_path = os.path.join(tmpdir, ".gitkeep")
            custom_path = os.path.join(tmpdir, "custom_keep.txt")
            manual_path = os.path.join(tmpdir, "manual_keep.json")
            stale_txt = os.path.join(tmpdir, "US_美国.txt")
            stale_json = os.path.join(tmpdir, "US_美国.json")

            for p, content in (
                (domains_path, "kr.william.us.ci\n"),
                (gitkeep_path, ""),
                (custom_path, "1.1.1.1:443\n"),
                (manual_path, "[]"),
                (stale_txt, "old\n"),
                (stale_json, "[]"),
            ):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(content)

            sample_row = {
                "ip": "183.101.136.209",
                "port": "443",
                "tls": "true",
                "delay_ms": 100,
                "speed_kbs": 0,
                "colo": "ICN",
                "cf_location": "Seoul · KR",
                "asn": "AS4766 Korea Telecom",
                "isp": "Korea Telecom",
                "net_type": "isp",
                "fail_count": 0,
                "first_seen": "2026-11-11 10:00:00",
                "channel": "@kr.william.us.ci",
            }
            providers.save_proxyip_by_country([sample_row], tmpdir)

            self.assertTrue(os.path.isfile(domains_path))
            self.assertTrue(os.path.isfile(gitkeep_path))
            self.assertTrue(os.path.isfile(custom_path))
            self.assertTrue(os.path.isfile(manual_path))
            self.assertFalse(os.path.exists(stale_txt))
            self.assertFalse(os.path.exists(stale_json))
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "KR_韩国.txt")))
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "KR_韩国.json")))

            # Empty pool clear call (proxyip_verify.py header-only CSV) must remove KR_韩国.* but KEEP domains.txt
            cnt = providers.save_proxyip_by_country([], tmpdir)
            self.assertEqual(cnt, 0)
            self.assertTrue(os.path.isfile(domains_path))
            with open(domains_path, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "kr.william.us.ci\n")
            self.assertTrue(os.path.isfile(gitkeep_path))
            self.assertTrue(os.path.isfile(custom_path))
            self.assertTrue(os.path.isfile(manual_path))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "KR_韩国.txt")))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "KR_韩国.json")))


class TestDomainProxyIPAndCFIntegration(unittest.TestCase):
    def test_fetch_domain_proxyips_manifest_a_txt_and_warnings(self):
        def _fake_query(domain, record_type="A", timeout=5.0, proxy=""):
            if domain == "kr.william.us.ci":
                if record_type == "A":
                    return ["183.101.136.209"], True, "ok"
                if record_type == "TXT":
                    return [
                        "183.101.136.209:443,218.157.145.120:10912,14.52.210.173:80,52.1.2.3:443,121.128.161.235:10002,60.251.142.38"
                    ], True, "ok"
            if domain == "a-only-txt-fail.example.com":
                if record_type == "A":
                    return ["203.69.23.30"], True, "ok"
                if record_type == "TXT":
                    return [], False, "TimeoutError: timed out"
            return [], True, "no_records"

        fake_ip_cache = {
            "183.101.136.209": {"asn": "AS4766", "isp": "Korea Telecom", "net_type": "isp", "country": "KR"},
            "218.157.145.120": {"asn": "AS4766", "isp": "Korea Telecom", "net_type": "isp", "country": "KR"},
            "14.52.210.173": {"asn": "AS4766", "isp": "Korea Telecom", "net_type": "isp", "country": "KR"},
            "52.1.2.3": {"asn": "AS16509", "isp": "Amazon.com", "net_type": "datacenter", "country": "US"},
            "121.128.161.235": {"asn": "AS4766", "isp": "Korea Telecom", "net_type": "isp", "country": "KR"},
            "203.69.23.30": {"asn": "AS3462", "isp": "Chunghwa Telecom Data Communication Business Group", "net_type": "isp", "country": "TW"},
            "60.251.142.38": {"asn": "AS3462", "isp": "Chunghwa Telecom Data Communication Business Group", "net_type": "isp", "country": "TW"},
        }
        tombstone = {"121.128.161.235:10002": 9999999999}
        scraped_proxyips = {}
        expanded = set()

        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = os.path.join(tmpdir, "domains.txt")
            with open(manifest, "w", encoding="utf-8") as f:
                f.write("kr.william.us.ci\na-only-txt-fail.example.com\n")

            with patch.object(tg_fetch, "PROXYIP_DOMAINS_FILE", manifest), \
                 patch("tg_fetch.doh_query_dns_records", side_effect=_fake_query), \
                 patch("tg_fetch.resolve_asn_batch_online") as mock_batch, \
                 patch("tg_fetch.auto_enrich_and_save_asns") as mock_enrich, \
                 self.assertLogs("tg-fetch", level="WARNING") as cm:
                added, unrec = tg_fetch.fetch_domain_proxyips(
                    None,
                    proxy="",
                    tombstone=tombstone,
                    scraped_proxyips=scraped_proxyips,
                    ip_cache=fake_ip_cache,
                    expanded_domains_out=expanded,
                )

        mock_batch.assert_not_called()
        mock_enrich.assert_not_called()
        self.assertTrue(any("DoH TXT 记录查询失败" in msg and "a-only-txt-fail.example.com" in msg for msg in cm.output))
        self.assertEqual(expanded, {"kr.william.us.ci", "a-only-txt-fail.example.com"})
        self.assertEqual(added, 4)
        self.assertEqual(unrec, [])
        self.assertIn("183.101.136.209:443", scraped_proxyips)
        self.assertIn("218.157.145.120:10912", scraped_proxyips)
        self.assertIn("14.52.210.173:80", scraped_proxyips)
        self.assertIn("203.69.23.30:443", scraped_proxyips)
        # Bare TXT IP without explicit :port (60.251.142.38) must NOT be accepted for ProxyIP
        self.assertNotIn("60.251.142.38:443", scraped_proxyips)
        # No cross-product between A IP (183.101.136.209) and TXT ports (10912 / 10002 / 80)
        self.assertNotIn("183.101.136.209:10912", scraped_proxyips)
        self.assertNotIn("52.1.2.3:443", scraped_proxyips)
        self.assertNotIn("121.128.161.235:10002", scraped_proxyips)

        self.assertEqual(scraped_proxyips["218.157.145.120:10912"]["tls"], "true")
        self.assertEqual(scraped_proxyips["14.52.210.173:80"]["tls"], "false")
        self.assertEqual(scraped_proxyips["218.157.145.120:10912"]["cf_location"], "韩国")
        self.assertEqual(scraped_proxyips["218.157.145.120:10912"]["channel"], "@kr.william.us.ci")
        self.assertEqual(scraped_proxyips["218.157.145.120:10912"]["net_type"], "isp")

    def test_collect_external_proxyips_cleanup_isolation_and_incremental_retention(self):
        def _fake_query(domain, record_type="A", timeout=5.0, proxy=""):
            if domain == "tw.william.us.ci" and record_type == "A":
                return ["203.69.23.30"], True, "ok"
            if domain == "all-tomb.example.com" and record_type == "A":
                return ["218.157.145.120"], True, "ok"
            if domain == "all-dc.example.com" and record_type == "A":
                return ["52.1.2.3"], True, "ok"
            if domain == "doh-fail.example.com" and record_type == "A":
                return [], False, "TimeoutError: doh offline"
            return [], True, "no_records"

        fake_ip_cache = {
            "203.69.23.30": {"asn": "AS3462", "isp": "Chunghwa Telecom Data Communication Business Group", "net_type": "isp", "country": "TW"},
            "218.157.145.120": {"asn": "AS4766", "isp": "Korea Telecom", "net_type": "isp", "country": "KR"},
            "52.1.2.3": {"asn": "AS16509", "isp": "Amazon.com", "net_type": "datacenter", "country": "US"},
        }
        tombstone = {"218.157.145.120:443": 9999999999}
        existing_proxyips = {
            # Historical resolved IP that is NOT in current DNS A/TXT must stay in pool (validator decides removal)
            "125.227.162.252:24159": {"ip": "125.227.162.252", "port": "24159", "fail_count": 0},
            "tw.william.us.ci:443": {"ip": "tw.william.us.ci", "port": "443"},
            "all-tomb.example.com:443": {"ip": "all-tomb.example.com", "port": "443"},
            "all-dc.example.com:443": {"ip": "all-dc.example.com", "port": "443"},
            "doh-fail.example.com:443": {"ip": "doh-fail.example.com", "port": "443"},
            "other.domain.invalid:443": {"ip": "other.domain.invalid", "port": "443"},
        }
        scraped_proxyips = {"tw.william.us.ci:443": {"ip": "tw.william.us.ci", "port": "443"}}
        existing_scan_ips = {}
        scraped_scan_ips = {}

        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = os.path.join(tmpdir, "domains.txt")
            with open(manifest, "w", encoding="utf-8") as f:
                f.write("tw.william.us.ci\nall-tomb.example.com\nall-dc.example.com\ndoh-fail.example.com\nother.domain.invalid\n")

            with patch.object(tg_fetch, "PROXYIP_ZIP_URLS", []), \
                 patch.object(tg_fetch, "PROXYIP_TEXT_URLS", []), \
                 patch.object(tg_fetch, "PROXYIP_DOMAINS_FILE", manifest), \
                 patch("tg_fetch.doh_query_dns_records", side_effect=_fake_query), \
                 self.assertLogs("tg-fetch", level="WARNING") as cm:
                tg_fetch.collect_external_proxyips(
                    proxy="",
                    tombstone=tombstone,
                    existing_proxyips=existing_proxyips,
                    scraped_proxyips=scraped_proxyips,
                    existing_scan_ips=existing_scan_ips,
                    scraped_scan_ips=scraped_scan_ips,
                    ip_cache=fake_ip_cache,
                )

        self.assertTrue(any("doh-fail.example.com" in msg for msg in cm.output))
        self.assertNotIn("tw.william.us.ci:443", existing_proxyips)
        self.assertNotIn("tw.william.us.ci:443", scraped_proxyips)
        self.assertIn("203.69.23.30:443", scraped_proxyips)
        # Historical DNS-dropped IP remains preserved
        self.assertIn("125.227.162.252:24159", existing_proxyips)
        # Zero admitted endpoints / DoH failure -> old unexpanded domain rows must stay preserved
        self.assertIn("all-tomb.example.com:443", existing_proxyips)
        self.assertIn("all-dc.example.com:443", existing_proxyips)
        self.assertIn("doh-fail.example.com:443", existing_proxyips)
        self.assertIn("other.domain.invalid:443", existing_proxyips)

    def test_fetch_and_collect_domain_cf_ips_rules_and_merge_preservation(self):
        dns_calls = []

        def _fake_query(domain, record_type="A", timeout=5.0, proxy=""):
            dns_calls.append((domain, record_type))
            if domain == "cf-anycast.example.com" and record_type == "A":
                return ["104.16.1.1"], True, "ok"
            if domain == "cf-byoip.example.com" and record_type == "A":
                return ["45.85.118.10"], True, "ok"
            if domain == "cf-port.example.com" and record_type == "A":
                return ["65.49.233.236"], True, "ok"
            if domain == "cf-plain.example.com" and record_type == "A":
                return ["64.118.155.168"], True, "ok"
            if record_type == "TXT":
                # Use a valid public IP:Port so only protocol semantics (not IP validity) excludes TXT
                return ["218.157.145.120:10912"], True, "ok"
            if domain == "cf-fail.example.com" and record_type == "A":
                return [], False, "TimeoutError: timed out"
            return [], True, "no_records"

        fake_ip_cache = {
            "104.16.1.1": {"asn": "AS13335", "isp": "Cloudflare, Inc.", "net_type": "datacenter", "country": "US"},
            "45.85.118.10": {"asn": "AS209242", "isp": "Cloudflare London LLC", "net_type": "datacenter", "country": "GB"},
            "65.49.233.236": {"asn": "AS25820", "isp": "IT7 Networks Inc", "net_type": "datacenter", "country": "CA"},
            "64.118.155.168": {"asn": "AS138997", "isp": "Eons Data", "net_type": "datacenter", "country": "US"},
            "218.157.145.120": {"asn": "AS4766", "isp": "Korea Telecom", "net_type": "isp", "country": "KR"},
        }
        existing_cf_ips = {
            # Historical Cloudflare IP must be purged by merge_and_save even if previously stored
            "104.16.1.1:443": {
                "ip": "104.16.1.1",
                "port": "443",
                "tls": "true",
                "delay_ms": "12",
                "speed_kbs": "1024",
                "colo": "LAX",
                "cf_location": "北美洲 · LAX",
                "asn": "AS13335 Cloudflare",
                "isp": "Cloudflare, Inc.",
                "fail_count": 0,
                "first_seen": "2026-10-01 06:00:33",
                "channel": "@old_cf",
            },
            "65.49.233.236:8443": {
                "ip": "65.49.233.236",
                "port": "8443",
                "tls": "true",
                "delay_ms": "25",
                "speed_kbs": "15360.5",
                "colo": "YVR",
                "cf_location": "北美洲 · Vancouver",
                "asn": "AS25820 IT7 Networks Inc",
                "isp": "IT7 Networks Inc",
                "fail_count": 1,
                "first_seen": "2026-10-11 06:00:33",
                "channel": "@danfeng_chat",
            },
            # Old non-CF IP no longer returned in DNS must remain in pool for cf_verify.py lifecycle
            "64.118.155.168:443": {
                "ip": "64.118.155.168",
                "port": "443",
                "tls": "true",
                "delay_ms": "61",
                "speed_kbs": "",
                "colo": "SJC",
                "cf_location": "北美洲 · 美国圣何塞",
                "asn": "AS138997 Eons Data",
                "isp": "Eons Data",
                "fail_count": 0,
                "first_seen": "2026-09-22 06:00:33",
                "channel": "@cf-plain.example.com",
            },
            "cf-plain.example.com:443": {"ip": "cf-plain.example.com", "port": "443"},
            "cf-anycast.example.com:443": {"ip": "cf-anycast.example.com", "port": "443"},
            "cf-fail.example.com:443": {"ip": "cf-fail.example.com", "port": "443"},
        }
        existing_proxyips = {
            "cf-plain.example.com:443": {"ip": "cf-plain.example.com", "port": "443"},
        }
        scraped_cf_ips = {}

        with tempfile.TemporaryDirectory() as tmpdir:
            cf_manifest = os.path.join(tmpdir, "domains.txt")
            with open(cf_manifest, "w", encoding="utf-8") as f:
                f.write(
                    "cf-anycast.example.com\n"
                    "cf-byoip.example.com\n"
                    "cf-port.example.com:8443\n"
                    "cf-plain.example.com:80\n"
                    "cf-fail.example.com\n"
                )

            with patch.object(tg_fetch, "CF_IP_DOMAINS_FILE", cf_manifest), \
                 patch("tg_fetch.doh_query_dns_records", side_effect=_fake_query), \
                 patch("tg_fetch.resolve_asn_batch_online"), \
                 patch("tg_fetch.auto_enrich_and_save_asns"), \
                 self.assertLogs("tg-fetch", level="WARNING") as cm:
                tg_fetch.collect_domain_cf_ips(
                    proxy="",
                    tombstone={},
                    existing_cf_ips=existing_cf_ips,
                    scraped_cf_ips=scraped_cf_ips,
                    ip_cache=fake_ip_cache,
                )

        # Cloudflare ingress (CIDR AS13335 and BYOIP AS209242) must be rejected;
        # valid third-party datacenter ASNs stay allowed, and TXT endpoints remain excluded.
        self.assertNotIn("104.16.1.1:443", scraped_cf_ips)
        self.assertNotIn("45.85.118.10:443", scraped_cf_ips)
        self.assertIn("65.49.233.236:8443", scraped_cf_ips)
        self.assertIn("64.118.155.168:80", scraped_cf_ips)
        self.assertNotIn("218.157.145.120:10912", scraped_cf_ips)
        self.assertEqual(scraped_cf_ips["65.49.233.236:8443"]["tls"], "true")
        self.assertEqual(scraped_cf_ips["64.118.155.168:80"]["tls"], "false")
        self.assertEqual(scraped_cf_ips["65.49.233.236:8443"]["channel"], "@cf-port.example.com")
        self.assertTrue(all(rec_type == "A" for _, rec_type in dns_calls))
        self.assertTrue(any("cf-fail.example.com" in msg for msg in cm.output))

        # Bare domain cleanup removes resolved valid domain from cf_ips only, leaves proxyips and unresolved/failed domains
        self.assertNotIn("cf-plain.example.com:443", existing_cf_ips)
        self.assertIn("cf-anycast.example.com:443", existing_cf_ips)
        self.assertIn("cf-fail.example.com:443", existing_cf_ips)
        self.assertIn("cf-plain.example.com:443", existing_proxyips)

        # Verify merge_and_save purges historical CF IPs, preserves verified non-CF metrics,
        # and keeps historical DNS-dropped non-CF IPs
        captured = {}

        def _fake_save(final_proxies, final_cf_ips, final_scan_ips=None, final_proxyips=None, **kwargs):
            captured["cf_ips"] = final_cf_ips

        with tempfile.TemporaryDirectory() as merge_tmpdir:
            tmp_cache_path = os.path.join(merge_tmpdir, "ip_cache.json")
            with open(tmp_cache_path, "w", encoding="utf-8") as f:
                json.dump({}, f)

            repo_cache_abs = os.path.abspath(providers.IP_CACHE_PATH)
            orig_save_ip_cache = providers.save_ip_cache
            save_paths = []

            def _spy_save_ip_cache(cache, filepath="", compact=True):
                save_paths.append(os.path.abspath(filepath or providers.IP_CACHE_PATH))
                return orig_save_ip_cache(cache, filepath=filepath, compact=compact)

            with patch.object(tg_fetch, "DATA_DIR", merge_tmpdir), \
                 patch("providers.save_ip_cache", side_effect=_spy_save_ip_cache), \
                 patch("tg_fetch.load_tombstone", return_value={}), \
                 patch("tg_fetch.auto_enrich_and_save_asns", return_value=0), \
                 patch("tg_fetch.get_session_enriched_asns", return_value=[]), \
                 patch("tg_fetch.save_and_notify", side_effect=_fake_save):
                tg_fetch.merge_and_save(
                    existing_proxies={},
                    scraped_proxies={},
                    existing_cf_ips=existing_cf_ips,
                    scraped_cf_ips=scraped_cf_ips,
                    existing_scan_ips={},
                    scraped_scan_ips={},
                    existing_proxyips={},
                    scraped_proxyips={},
                    edt_unrecorded_asns=[],
                    ip_cache=fake_ip_cache,
                )

            self.assertTrue(all(p != repo_cache_abs for p in save_paths))

        merged_cf = captured["cf_ips"]
        self.assertNotIn("104.16.1.1:443", merged_cf)
        self.assertIn("64.118.155.168:443", merged_cf)
        kept = merged_cf["65.49.233.236:8443"]
        self.assertEqual(kept["delay_ms"], "25")
        self.assertEqual(kept["speed_kbs"], "15360.5")
        self.assertEqual(kept["colo"], "YVR")
        self.assertEqual(kept["cf_location"], "北美洲 · Vancouver")
        self.assertEqual(kept["first_seen"], "2026-10-11 06:00:33")
        self.assertEqual(kept["channel"], "@danfeng_chat")
        self.assertEqual(kept["fail_count"], 1)

    def test_merge_and_save_preserves_existing_proxyip_metrics(self):
        captured = {}

        def _fake_save(
            final_proxies,
            final_cf_ips,
            final_scan_ips=None,
            final_proxyips=None,
            **kwargs,
        ):
            captured["proxyips"] = final_proxyips

        existing_proxyips = {
            "183.101.136.209:443": {
                "ip": "183.101.136.209",
                "port": "443",
                "tls": "true",
                "delay_ms": 489,
                "speed_kbs": 1200,
                "colo": "SEA",
                "cf_location": "Seoul · KR",
                "asn": "AS4766 Korea Telecom",
                "isp": "Korea Telecom",
                "fail_count": 0,
                "first_seen": "2026-10-25 18:30:49",
                "channel": "@orig_channel",
                "net_type": "isp",
                "exit_ip": "183.101.136.209",
                "exit_ipv6": "",
                "exit_asn": "AS4766 Korea Telecom",
                "exit_isp": "Korea Telecom",
            }
        }
        scraped_proxyips = {
            "183.101.136.209:443": {
                "ip": "183.101.136.209",
                "port": "443",
                "tls": "true",
                "delay_ms": 0,
                "speed_kbs": 0,
                "colo": "",
                "cf_location": "韩国",
                "asn": "AS4766 Korea Telecom",
                "isp": "Korea Telecom",
                "fail_count": 0,
                "first_seen": "2026-11-11 14:00:00",
                "channel": "@kr.william.us.ci",
                "net_type": "isp",
                "exit_ip": "",
                "exit_ipv6": "",
                "exit_asn": "",
                "exit_isp": "",
            },
            "218.157.145.120:10912": {
                "ip": "218.157.145.120",
                "port": "10912",
                "tls": "true",
                "delay_ms": 0,
                "speed_kbs": 0,
                "colo": "",
                "cf_location": "韩国",
                "asn": "AS4766 Korea Telecom",
                "isp": "Korea Telecom",
                "fail_count": 0,
                "first_seen": "2026-11-11 14:00:00",
                "channel": "@kr.william.us.ci",
                "net_type": "isp",
                "exit_ip": "",
                "exit_ipv6": "",
                "exit_asn": "",
                "exit_isp": "",
            },
        }
        ip_cache = {
            "183.101.136.209": {"asn": "AS4766", "isp": "Korea Telecom", "net_type": "isp", "country": "KR"},
            "218.157.145.120": {"asn": "AS4766", "isp": "Korea Telecom", "net_type": "isp", "country": "KR"},
        }

        with tempfile.TemporaryDirectory() as merge_tmpdir:
            tmp_cache_path = os.path.join(merge_tmpdir, "ip_cache.json")
            with open(tmp_cache_path, "w", encoding="utf-8") as f:
                json.dump({}, f)

            repo_cache_abs = os.path.abspath(providers.IP_CACHE_PATH)
            orig_save_ip_cache = providers.save_ip_cache
            save_paths = []

            def _spy_save_ip_cache(cache, filepath="", compact=True):
                save_paths.append(os.path.abspath(filepath or providers.IP_CACHE_PATH))
                return orig_save_ip_cache(cache, filepath=filepath, compact=compact)

            with patch.object(tg_fetch, "DATA_DIR", merge_tmpdir), \
                 patch("providers.save_ip_cache", side_effect=_spy_save_ip_cache), \
                 patch("tg_fetch.load_tombstone", return_value={}), \
                 patch("tg_fetch.auto_enrich_and_save_asns", return_value=0), \
                 patch("tg_fetch.get_session_enriched_asns", return_value=[]), \
                 patch("tg_fetch.save_and_notify", side_effect=_fake_save):
                tg_fetch.merge_and_save(
                    existing_proxies={},
                    scraped_proxies={},
                    existing_cf_ips={},
                    scraped_cf_ips={},
                    existing_scan_ips={},
                    scraped_scan_ips={},
                    existing_proxyips=existing_proxyips,
                    scraped_proxyips=scraped_proxyips,
                    edt_unrecorded_asns=[],
                    ip_cache=ip_cache,
                )

            self.assertTrue(all(p != repo_cache_abs for p in save_paths))

        kept = captured["proxyips"]["183.101.136.209:443"]
        self.assertEqual(kept["first_seen"], "2026-10-25 18:30:49")
        self.assertEqual(kept["delay_ms"], 489)
        self.assertEqual(kept["speed_kbs"], 1200)
        self.assertEqual(kept["colo"], "SEA")
        self.assertEqual(kept["channel"], "@orig_channel")
        self.assertEqual(kept["exit_ip"], "183.101.136.209")
        self.assertIn("218.157.145.120:10912", captured["proxyips"])

    def test_fetch_text_proxyips_filters_html_existing_cf_tombstone_and_dual_routes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ip_cache_file = os.path.join(tmpdir, "ip_cache.json")
            with open(ip_cache_file, "w", encoding="utf-8") as f:
                json.dump({}, f)

            existing_proxyips = {
                "42.98.74.174:443": {
                    "ip": "42.98.74.174",
                    "port": "443",
                    "delay_ms": 446,
                    "channel": "@danfeng_chat",
                }
            }
            existing_scan_ips = {
                "119.28.90.161:443": {
                    "ip": "119.28.90.161",
                    "port": "443",
                    "delay_ms": 210,
                    "channel": "@danfeng_chat",
                }
            }
            scraped_proxyips = {}
            scraped_scan_ips = {}
            tombstone = {"43.130.240.100:443": 9999999999}
            ip_cache = {
                "42.200.166.201": {"asn": "AS4760", "isp": "HKT", "net_type": "isp", "country": "HK"},
                "150.109.117.145": {"asn": "AS132203", "isp": "Tencent Cloud", "net_type": "datacenter", "country": "SG"},
                "2407:4b00:6c03::1": {"asn": "AS24165", "isp": "UNION BROADBAND NETWORK", "net_type": "isp", "country": "TW"},
            }

            txt_ok = "\n".join([
                "42.98.74.174:443#🇭🇰 香港 · 中環, HK 12 ms 优",
                "119.28.90.161:443#existing scanip",
                "43.130.240.100:443#tombstoned entry",
                "104.16.1.1:443#cloudflare official",
                "42.200.166.201:10470#🇭🇰 香港, HK 23 ms 优",
                "150.109.117.145:8080#🇸🇬 新加坡 (SG) 37 ms",
                "[2407:4b00:6c03::1]:8443#🇹🇼 台湾 IPv6 39 ms 优",
                "61.222.202.153:443#fresh lookup needed",
                "invalid-line-no-port",
            ])

            def _fake_fetch(url, proxy="", timeout=15):
                if "all.txt" in url:
                    return txt_ok
                if "waf.example" in url:
                    return "<!DOCTYPE html><html><title>Just a moment...</title>1.2.3.4:443</html>"
                raise RuntimeError("connection timeout")

            def _fake_resolve(targets, max_chunk_size=100, persist=True, db_path="", cache_path="", **kwargs):
                disk = providers.load_ip_cache(filepath=cache_path)
                for tgt in targets:
                    if tgt == "61.222.202.153":
                        disk[tgt] = {"asn": "AS3462", "isp": "Chunghwa Telecom HiNet", "net_type": "isp", "country": "TW"}
                if persist and cache_path:
                    providers.save_ip_cache(disk, filepath=cache_path)
                return {t: (disk[t]["asn"], disk[t]["isp"]) for t in targets if t in disk}

            with patch.object(tg_fetch, "DATA_DIR", tmpdir), \
                 patch("tg_fetch.fetch_web_page", side_effect=_fake_fetch), \
                 patch("tg_fetch.resolve_asn_batch_online", side_effect=_fake_resolve), \
                 patch("tg_fetch.auto_enrich_and_save_asns", return_value=0):
                p_cnt, s_cnt, unrec = tg_fetch.fetch_text_proxyips(
                    [
                        "https://776771.xyz/all.txt",
                        "https://waf.example/bad.txt",
                        "https://down.example/timeout.txt",
                    ],
                    proxy="",
                    tombstone=tombstone,
                    scraped_proxyips=scraped_proxyips,
                    scraped_scan_ips=scraped_scan_ips,
                    existing_proxyips=existing_proxyips,
                    existing_scan_ips=existing_scan_ips,
                    ip_cache=ip_cache,
                )

            self.assertEqual(p_cnt, 3)
            self.assertEqual(s_cnt, 1)
            self.assertEqual(unrec, [])
            # Existing and blocked nodes must NOT be added/overwritten
            self.assertNotIn("42.98.74.174:443", scraped_proxyips)
            self.assertNotIn("119.28.90.161:443", scraped_scan_ips)
            self.assertNotIn("43.130.240.100:443", scraped_proxyips)
            self.assertNotIn("43.130.240.100:443", scraped_scan_ips)
            self.assertNotIn("104.16.1.1:443", scraped_scan_ips)
            self.assertNotIn("1.2.3.4:443", scraped_proxyips)
            self.assertNotIn("1.2.3.4:443", scraped_scan_ips)
            # Non-datacenter high-port & IPv6 routed to proxyips with tls="true"
            hk_item = scraped_proxyips["42.200.166.201:10470"]
            self.assertEqual(hk_item["channel"], "@776771.xyz")
            self.assertEqual(hk_item["tls"], "true")
            self.assertEqual(hk_item["net_type"], "isp")
            self.assertEqual(hk_item["exit_ip"], "")
            self.assertIn("2407:4b00:6c03::1:8443", scraped_proxyips)
            self.assertIn("61.222.202.153:443", scraped_proxyips)
            # ip_cache updated in place from online batch resolution
            self.assertIn("61.222.202.153", ip_cache)
            # Datacenter node routed to scan_ips with plain-http port tls="false"
            dc_item = scraped_scan_ips["150.109.117.145:8080"]
            self.assertEqual(dc_item["channel"], "@776771.xyz")
            self.assertEqual(dc_item["tls"], "false")
            self.assertEqual(dc_item["net_type"], "datacenter")

    def test_merge_and_save_preserves_existing_scan_ips_metrics_and_channel(self):
        existing_scan_ips = {
            "119.28.90.161:443": {
                "ip": "119.28.90.161",
                "port": "443",
                "tls": "true",
                "delay_ms": 123,
                "speed_kbs": 4500,
                "colo": "HKG",
                "cf_location": "香港",
                "asn": "AS132203 Tencent Cloud",
                "isp": "Tencent Cloud",
                "fail_count": 1,
                "first_seen": "2026-11-01 08:00:00",
                "channel": "@danfeng_chat",
                "exit_ip": "119.28.90.161",
                "exit_asn": "AS132203 Tencent Cloud",
                "exit_isp": "Tencent Cloud",
            }
        }
        scraped_scan_ips = {
            "119.28.90.161:443": {
                "ip": "119.28.90.161",
                "port": "443",
                "tls": "unknown",
                "delay_ms": 0,
                "speed_kbs": 0,
                "colo": "",
                "cf_location": "",
                "asn": "AS132203 Tencent Cloud",
                "isp": "Tencent Cloud",
                "fail_count": 0,
                "first_seen": "2026-11-17 17:00:00",
                "channel": "@776771.xyz",
                "exit_ip": "",
                "exit_asn": "",
                "exit_isp": "",
            }
        }
        ip_cache = {
            "119.28.90.161": {"asn": "AS132203", "isp": "Tencent Cloud", "net_type": "datacenter", "country": "HK"}
        }
        captured = {}

        def _fake_save(final_proxies, final_cf_ips, final_scan_ips=None, final_proxyips=None, **kwargs):
            captured["scan_ips"] = final_scan_ips

        with tempfile.TemporaryDirectory() as merge_tmpdir:
            with patch.object(tg_fetch, "DATA_DIR", merge_tmpdir), \
                 patch("providers.save_ip_cache", return_value=None), \
                 patch("tg_fetch.load_tombstone", return_value={}), \
                 patch("tg_fetch.auto_enrich_and_save_asns", return_value=0), \
                 patch("tg_fetch.get_session_enriched_asns", return_value=[]), \
                 patch("tg_fetch.save_and_notify", side_effect=_fake_save):
                tg_fetch.merge_and_save(
                    existing_proxies={},
                    scraped_proxies={},
                    existing_cf_ips={},
                    scraped_cf_ips={},
                    existing_scan_ips=existing_scan_ips,
                    scraped_scan_ips=scraped_scan_ips,
                    existing_proxyips={},
                    scraped_proxyips={},
                    edt_unrecorded_asns=[],
                    ip_cache=ip_cache,
                )

        kept = captured["scan_ips"]["119.28.90.161:443"]
        self.assertEqual(kept["fail_count"], 1)
        self.assertEqual(kept["delay_ms"], 123)
        self.assertEqual(kept["speed_kbs"], 4500)
        self.assertEqual(kept["channel"], "@danfeng_chat")
        self.assertEqual(kept["tls"], "true")
        self.assertEqual(kept["colo"], "HKG")
        self.assertEqual(kept["exit_ip"], "119.28.90.161")

    def test_channel_tag_and_json_source_grouping(self):
        self.assertEqual(
            tg_fetch._channel_tag_for_url("https://zip.cm.edu.kg.cmliussss.net/all.json"),
            "@cmliussss_all",
        )
        self.assertEqual(
            tg_fetch._channel_tag_for_url("https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json"),
            "@Xiaobei09/proxyip",
        )
        self.assertEqual(
            tg_fetch._channel_tag_for_url("https://github.cmliussss.net/raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json"),
            "@Xiaobei09/proxyip",
        )
        self.assertEqual(
            tg_fetch._channel_tag_for_url("https://cdn.jsdelivr.net/gh/Xiaobei09/proxyip@main/data/valid/all.json"),
            "@Xiaobei09/proxyip",
        )
        self.assertEqual(
            tg_fetch._channel_tag_for_url("https://ghfast.top/https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json"),
            "@Xiaobei09/proxyip",
        )
        self.assertEqual(
            tg_fetch._channel_tag_for_url("https://776771.xyz/all.txt"),
            "@776771.xyz",
        )
        self.assertEqual(
            tg_fetch._channel_tag_for_url("https://example.invalid/all.json"),
            "@example.invalid",
        )

        grouped = tg_fetch._group_proxyip_json_sources([
            "https://zip.cm.edu.kg.cmliussss.net/all.json",
            "https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json",
            "https://github.cmliussss.net/raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json",
            "https://ghfast.top/https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json",
            "https://cdn.jsdelivr.net/gh/Xiaobei09/proxyip@main/data/valid/all.json",
            "https://github.cmliussss.net/raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json",
            "https://raw.githubusercontent.com/example/proxyip/main/us.json",
            "https://raw.githubusercontent.com/example/proxyip/main/jp.json",
        ])
        self.assertEqual(len(grouped), 4)
        self.assertEqual(grouped[0][0], "@cmliussss_all")
        self.assertEqual(len(grouped[0][1]), 1)
        self.assertEqual(grouped[1][0], "@Xiaobei09/proxyip")
        self.assertEqual(len(grouped[1][1]), 4)
        self.assertEqual(grouped[2], ("@example/proxyip", ["https://raw.githubusercontent.com/example/proxyip/main/us.json"]))
        self.assertEqual(grouped[3], ("@example/proxyip", ["https://raw.githubusercontent.com/example/proxyip/main/jp.json"]))

    def test_fetch_zip_proxyips_xiaobei_high_purity_filtering_and_field_extraction(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ip_cache_file = os.path.join(tmpdir, "ip_cache.json")
            with open(ip_cache_file, "w", encoding="utf-8") as f:
                json.dump({}, f)

            feed = [
                # Filtered out before resolution: DC / PROXY / low-rep RES V6 / unclassified type=None
                {"ip": "45.85.119.127", "port": 443, "type": "DC", "family": "V4", "rep": 99, "cn": True},
                {"ip": "1.2.3.4", "port": 443, "type": "PROXY", "family": "V4", "rep": 99, "cn": True},
                {"ip": "49.238.238.177", "port": 443, "type": None, "family": "V4", "real_exit": None},
                {"ip": "200.1.2.3", "port": 443, "type": "RES", "family": "V6", "rep": 80, "cn": True,
                 "real_exit": {"v4": "200.1.2.3", "v6": "200.1.2.3"}},
                # Existing / tombstoned -> must be skipped without online lookup
                {"ip": "42.98.74.174", "port": 443, "type": "RES", "family": "V4", "exit": "HK",
                 "real_exit": {"v4": "42.98.74.174", "v6": "42.98.74.174"}},
                {"ip": "43.130.240.100", "port": 443, "type": "RES", "family": "V4", "exit": "JP",
                 "real_exit": {"v4": "43.130.240.100", "v6": "43.130.240.100"}},
                # Cloudflare WARP exit -> rejected at CF filter
                {"ip": "9.9.9.10", "port": 443, "type": "RES", "family": "V6", "rep": 97, "cn": True,
                 "real_exit": {"v4": "2a09:bac5:1::1", "v6": "2a09:bac5:1::1"}},
                # High-rep RES V6 whose IPv6 exit is VPS datacenter -> rejected by exit-first gate
                {"ip": "208.68.180.226", "port": 443, "type": "RES", "family": "V6", "rep": 96, "cn": True,
                 "cc": "US", "exit": "US",
                 "real_exit": {"v4": "2a0c:9a40:8aa2:12ea::", "v6": "2a0c:9a40:8aa2:12ea::", "geo": {"country": "US", "colo": "LAX"}}},
                # Valid high-rep RES V6 residential exit with cc="ALL" -> admitted cleanly without "ALL" leakage
                {"ip": "24.63.24.17", "port": 443, "type": "RES", "family": "V6", "rep": 97, "cn": True,
                 "cc": "ALL", "exit": "US", "latency_ms": 180, "speed_mbps": 5.5,
                 "real_exit": {"v4": "2601:19b:80:841::1", "v6": "2601:19b:80:841::1"}},
                # First duplicate lacks real_exit; second backfills TW EDU/GOV IPv4 exit (with real_exit.v6 carrying IPv4 bug)
                {"ip": "64.110.100.232", "port": 8443, "type": "RES", "family": "V4", "rep": 96, "cn": True,
                 "cc": "US", "exit": "TW", "real_exit": None},
                {"ip": "64.110.100.232", "port": 8443, "type": "RES", "family": "V4", "cc": "JP", "exit": "TW",
                 "real_exit": {"v4": "210.70.85.61", "v6": "210.70.85.61", "geo": {"country": "TW", "city": "Taipei", "colo": "TPE"}}},
                # Valid MOB V4 with previously unrecorded ISP ASN -> auto-enriched before DC gate and admitted
                {"ip": "86.53.184.138", "port": 443, "type": "MOB", "family": "V4", "cc": "GB", "exit": "GB",
                 "real_exit": {"v4": "86.53.184.138", "v6": "86.53.184.138"}},
            ]

            resolved_meta = {
                "208.68.180.226": {"asn": "AS7922", "isp": "Comcast Cable Communications", "net_type": "isp", "country": "US"},
                "2a0c:9a40:8aa2:12ea::": {"asn": "AS212336", "isp": "ByteVirt", "net_type": "datacenter", "country": "US"},
                "24.63.24.17": {"asn": "AS7922", "isp": "Comcast Cable Communications", "net_type": "isp", "country": "US"},
                "2601:19b:80:841::1": {"asn": "AS7922", "isp": "Comcast Cable Communications", "net_type": "isp", "country": "US"},
                "64.110.100.232": {"asn": "AS132203", "isp": "Tencent Cloud", "net_type": "datacenter", "country": "US"},
                "210.70.85.61": {"asn": "AS1659", "isp": "Taiwan Academic Network", "net_type": "government", "country": "TW"},
                "86.53.184.138": {"asn": "AS499999", "isp": "Vodafone Mobile Test ISP", "net_type": "isp", "country": "GB"},
            }
            queried_targets = []
            enriched_asns = []

            def _fake_resolve(targets, max_chunk_size=100, persist=True, db_path="", cache_path="", **kwargs):
                queried_targets.extend(targets)
                disk = providers.load_ip_cache(filepath=cache_path)
                out = {}
                for t in targets:
                    if t in resolved_meta:
                        meta_ent = dict(resolved_meta[t])
                        if meta_ent.get("country"):
                            providers._record_online_country(t, meta_ent["country"])
                        if persist:
                            disk[t] = meta_ent
                        out[t] = (meta_ent["asn"], meta_ent["isp"])
                if persist and cache_path:
                    providers.save_ip_cache(disk, filepath=cache_path)
                return out

            def _fake_enrich(items, proxy=""):
                enriched_asns.extend(x["asn"] for x in items)
                for x in items:
                    if x["asn"] == "AS499999":
                        providers.ASN_TO_PROVIDER["AS499999"] = "Vodafone Mobile Test ISP"
                        providers.ASN_EXACT_NET_TYPE["AS499999"] = "isp"
                return len(items)

            scraped_proxyips = {}
            ip_cache = {}
            existing_proxyips = {"42.98.74.174:443": {"ip": "42.98.74.174", "port": "443"}}
            tombstone = {"43.130.240.100:443": 9999999999}

            self.assertTrue(tg_fetch._should_keep_json_proxyip_record({"ip": "1.2.3.4", "port": 443}, source_kind="generic"))
            self.assertTrue(tg_fetch._should_keep_json_proxyip_record({"ip": "1.2.3.4", "port": 443, "type": "proxyip"}, source_kind="generic"))
            self.assertFalse(tg_fetch._should_keep_json_proxyip_record({"ip": "1.2.3.4", "port": 443, "type": None}, source_kind="xiaobei09"))

            try:
                with patch.object(tg_fetch, "DATA_DIR", tmpdir), \
                     patch("tg_fetch.fetch_web_page", return_value=json.dumps(feed)), \
                     patch("tg_fetch.resolve_asn_batch_online", side_effect=_fake_resolve), \
                     patch("tg_fetch.auto_enrich_and_save_asns", side_effect=_fake_enrich):
                    added, unrec = tg_fetch.fetch_zip_proxyips(
                        ["https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json"],
                        proxy="",
                        tombstone=tombstone,
                        scraped_proxyips=scraped_proxyips,
                        ip_cache=ip_cache,
                        existing_proxyips=existing_proxyips,
                        existing_scan_ips={},
                    )

                # Filtered DC/PROXY/type=None/low-rep V6 and existing/tombstoned IPs must never be queried online
                for skip_ip in ("45.85.119.127", "1.2.3.4", "49.238.238.177", "200.1.2.3", "42.98.74.174", "43.130.240.100"):
                    self.assertNotIn(skip_ip, queried_targets)
                self.assertIn("AS499999", enriched_asns)
                self.assertEqual(added, 3)
                self.assertEqual(set(scraped_proxyips.keys()), {
                    "24.63.24.17:443",
                    "64.110.100.232:8443",
                    "86.53.184.138:443",
                })
                self.assertNotIn("208.68.180.226:443", scraped_proxyips)
                self.assertNotIn("9.9.9.10:443", scraped_proxyips)

                res_v6 = scraped_proxyips["24.63.24.17:443"]
                self.assertEqual(res_v6["channel"], "@Xiaobei09/proxyip")
                self.assertEqual(res_v6["exit_ip"], "2601:19b:80:841::1")
                self.assertEqual(res_v6["exit_ipv6"], "2601:19b:80:841::1")
                self.assertEqual(res_v6["cf_location"], "美国")
                self.assertNotIn("ALL", res_v6["cf_location"])
                self.assertEqual(res_v6["delay_ms"], 0)
                self.assertEqual(res_v6["speed_kbs"], 0)

                tw_row = scraped_proxyips["64.110.100.232:8443"]
                self.assertEqual(tw_row["exit_ip"], "210.70.85.61")
                self.assertEqual(tw_row["exit_ipv6"], "")  # IPv4-in-v6 bug sanitized
                self.assertEqual(tw_row["colo"], "TPE")
                self.assertIn("台湾", tw_row["cf_location"])
                self.assertTrue(tw_row["asn"].startswith("AS132203"))
                self.assertTrue(tw_row["exit_asn"].startswith("AS1659"))
                self.assertIn(tw_row["net_type"], ("government", "education"))

                # Downstream routing & JSON export compatibility
                is_p, eff_nt = tg_fetch.classify_node_proxyip_or_scan(tw_row, ip_cache)
                self.assertTrue(is_p)
                self.assertIn(eff_nt, ("government", "education"))
                exported = providers.format_proxyip_json_item(tw_row, ip_cache=ip_cache)
                self.assertEqual(exported["clientIp"], "210.70.85.61")
                self.assertEqual(exported["clientIpv6"], "")
                self.assertEqual(exported["country"], "TW")
                self.assertEqual(exported["source"], "@Xiaobei09/proxyip")
                self.assertEqual(len(unrec), 1)
                self.assertEqual(unrec[0]["asn"], "AS499999")
            finally:
                providers.ASN_TO_PROVIDER.pop("AS499999", None)
                providers.ASN_EXACT_NET_TYPE.pop("AS499999", None)

    def test_proxyip_verify_unverified_rescreening_and_stale_exit_overwrite(self):
        complete_cache = {
            "2601:19b:80:841::1": {"asn": "AS7922", "isp": "Comcast", "net_type": "isp", "country": "US"},
            "198.51.100.5": {"asn": "AS212336", "isp": "ByteVirt", "net_type": "datacenter", "country": "US"},
        }
        new_row = {
            "ip": "24.63.24.17",
            "port": "443",
            "delay_ms": 0,
            "fail_count": 0,
            "asn": "AS7922 Comcast",
            "isp": "Comcast",
            "exit_ip": "2601:19b:80:841::1",
            "exit_ipv6": "2601:19b:80:841::1",
            "exit_asn": "AS7922 Comcast",
            "exit_isp": "Comcast",
            "net_type": "isp",
            "channel": "@Xiaobei09/proxyip",
        }
        verified_row = dict(new_row, delay_ms=120)
        self.assertTrue(proxyip_verify._has_complete_profile(new_row, complete_cache))
        self.assertTrue(proxyip_verify._needs_external_exit_verification(new_row, complete_cache))
        self.assertFalse(proxyip_verify._needs_external_exit_verification(verified_row, complete_cache))

        def _fake_worker(endpoint, ip, port, timeout=7.0, token=""):
            return True, 185, "LAX", "ok", False, {
                "exit_ip": "198.51.100.5",
                "exit_ipv6": "",
                "exit_asn": "",
                "exit_isp": "",
                "country": "US",
                "city": "Los Angeles",
            }

        with patch("proxyip_verify._sync_check_proxyip_endpoint", side_effect=_fake_worker):
            checked = asyncio.run(
                proxyip_verify.verify_proxyips(
                    [new_row],
                    concurrency=2,
                    max_fails=3,
                    check_endpoint="https://worker.example.invalid/",
                    check_executor=proxyip_verify.get_check_executor(1),
                    ip_cache=complete_cache,
                )
            )
            proxyip_verify.shutdown_check_executor(wait=True, cancel_futures=False)

        updated = checked[0]
        self.assertEqual(updated["delay_ms"], 185)
        self.assertEqual(updated["exit_ip"], "198.51.100.5")
        self.assertEqual(updated["exit_ipv6"], "")
        self.assertEqual(updated["exit_asn"], "")
        is_p, eff_nt, exit_code, _ = providers.resolve_node_exit_and_net_type(updated, complete_cache)
        self.assertFalse(is_p)
        self.assertEqual(eff_nt, "datacenter")
        self.assertEqual(exit_code, "AS212336")

    def test_fetch_zip_proxyips_generic_json_with_type_field_not_dropped(self):
        generic_feed = [
            {"ip": "24.63.24.17", "port": 443, "type": "proxyip", "asn": "AS7922", "isp": "Comcast Cable Communications"},
            {"ip": "66.51.146.14", "port": 8443, "type": "isp", "asn": "AS12129", "isp": "123.Net, Inc."},
            {"ip": "45.33.10.2", "port": 443, "type": "https", "asn": "AS63949", "isp": "Akamai Connected Cloud"},
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            ip_cache_file = os.path.join(tmpdir, "ip_cache.json")
            with open(ip_cache_file, "w", encoding="utf-8") as f:
                json.dump({}, f)
            scraped_proxyips = {}
            with patch.object(tg_fetch, "DATA_DIR", tmpdir), \
                 patch("tg_fetch.fetch_web_page", return_value=json.dumps(generic_feed)), \
                 patch("tg_fetch.resolve_asn_batch_online", return_value={}), \
                 patch("tg_fetch.auto_enrich_and_save_asns", return_value=0):
                added, _ = tg_fetch.fetch_zip_proxyips(
                    ["https://custom-feed.example.invalid/proxyip.json"],
                    proxy="",
                    tombstone={},
                    scraped_proxyips=scraped_proxyips,
                    ip_cache={},
                )
            self.assertEqual(added, 2)
            self.assertEqual(set(scraped_proxyips.keys()), {"24.63.24.17:443", "66.51.146.14:8443"})
            self.assertNotIn("45.33.10.2:443", scraped_proxyips)

    def test_fetch_zip_proxyips_cmliussss_exit_semantics_error_drop_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ip_cache_file = os.path.join(tmpdir, "ip_cache.json")
            with open(ip_cache_file, "w", encoding="utf-8") as f:
                json.dump({}, f)

            cm_payload = {
                "generated_at": "2026-12-04T12:00:00Z",
                "data": [
                    # Broken /meta 404 item (no asn, no clientIp) -> must be dropped without online lookup
                    {"ip": "31.56.229.229", "port": [443], "meta": {"detail": "Not Found", "_port": 443}},
                    # Dual-hop: cached DC ingress + new non-DC exit (meta.asn is exit ASN) -> MUST be admitted
                    {
                        "ip": "143.42.66.91",
                        "port": [443],
                        "meta": {
                            "hostname": "speed.cloudflare.com",
                            "clientIp": "112.199.233.89",
                            "asn": 4773,
                            "asOrganization": "M1 Ltd",
                            "country": "SG",
                            "city": "Singapore",
                            "colo": {"iata": "SIN"},
                        },
                    },
                    # Dual-hop with uncached ingress & uncached non-DC exit -> ingress asn MUST stay "" (no exit->ingress pollution)
                    {
                        "ip": "203.0.113.10",
                        "port": [8443],
                        "meta": {
                            "hostname": "speed.cloudflare.com",
                            "clientIp": "24.63.24.17",
                            "asn": 7922,
                            "asOrganization": "Comcast Cable Communications, LLC",
                            "country": "US",
                            "city": "Boston",
                            "colo": {"iata": "BOS"},
                        },
                    },
                    # Dual-hop whose meta.asn/exit is known DC, while ingress has unrecorded ASN -> must NOT enrich ingress ASN
                    {
                        "ip": "45.134.48.112",
                        "port": [443],
                        "meta": {
                            "hostname": "speed.cloudflare.com",
                            "clientIp": "45.134.48.99",
                            "asn": 63949,
                            "asOrganization": "Akamai Connected Cloud",
                            "country": "US",
                            "colo": {"iata": "LAX"},
                        },
                    },
                    # Single-hop where meta reports AS174 Cogent while ip_cache says DC -> must be rejected by ip_cache override
                    {
                        "ip": "154.62.226.66",
                        "port": [443],
                        "meta": {
                            "hostname": "speed.cloudflare.com",
                            "clientIp": "154.62.226.66",
                            "asn": 174,
                            "asOrganization": "Cogent Communications, LLC",
                            "country": "ES",
                            "colo": {"iata": "MAD"},
                        },
                    },
                    # Existing verified node -> must be skipped, never overwrite verified colo/cf_location
                    {
                        "ip": "45.88.90.76",
                        "port": [2053],
                        "meta": {
                            "hostname": "speed.cloudflare.com",
                            "clientIp": "45.88.90.76",
                            "asn": 7922,
                            "asOrganization": "Comcast Cable Communications, LLC",
                            "country": "SE",
                            "city": "Stockholm",
                            "colo": {"iata": "ARN"},
                        },
                    },
                    # Same-run TG node already in scraped_proxyips without exit_ip -> should still backfill
                    {
                        "ip": "76.250.141.252",
                        "port": [443],
                        "meta": {
                            "hostname": "speed.cloudflare.com",
                            "clientIp": "2600:1700:dc30:a10::1",
                            "asn": 7018,
                            "asOrganization": "AT&T Enterprises, LLC",
                            "country": "US",
                            "city": "Pewaukee",
                            "colo": {"iata": "STL"},
                        },
                    },
                ],
            }
            ip_cache = {
                "143.42.66.91": {"asn": "AS63949", "isp": "Akamai Connected Cloud", "net_type": "datacenter", "country": "SG"},
                "45.134.48.112": {"asn": "AS499998", "isp": "Unrecorded Ingress Net", "net_type": "isp", "country": "RO"},
                "154.62.226.66": {"asn": "AS214036", "isp": "Ultahost, Inc.", "net_type": "datacenter", "country": "ES"},
            }
            existing_proxyips = {
                "45.88.90.76:2053": {
                    "ip": "45.88.90.76",
                    "port": "2053",
                    "colo": "WAW",
                    "cf_location": "欧洲 · 波兰 · Warsaw",
                    "channel": "@otcjlq",
                    "exit_ip": "45.88.90.76",
                }
            }
            scraped_proxyips = {
                "76.250.141.252:443": {
                    "ip": "76.250.141.252",
                    "port": "443",
                    "tls": "true",
                    "colo": "",
                    "cf_location": "",
                    "asn": "AS7018 AT&T Enterprises, LLC",
                    "isp": "AT&T Enterprises, LLC",
                    "exit_ip": "",
                    "exit_ipv6": "",
                    "exit_asn": "",
                    "exit_isp": "",
                    "channel": "@otcjlq",
                }
            }
            queried_ips = []
            enriched_asns = []

            def _fake_enrich(items, proxy=""):
                enriched_asns.extend(x["asn"] for x in items)
                return 0

            with patch.object(tg_fetch, "DATA_DIR", tmpdir), \
                 patch("tg_fetch.fetch_web_page", return_value=json.dumps(cm_payload)), \
                 patch("tg_fetch.resolve_asn_batch_online", side_effect=lambda targets, **kw: queried_ips.extend(targets) or {}), \
                 patch("tg_fetch.auto_enrich_and_save_asns", side_effect=_fake_enrich):
                added, _ = tg_fetch.fetch_zip_proxyips(
                    ["https://zip.cm.edu.kg.cmliussss.net/all.json"],
                    proxy="",
                    tombstone={},
                    scraped_proxyips=scraped_proxyips,
                    ip_cache=ip_cache,
                    existing_proxyips=existing_proxyips,
                    existing_scan_ips={},
                )

            self.assertEqual(queried_ips, [])
            self.assertNotIn("AS499998", enriched_asns)
            self.assertEqual(added, 2)
            self.assertNotIn("31.56.229.229:443", scraped_proxyips)
            self.assertNotIn("154.62.226.66:443", scraped_proxyips)
            self.assertNotIn("45.88.90.76:2053", scraped_proxyips)

            dual_cached = scraped_proxyips["143.42.66.91:443"]
            self.assertEqual(dual_cached["exit_ip"], "112.199.233.89")
            self.assertTrue(dual_cached["asn"].startswith("AS63949"))
            self.assertTrue(dual_cached["exit_asn"].startswith("AS4773"))
            self.assertEqual(dual_cached["net_type"], "isp")

            dual_uncached = scraped_proxyips["203.0.113.10:8443"]
            self.assertEqual(dual_uncached["asn"], "")
            self.assertEqual(dual_uncached["raw_asn"], "")
            self.assertEqual(dual_uncached["exit_ip"], "24.63.24.17")
            self.assertTrue(dual_uncached["exit_asn"].startswith("AS7922"))

            backfilled = scraped_proxyips["76.250.141.252:443"]
            self.assertEqual(backfilled["exit_ip"], "2600:1700:dc30:a10::1")
            self.assertEqual(backfilled["exit_ipv6"], "2600:1700:dc30:a10::1")
            self.assertEqual(backfilled["colo"], "STL")

    def test_fetch_zip_proxyips_xiaobei_cross_dup_warp_ds_merge_and_cooldown_isolation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ip_cache_file = os.path.join(tmpdir, "ip_cache.json")
            with open(ip_cache_file, "w", encoding="utf-8") as f:
                json.dump({}, f)

            now_ts = int(time.time())
            feed = [
                # Cross-duplicate WARP taint: sibling #1 (DC) has WARP exit, sibling #2 (MOB) has real_exit=None -> MUST reject
                {"ip": "24.63.24.99", "port": 443, "type": "DC", "family": "V6", "rep": 10, "cn": False,
                 "real_exit": {"v4": "2a09:bac5:1::99", "v6": "2a09:bac5:1::99"}},
                {"ip": "24.63.24.99", "port": 443, "type": "MOB", "family": None, "rep": 50, "cn": True,
                 "real_exit": None},
                # V6-first then V4+geo duplicate consolidation -> must keep both exit_ip (v4) & exit_ipv6 & geo, plus prefer cache country
                {"ip": "85.192.40.163", "port": 443, "type": "RES", "family": "V6", "rep": 97, "cn": True,
                 "cc": "ALL", "exit": "DE", "real_exit": {"v4": None, "v6": "2a01:e5c0:48be::2"}},
                {"ip": "85.192.40.163", "port": 443, "type": "RES", "family": "V4", "rep": 50, "cn": True,
                 "cc": "NL", "exit": "DE", "real_exit": {"v4": "85.192.40.163", "v6": None, "geo": {"colo": "AMS"}}},
                # Separate cached-DC exit with uncached public ingress -> must NOT query ingress IP online
                {"ip": "24.63.24.40", "port": 443, "type": "RES", "family": "V4", "rep": 50, "cn": True,
                 "exit": "US", "real_exit": {"v4": "45.33.10.2", "v6": None}},
                # Fresh single-hop DC whose online resolution discovers DC -> must NOT leak into caller ip_cache
                {"ip": "45.33.10.99", "port": 443, "type": "RES", "family": "V4", "rep": 50, "cn": True,
                 "exit": "US", "real_exit": {"v4": "45.33.10.99", "v6": None}},
                # Public IP in cooldown -> must NOT be queried again
                {"ip": "24.63.24.77", "port": 443, "type": "RES", "family": "V4", "rep": 50, "cn": True,
                 "exit": "US", "real_exit": {"v4": "24.63.24.77", "v6": None}},
                # Uncached public failure (not in resolved_meta) -> must record probe_failed_at cooldown
                {"ip": "24.63.24.88", "port": 443, "type": "RES", "family": "V4", "rep": 50, "cn": True,
                 "exit": "US", "real_exit": {"v4": "24.63.24.88", "v6": None}},
            ]
            ip_cache = {
                "45.33.10.2": {"asn": "AS63949", "isp": "Akamai Connected Cloud", "net_type": "datacenter", "country": "US"},
                "24.63.24.77": {"asn": "", "probe_failed_at": now_ts - 60},
            }
            resolved_meta = {
                "85.192.40.163": {"asn": "AS7922", "isp": "Comcast Cable Communications", "net_type": "isp", "country": "NL"},
                "2a01:e5c0:48be::2": {"asn": "AS7922", "isp": "Comcast Cable Communications", "net_type": "isp", "country": "NL"},
                "45.33.10.99": {"asn": "AS63949", "isp": "Akamai Connected Cloud", "net_type": "datacenter", "country": "US"},
            }
            queried_targets = []

            def _fake_resolve(targets, max_chunk_size=100, persist=True, db_path="", cache_path="", **kwargs):
                self.assertFalse(persist)
                queried_targets.extend(targets)
                out = {}
                for t in targets:
                    if t in resolved_meta:
                        m = resolved_meta[t]
                        providers._record_online_country(t, m["country"])
                        out[t] = (m["asn"], m["isp"])
                return out

            scraped_proxyips = {}
            with patch.object(tg_fetch, "DATA_DIR", tmpdir), \
                 patch.object(tg_fetch, "_SESSION_FAILED_IPS", set()), \
                 patch("tg_fetch.fetch_web_page", return_value=json.dumps(feed)), \
                 patch("tg_fetch.resolve_asn_batch_online", side_effect=_fake_resolve), \
                 patch("tg_fetch.auto_enrich_and_save_asns", return_value=0):
                added, _ = tg_fetch.fetch_zip_proxyips(
                    ["https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json"],
                    proxy="",
                    tombstone={},
                    scraped_proxyips=scraped_proxyips,
                    ip_cache=ip_cache,
                )

            self.assertNotIn("24.63.24.99", queried_targets)
            self.assertNotIn("24.63.24.40", queried_targets)
            self.assertNotIn("24.63.24.77", queried_targets)
            self.assertIn("24.63.24.88", queried_targets)
            self.assertEqual(added, 1)
            self.assertEqual(set(scraped_proxyips.keys()), {"85.192.40.163:443"})
            merged = scraped_proxyips["85.192.40.163:443"]
            self.assertEqual(merged["exit_ip"], "85.192.40.163")
            self.assertEqual(merged["exit_ipv6"], "2a01:e5c0:48be::2")
            self.assertEqual(merged["colo"], "AMS")
            self.assertEqual(merged["cf_location"], "荷兰")  # prefers ip_cache country NL over item.exit DE
            self.assertNotIn("45.33.10.99", ip_cache)
            self.assertIn("85.192.40.163", ip_cache)
            self.assertIn("probe_failed_at", ip_cache.get("24.63.24.88", {}))

    def test_resolve_node_exit_and_worker_no_asn_no_forged_exit_asn(self):
        # Empty exit_asn on separate-exit non-DC ingress stays non-DC without forging ingress ASN as exit_code
        row = {
            "ip": "24.63.24.17",
            "port": "443",
            "asn": "AS7922 Comcast",
            "isp": "Comcast",
            "exit_ip": "198.51.100.99",
            "exit_ipv6": "",
            "exit_asn": "",
            "exit_isp": "",
            "net_type": "isp",
        }
        is_p, eff_nt, exit_code, exit_isp = providers.resolve_node_exit_and_net_type(row, ip_cache={})
        self.assertTrue(is_p)
        self.assertEqual(eff_nt, "isp")
        self.assertEqual(exit_code, "")
        self.assertEqual(exit_isp, "")

        with tempfile.TemporaryDirectory() as tmpdir:
            p_csv = os.path.join(tmpdir, "proxyip.csv")
            c_json = os.path.join(tmpdir, "ip_cache.json")
            with open(c_json, "w", encoding="utf-8") as f:
                json.dump({"2601:19b:80:841::1": {"asn": "AS7922", "isp": "Comcast", "net_type": "isp", "country": "US"}}, f)
            with open(p_csv, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.DictWriter(f, fieldnames=proxyip_verify.CSV_FIELDS)
                w.writeheader()
                w.writerow({
                    "ip": "24.63.24.17", "port": "443", "tls": "true", "delay_ms": "0", "speed_kbs": "0",
                    "colo": "LAX", "cf_location": "美国", "asn": "AS7922 Comcast", "isp": "Comcast",
                    "fail_count": "0", "first_seen": "2026-12-04 18:00:00", "channel": "@Xiaobei09/proxyip",
                    "net_type": "isp", "exit_ip": "2601:19b:80:841::1", "exit_ipv6": "2601:19b:80:841::1",
                    "exit_asn": "AS7922 Comcast", "exit_isp": "Comcast",
                })

            class _Args:
                concurrency = 4
                max_fails = 3
                timeout = 4.0
                http_timeout = 3.5
                check_endpoint = "https://worker.example.invalid/"
                check_token = ""
                check_concurrency = 2
                no_notify = True
                dry_run = False
                diag_output = ""

            def _worker_no_asn(endpoint, ip, port, timeout=7.0, token=""):
                return True, 185, "LAX", "ok", False, {
                    "exit_ip": "198.51.100.99", "exit_ipv6": "", "exit_asn": "", "exit_isp": "",
                    "country": "US", "city": "Los Angeles",
                }

            with patch.object(proxyip_verify, "DATA_DIR", tmpdir), \
                 patch.object(proxyip_verify, "PROXYIP_CSV", p_csv), \
                 patch.object(proxyip_verify, "PROXYIP_TXT", os.path.join(tmpdir, "proxyip.txt")), \
                 patch.object(proxyip_verify, "PROXYIP_JSON", os.path.join(tmpdir, "proxyip.json")), \
                 patch.object(proxyip_verify, "PROXYIP_DIR", os.path.join(tmpdir, "proxyip")), \
                 patch.object(proxyip_verify, "SCAN_CSV", os.path.join(tmpdir, "scan_ips.csv")), \
                 patch.object(proxyip_verify, "SCAN_TXT", os.path.join(tmpdir, "scan_ips.txt")), \
                 patch.object(proxyip_verify, "SCAN_DIR", os.path.join(tmpdir, "scan_ips")), \
                 patch("proxyip_verify.load_tombstone", return_value={}), \
                 patch("proxyip_verify.check_proxyip_endpoint_health", return_value=True), \
                 patch("proxyip_verify._sync_check_proxyip_endpoint", side_effect=_worker_no_asn):
                asyncio.run(proxyip_verify.async_main(_Args()))

            with open(p_csv, "r", encoding="utf-8-sig") as f:
                out_rows = list(csv.DictReader(f))
            self.assertEqual(len(out_rows), 1)
            self.assertEqual(out_rows[0]["exit_ip"], "198.51.100.99")
            self.assertEqual(out_rows[0]["exit_asn"], "")
            self.assertEqual(out_rows[0]["net_type"], "isp")
            self.assertEqual(out_rows[0]["delay_ms"], "185")

    def test_proxyip_verify_fallback_keeps_unverified_delay_zero_and_fill_missing_cache_guard(self):
        # 1. Per-node is_net_err=True fallback: unverified row keeps delay_ms=0 so Worker retries next run; verified row updates latency
        cache = {
            "2601:19b:80:841::1": {"asn": "AS7922", "isp": "Comcast", "net_type": "isp", "country": "US"},
            "214.0.0.1": {"asn": "AS214036", "isp": "Ultahost, Inc.", "net_type": "datacenter", "country": "ES"},
        }
        unverified_row = {
            "ip": "24.63.24.17", "port": "443", "delay_ms": 0, "fail_count": 1,
            "asn": "AS7922 Comcast", "isp": "Comcast",
            "exit_ip": "2601:19b:80:841::1", "exit_ipv6": "2601:19b:80:841::1",
            "exit_asn": "AS7922 Comcast", "exit_isp": "Comcast", "net_type": "isp",
        }
        verified_row = {
            "ip": "24.63.24.18", "port": "443", "delay_ms": 95, "fail_count": 0,
            "asn": "AS7922 Comcast", "isp": "Comcast",
            "exit_ip": "", "exit_ipv6": "", "exit_asn": "", "exit_isp": "", "net_type": "isp",
        }

        async def _ok_local(ip, port, **kw):
            return True, 140, "LAX", "ok"

        with patch("proxyip_verify._sync_check_proxyip_endpoint", return_value=(False, 0, "", "worker_http_429", True, {})), \
             patch("proxyip_verify.probe_proxyip", side_effect=_ok_local):
            ex = proxyip_verify.get_check_executor(1)
            asyncio.run(proxyip_verify.verify_proxyips(
                [unverified_row, verified_row],
                concurrency=2,
                max_fails=3,
                check_endpoint="https://w.invalid/",
                check_executor=ex,
                ip_cache=cache,
            ))
            proxyip_verify.shutdown_check_executor(wait=True, cancel_futures=False)

        self.assertEqual(unverified_row["fail_count"], 0)
        self.assertEqual(unverified_row["delay_ms"], 0)
        self.assertEqual(unverified_row["colo"], "LAX")
        self.assertTrue(proxyip_verify._needs_external_exit_verification(unverified_row, cache))
        self.assertEqual(verified_row["delay_ms"], 140)

        # 2. Pure local mode (no check_endpoint, worker_degraded=False) writes delay_ms > 0
        local_only_row = dict(unverified_row, delay_ms=0, fail_count=0)
        with patch("proxyip_verify.probe_proxyip", side_effect=_ok_local):
            asyncio.run(proxyip_verify.verify_proxyips([local_only_row], concurrency=2, max_fails=3, ip_cache=cache))
        self.assertEqual(local_only_row["delay_ms"], 140)

        # 3. async_main: global health-check failure (worker_degraded=True) keeps unverified delay_ms=0,
        #    while Worker success updates missing cache entry & NEVER overwrites authoritative AS214036 with Worker AS174
        with tempfile.TemporaryDirectory() as tmpdir:
            p_csv = os.path.join(tmpdir, "proxyip.csv")
            c_json = os.path.join(tmpdir, "ip_cache.json")
            with open(c_json, "w", encoding="utf-8") as f:
                json.dump(cache, f)
            with open(p_csv, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.DictWriter(f, fieldnames=proxyip_verify.CSV_FIELDS)
                w.writeheader()
                w.writerow({
                    "ip": "24.63.24.17", "port": "443", "tls": "true", "delay_ms": "0", "speed_kbs": "0",
                    "colo": "", "cf_location": "美国", "asn": "AS7922 Comcast", "isp": "Comcast",
                    "fail_count": "0", "first_seen": "2026-12-04 18:00:00", "channel": "@Xiaobei09/proxyip",
                    "net_type": "isp", "exit_ip": "2601:19b:80:841::1", "exit_ipv6": "2601:19b:80:841::1",
                    "exit_asn": "AS7922 Comcast", "exit_isp": "Comcast",
                })

            class _ArgsDegraded:
                concurrency = 2
                max_fails = 3
                timeout = 4.0
                http_timeout = 3.5
                check_endpoint = "https://worker.example.invalid/"
                check_token = ""
                check_concurrency = 2
                no_notify = True
                dry_run = False
                diag_output = ""

            with patch.object(proxyip_verify, "DATA_DIR", tmpdir), \
                 patch.object(proxyip_verify, "PROXYIP_CSV", p_csv), \
                 patch.object(proxyip_verify, "PROXYIP_TXT", os.path.join(tmpdir, "proxyip.txt")), \
                 patch.object(proxyip_verify, "PROXYIP_JSON", os.path.join(tmpdir, "proxyip.json")), \
                 patch.object(proxyip_verify, "PROXYIP_DIR", os.path.join(tmpdir, "proxyip")), \
                 patch.object(proxyip_verify, "SCAN_CSV", os.path.join(tmpdir, "scan_ips.csv")), \
                 patch.object(proxyip_verify, "SCAN_TXT", os.path.join(tmpdir, "scan_ips.txt")), \
                 patch.object(proxyip_verify, "SCAN_DIR", os.path.join(tmpdir, "scan_ips")), \
                 patch("proxyip_verify.load_tombstone", return_value={}), \
                 patch("proxyip_verify.check_proxyip_endpoint_health", return_value=False), \
                 patch("proxyip_verify.probe_proxyip", side_effect=_ok_local):
                asyncio.run(proxyip_verify.async_main(_ArgsDegraded()))

            with open(p_csv, "r", encoding="utf-8-sig") as f:
                degraded_rows = list(csv.DictReader(f))
            self.assertEqual(degraded_rows[0]["delay_ms"], "0")
            self.assertEqual(degraded_rows[0]["colo"], "LAX")

            # Verify Worker fill-missing-only cache behavior & protection against AS174 overwrite
            with open(p_csv, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.DictWriter(f, fieldnames=proxyip_verify.CSV_FIELDS)
                w.writeheader()
                w.writerow({
                    "ip": "64.110.100.232", "port": "8443", "tls": "true", "delay_ms": "0", "speed_kbs": "0",
                    "colo": "", "cf_location": "", "asn": "AS7922 Comcast", "isp": "Comcast",
                    "fail_count": "0", "first_seen": "2026-12-04 18:00:00", "channel": "@Xiaobei09/proxyip",
                    "net_type": "isp", "exit_ip": "", "exit_ipv6": "", "exit_asn": "", "exit_isp": "",
                })
                w.writerow({
                    "ip": "64.110.100.233", "port": "8443", "tls": "true", "delay_ms": "0", "speed_kbs": "0",
                    "colo": "", "cf_location": "", "asn": "AS7922 Comcast", "isp": "Comcast",
                    "fail_count": "0", "first_seen": "2026-12-04 18:00:00", "channel": "@Xiaobei09/proxyip",
                    "net_type": "isp", "exit_ip": "214.0.0.1", "exit_ipv6": "", "exit_asn": "", "exit_isp": "",
                })

            def _worker_cache_test(endpoint, ip, port, timeout=7.0, token=""):
                if ip == "64.110.100.232":
                    return True, 110, "TPE", "ok", False, {
                        "exit_ip": "210.70.85.61", "exit_ipv6": "", "exit_asn": "AS1659", "exit_isp": "Taiwan Academic Network",
                        "country": "TW", "city": "Taipei",
                    }
                return True, 120, "MAD", "ok", False, {
                    "exit_ip": "214.0.0.1", "exit_ipv6": "", "exit_asn": "AS174", "exit_isp": "Cogent Communications",
                    "country": "ES", "city": "Madrid",
                }

            with patch.object(proxyip_verify, "DATA_DIR", tmpdir), \
                 patch.object(proxyip_verify, "PROXYIP_CSV", p_csv), \
                 patch.object(proxyip_verify, "PROXYIP_TXT", os.path.join(tmpdir, "proxyip.txt")), \
                 patch.object(proxyip_verify, "PROXYIP_JSON", os.path.join(tmpdir, "proxyip.json")), \
                 patch.object(proxyip_verify, "PROXYIP_DIR", os.path.join(tmpdir, "proxyip")), \
                 patch.object(proxyip_verify, "SCAN_CSV", os.path.join(tmpdir, "scan_ips.csv")), \
                 patch.object(proxyip_verify, "SCAN_TXT", os.path.join(tmpdir, "scan_ips.txt")), \
                 patch.object(proxyip_verify, "SCAN_DIR", os.path.join(tmpdir, "scan_ips")), \
                 patch("proxyip_verify.load_tombstone", return_value={}), \
                 patch("proxyip_verify.check_proxyip_endpoint_health", return_value=True), \
                 patch("proxyip_verify._sync_check_proxyip_endpoint", side_effect=_worker_cache_test):
                asyncio.run(proxyip_verify.async_main(_ArgsDegraded()))

            persisted = providers.load_ip_cache(filepath=c_json)
            self.assertEqual(persisted["210.70.85.61"]["asn"], "AS1659")
            self.assertEqual(persisted["214.0.0.1"]["asn"], "AS214036")
            with open(p_csv, "r", encoding="utf-8-sig") as f:
                final_p = list(csv.DictReader(f))
            self.assertEqual([r["ip"] for r in final_p], ["64.110.100.232"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
