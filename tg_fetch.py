#!/usr/bin/env python3
"""
TG 频道代理与 Cloudflare 优选 IP 同步工具 (tg_fetch.py)

核心特性：
  1. 【增量持久化】：历史抓取的有效节点与优选 IP 全量保留并自动去重，交由后续质检引擎执行缓冲淘汰。
  2. 【时效覆盖刷新】：同一 host:port 或 ip:port 再次出现时，自动以最新配置与测速数据覆盖刷新。
  3. 【双模驱动架构】：
     - 免登录 Web 模式（默认）：直接抓取公开频道网页预览，无需任何 Telegram API 密钥或账号登录。
     - 官方 API 模式（可选）：配置 TG_API_ID / TG_SESSION_STR 后激活 Telethon MTProto 客户端，解锁频道测速附件与反代池附件自动下载。
  4. 【未收录 ASN 动态发现（模式 A）】：
     自动巡检本次新增节点，遇未在权威对照表中收录的新自治系统时，动态生成 Telegram 卡片提醒并支持一键入库。
"""

from __future__ import annotations

import os
import time
import re
import csv
import sys
import json
import html
import shutil
import logging
import asyncio
import subprocess
import urllib.parse
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

# Windows 事件循环策略
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

START_TIME = time.time()
TZ_BJT = timezone(timedelta(hours=8))

# ================= 配置区域 =================
from providers import (
    load_dotenv,
    safe_int,
    clean_asn,
    canonical_key,
    format_asn_isp,
    send_tg_message,
    ASN_TO_PROVIDER,
    ASN_EXACT_NET_TYPE,
    TG_BOT_TOKEN,
    TG_CHAT_ID,
    format_proxyip_txt,
    format_scan_ips_txt,
    format_proxies_txt,
    save_proxyip_by_country,
    save_proxyip_json,
    save_proxies_by_protocol,
    save_proxies_csv,
    save_scan_ips_by_asn,
    format_diff,
    classify_asn,
    is_asn_recorded,
    _extract_asn_code,
    CF_BASE_CSV_FIELDS,
    SCAN_CSV_FIELDS,
    PROXYIP_CSV_FIELDS,
    resolve_node_exit_and_net_type,
    normalize_timestamp,
    load_tombstone,
    prune_tombstone,
    is_tombstoned,
    load_ip_cache,
    save_ip_cache,
    prune_ip_cache,
    LEGACY_DEFAULT_FIRST_SEEN,
    atomic_writer,
    atomic_write_text,
    atomic_write_json,
    CHECK_PROXYIP_URL,
    probe_check_proxyip_api,
    auto_enrich_and_save_asns,
    get_session_enriched_asns,
    is_channel_or_user_source,
    COUNTRY_NAME_MAP,
    extract_country,
    get_country_code,
    doh_query_dns_records,
    is_valid_public_ip,
    extract_node_host,
    is_cloudflare_asn_or_isp,
    is_cloudflare_ingress,
    is_cloudflare_node,
    rescue_mislabeled_cloudflare_rows,
    resolve_asn_batch_online,
    resolve_authoritative_cache_asn,
    apply_authoritative_ip_cache,
    pop_online_country,
    pop_online_city,
)
from parsers import (
    extract_proxies,
    parse_cf_ip,
    parse_cf_channel_cards,
    parse_cf_csv_content,
    parse_otc_scan_content,
    parse_proxy_attachment_content,
    parse_proxyip_domain_spec,
    parse_proxyip_txt_endpoints,
    is_valid_host,
    is_valid_ipv4,
    is_valid_ipv6,
    extract_ips,
)

# 确保本地 .env 加载
load_dotenv()

TG_API_ID = os.getenv("TG_API_ID") or ""
TG_API_HASH = os.getenv("TG_API_HASH") or ""
TG_SESSION_STR = os.getenv("TG_SESSION_STR") or ""
FETCH_DAYS = int(os.getenv("FETCH_DAYS") or "3")
PROXY = os.getenv("PROXY") or os.getenv("ALL_PROXY") or os.getenv("HTTPS_PROXY") or ""

def _parse_channels(env_name: str, default: list[str]) -> list[str]:
    """
    解析环境变量中的频道列表。
    向后兼容说明：若专属变量（如 PROXY_CHANNELS / CF_IP_CHANNELS）未配置，
    将自动回退至全局 CHANNELS 环境变量；若仍未配置，则使用内置 default 列表。
    """
    raw_val = (os.getenv(env_name) or "").strip()
    if not raw_val and env_name in ("PROXY_CHANNELS", "CF_IP_CHANNELS"):
        raw_val = (os.getenv("CHANNELS") or "").strip()
    if not raw_val:
        return default
    channels = []
    for item in re.split(r"[,;\s]+", raw_val):
        item = item.strip()
        if not item:
            continue
        # 兼容处理各种频道链接形态：https://t.me/s/xxx, https://t.me/xxx, t.me/xxx, @xxx, xxx (L3)
        m = re.match(r"^(?:https?://)?(?:t\.me/)?(?:s/)?@?([A-Za-z0-9_]+)/?$", item)
        if m:
            item = f"@{m.group(1)}"
        elif not item.startswith("@") and not item.startswith("https://"):
            item = f"@{item}"
        if item not in channels:
            channels.append(item)
    return channels if channels else default


PROXY_CHANNELS = _parse_channels("PROXY_CHANNELS", ["@otcjlq", "@danfeng_chat"])
CF_IP_CHANNELS = _parse_channels("CF_IP_CHANNELS", ["@otcjlq", "@danfeng_chat", "@C_CFly"])

DEFAULT_SUB_URLS = [
    "https://sub.cmliussss.net/vpngate?token=20260924233538",
]


def _parse_sub_urls() -> list[str]:
    raw_val = (os.getenv("SUB_URLS") or "").strip()
    if raw_val.lower() in ("none", "off", "disable", "false", "0"):
        return []
    if not raw_val:
        return list(DEFAULT_SUB_URLS)
    urls = []
    for item in re.split(r"[,;\s]+", raw_val):
        item = item.strip()
        if item and item.startswith("http"):
            urls.append(item)
    return urls if urls else list(DEFAULT_SUB_URLS)


SUB_URLS = _parse_sub_urls()

DEFAULT_EDT_PROXY_URLS = {
    "https": [
        "https://github.090227.xyz/raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/https.json",
        "https://github.cmliussss.net/raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/https.json",
        "https://github.cmliussss.com/raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/https.json",
        "https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/https.json",
    ],
    "http": [
        "https://github.090227.xyz/raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/http.json",
        "https://github.cmliussss.net/raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/http.json",
        "https://github.cmliussss.com/raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/http.json",
        "https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/http.json",
    ],
    "socks5": [
        "https://github.090227.xyz/raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/socks5.json",
        "https://github.cmliussss.net/raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/socks5.json",
        "https://github.cmliussss.com/raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/socks5.json",
        "https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/socks5.json",
    ],
}

DEFAULT_EDT_HTTPS_URLS = DEFAULT_EDT_PROXY_URLS["https"]
DEFAULT_EDT_HTTP_URLS = DEFAULT_EDT_PROXY_URLS["http"]
DEFAULT_EDT_SOCKS5_URLS = DEFAULT_EDT_PROXY_URLS["socks5"]


def _parse_edt_mirrors() -> list[str]:
    """从环境变量解析用户配置的镜像加速前缀列表（支持 EDT_MIRRORS / GITHUB_MIRRORS）"""
    raw_val = (os.getenv("EDT_MIRRORS") or os.getenv("GITHUB_MIRRORS") or "").strip()
    if not raw_val or raw_val.lower() in ("none", "off", "disable", "false", "0"):
        return []
    mirrors = []
    for item in re.split(r"[,;\s]+", raw_val):
        item = item.strip().rstrip("/")
        if item and item.startswith(("http://", "https://")):
            mirrors.append(item)
    return mirrors


def _parse_edt_urls_for_proto(proto: str) -> list[str]:
    """
    按协议解析镜像 URL 候选列表，优先采用环境变量输入：
    1. 协议专属完整 URL: EDT_HTTPS_URLS / EDT_HTTP_URLS / EDT_SOCKS5_URLS
    2. 全局通用 URL 列表: EDT_URLS / EDT_PROXY_URLS
    3. 用户自建基址环境变量: EDT_BASE_URLS / EDT_BASE_URL (如 Worker / CDN)
    4. 用户输入的镜像前缀: EDT_MIRRORS / GITHUB_MIRRORS (动态生成多源候选)
    5. 默认开箱即用候选镜像源 (DEFAULT_EDT_PROXY_URLS)
    """
    proto_lower = proto.strip().lower()
    proto_file = f"{proto_lower}.json"
    env_key = f"EDT_{proto_lower.upper()}_URLS"
    raw_val = (os.getenv(env_key) or "").strip()
    if raw_val.lower() in ("none", "off", "disable", "false", "0"):
        return []

    # 1. 协议专属环境变量完整 URL
    if raw_val:
        urls = [item.strip() for item in re.split(r"[,;\s]+", raw_val) if item.strip().startswith("http")]
        if urls:
            return urls

    # 2. 全局通用 URL 列表 (EDT_URLS / EDT_PROXY_URLS)
    global_urls_val = (os.getenv("EDT_URLS") or os.getenv("EDT_PROXY_URLS") or "").strip()
    if global_urls_val and global_urls_val.lower() not in ("none", "off", "disable", "false", "0"):
        matched_urls = []
        for item in re.split(r"[,;\s]+", global_urls_val):
            item = item.strip()
            if item.startswith("http") and proto_file in item.lower():
                matched_urls.append(item)
        if matched_urls:
            return matched_urls

    # 3. 用户自建基址环境变量 (EDT_BASE_URLS / EDT_BASE_URL)
    base_val = (os.getenv("EDT_BASE_URLS") or os.getenv("EDT_BASE_URL") or "").strip()
    if base_val and base_val.lower() not in ("none", "off", "disable", "false", "0"):
        base_urls = []
        for item in re.split(r"[,;\s]+", base_val):
            item = item.strip().rstrip("/")
            if item.startswith("http"):
                base_urls.append(f"{item}/{proto_file}")
        if base_urls:
            return base_urls

    # 4. 用户配置的镜像加速前缀环境变量 (EDT_MIRRORS / GITHUB_MIRRORS)
    user_mirrors = _parse_edt_mirrors()
    if user_mirrors:
        built_urls = []
        for m in user_mirrors:
            if "raw.githubusercontent.com" in m:
                built_urls.append(f"{m}/EDT-Pages/Proxy-List/main/data/{proto_file}")
            else:
                built_urls.append(f"{m}/raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/{proto_file}")
        official_url = f"https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data/{proto_file}"
        if official_url not in built_urls:
            built_urls.append(official_url)
        return built_urls

    # 5. 默认开箱即用候选源
    return list(DEFAULT_EDT_PROXY_URLS.get(proto_lower, []))


def _parse_edt_https_urls() -> list[str]:
    return _parse_edt_urls_for_proto("https")


def _parse_edt_http_urls() -> list[str]:
    return _parse_edt_urls_for_proto("http")


def _parse_edt_socks5_urls() -> list[str]:
    return _parse_edt_urls_for_proto("socks5")


EDT_HTTPS_URLS = _parse_edt_https_urls()
EDT_HTTP_URLS = _parse_edt_http_urls()
EDT_SOCKS5_URLS = _parse_edt_socks5_urls()

DEFAULT_PROXIFLY_HTTPS_URLS = [
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.json",
    "https://ghfast.top/https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.json",
    "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/https/data.json",
]


def _parse_url_list_env(env_names: tuple[str, ...], default: list[str]) -> list[str]:
    for name in env_names:
        raw_val = (os.getenv(name) or "").strip()
        if raw_val:
            if raw_val.lower() in ("none", "off", "disable", "false", "0"):
                return []
            return [u.strip() for u in re.split(r"[,;\s]+", raw_val) if u.strip().startswith("http")]
    return list(default)


def _parse_proxifly_https_urls() -> list[str]:
    return _parse_url_list_env(("PROXIFLY_HTTPS_URLS", "PROXIFLY_HTTPS_URL"), DEFAULT_PROXIFLY_HTTPS_URLS)


PROXIFLY_HTTPS_URLS = _parse_proxifly_https_urls()

DEFAULT_MONOSANS_SOCKS5_URLS = [
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json",
    "https://cdn.jsdelivr.net/gh/monosans/proxy-list@main/proxies.json",
    "https://ghfast.top/https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json",
    "https://github.090227.xyz/raw.githubusercontent.com/monosans/proxy-list/main/proxies.json",
]

DEFAULT_MAXIMILIANFEIX_SOCKS5_URLS = [
    "https://raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/proxies.json",
    "https://cdn.jsdelivr.net/gh/maximilianfeix/free-proxy-list@main/proxies.json",
    "https://ghfast.top/https://raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/proxies.json",
    "https://github.090227.xyz/raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/proxies.json",
]

MONOSANS_SOCKS5_URLS = _parse_url_list_env(
    ("MONOSANS_SOCKS5_URLS", "MONOSANS_SOCKS5_URL"),
    DEFAULT_MONOSANS_SOCKS5_URLS,
)
MAXIMILIANFEIX_SOCKS5_URLS = _parse_url_list_env(
    ("MAXIMILIANFEIX_SOCKS5_URLS", "MAXIMILIANFEIX_SOCKS5_URL"),
    DEFAULT_MAXIMILIANFEIX_SOCKS5_URLS,
)

DEFAULT_PROXYGENERATOR_HTTPS_URLS = [
    "https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/ALL/all.json",
    "https://cdn.jsdelivr.net/gh/proxygenerator1/ProxyGenerator@main/ALL/all.json",
    "https://ghfast.top/https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/ALL/all.json",
    "https://github.090227.xyz/raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/ALL/all.json",
]

DEFAULT_CBX2JUN_HTTPS_URLS = [
    "https://raw.githubusercontent.com/CB-X2-Jun/proxy-lists/main/public/proxies.json",
    "https://cdn.jsdelivr.net/gh/CB-X2-Jun/proxy-lists@main/public/proxies.json",
    "https://ghfast.top/https://raw.githubusercontent.com/CB-X2-Jun/proxy-lists/main/public/proxies.json",
    "https://github.090227.xyz/raw.githubusercontent.com/CB-X2-Jun/proxy-lists/main/public/proxies.json",
]

PROXYGENERATOR_HTTPS_URLS = _parse_url_list_env(
    ("PROXYGENERATOR_HTTPS_URLS", "PROXYGENERATOR_HTTPS_URL"),
    DEFAULT_PROXYGENERATOR_HTTPS_URLS,
)
CBX2JUN_HTTPS_URLS = _parse_url_list_env(
    ("CBX2JUN_HTTPS_URLS", "CBX2JUN_HTTPS_URL"),
    DEFAULT_CBX2JUN_HTTPS_URLS,
)

DEFAULT_PROXYIP_ZIP_URLS = [
    "https://zip.cm.edu.kg.cmliussss.net/all.json",
    "https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json",
    "https://github.cmliussss.net/raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json",
]


def _parse_proxyip_zip_urls() -> list[str]:
    return _parse_url_list_env(("PROXYIP_ZIP_URLS", "PROXYIP_ZIP_URL"), DEFAULT_PROXYIP_ZIP_URLS)


PROXYIP_ZIP_URLS = _parse_proxyip_zip_urls()

DEFAULT_PROXYIP_TEXT_URLS = [
    "https://776771.xyz/all.txt",
]


def _parse_proxyip_text_urls() -> list[str]:
    return _parse_url_list_env(("PROXYIP_TEXT_URLS", "PROXYIP_TEXT_URL"), DEFAULT_PROXYIP_TEXT_URLS)


PROXYIP_TEXT_URLS = _parse_proxyip_text_urls()

DATA_DIR = "data"
OUTPUT_PROXY_FILE = os.path.join(DATA_DIR, "proxies.txt")
OUTPUT_PROXIES_CSV = os.path.join(DATA_DIR, "proxies.csv")
OUTPUT_PROXIES_DIR = os.path.join(DATA_DIR, "proxies")
OUTPUT_CF_FILE = os.path.join(DATA_DIR, "cf_ips.csv")
OUTPUT_CF_TXT = os.path.join(DATA_DIR, "cf_ips.txt")

# 扫描文件/附件提取的批量优选 IP 独立保存文件（与单条 IP 隔离，按 ASN 分组）
OUTPUT_SCAN_FILE = os.path.join(DATA_DIR, "scan_ips.csv")
OUTPUT_SCAN_TXT = os.path.join(DATA_DIR, "scan_ips.txt")
OUTPUT_SCAN_DIR = os.path.join(DATA_DIR, "scan_ips")

# 反代 ProxyIP 专属保存文件（独立反代池，供 edgetunnel / Workers 等使用）
OUTPUT_PROXYIP_FILE = os.path.join(DATA_DIR, "proxyip.csv")
OUTPUT_PROXYIP_TXT = os.path.join(DATA_DIR, "proxyip.txt")
OUTPUT_PROXYIP_JSON = os.path.join(DATA_DIR, "proxyip.json")
OUTPUT_PROXYIP_DIR = os.path.join(DATA_DIR, "proxyip")
PROXYIP_DOMAINS_FILE = os.path.join(OUTPUT_PROXYIP_DIR, "domains.txt")
CF_IP_DIR = os.path.join(DATA_DIR, "cf_ips")
CF_IP_DOMAINS_FILE = os.path.join(CF_IP_DIR, "domains.txt")
CF_TLS_PORTS = frozenset({443, 8443, 2053, 2083, 2087, 2096})
_PLAIN_HTTP_PORTS = frozenset({80, 8080, 8880, 2052, 2082, 2086, 2095})
FETCH_STATS_FILE = os.path.join(DATA_DIR, ".fetch_stats.json")


def _ip_cache_path() -> str:
    """动态解析当前 DATA_DIR 下的持久化 IP 缓存路径（便于测试隔离 DATA_DIR）"""
    return os.path.join(DATA_DIR, "ip_cache.json")


# ============================================



CF_CSV_FIELDS = CF_BASE_CSV_FIELDS

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("tg-fetch")


def get_system_proxy() -> str:
    """自动获取代理：优先环境变量，Windows 下自动探测系统代理"""
    if PROXY:
        return PROXY
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
                enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
                if enabled:
                    server, _ = winreg.QueryValueEx(key, "ProxyServer")
                    if server:
                        if "10808" in server:
                            return f"socks5h://{server}"
                        elif not server.startswith("http"):
                            return f"http://{server}"
                        return server
        except Exception:
            pass
    return ""

# 核心解析函数 (is_valid_host, extract_proxies, parse_cf_ip, parse_cf_csv_content,
# parse_otc_scan_content, parse_proxy_attachment_content) 已提取至 parsers.py 维护


def classify_node_proxyip_or_scan(item: dict, ip_cache: dict) -> tuple[bool, str]:
    """
    终审判定节点归属 ProxyIP 还是扫描机房池（Scan IPs）：
    委托 providers.resolve_node_exit_and_net_type 单一真相源（出口即正义 + 三级权威 ASN 库实时核算优先于缓存旧标签），
    并在解析出明确出口 ASN 时原地回填 exit_asn / exit_isp，确保跨池流转与 17 列落盘零信息丢失。
    返回: (is_proxyip, effective_net_type)
    """
    is_p, eff_nt, exit_code, exit_isp = resolve_node_exit_and_net_type(item, ip_cache)
    if exit_code:
        item["exit_asn"] = format_asn_isp(exit_code, exit_isp)
        item["exit_isp"] = exit_isp
    else:
        # 清洗非法占位字符串 (如 "AS_UNKNOWN", "-", "AS0")
        if _extract_asn_code(item.get("exit_asn"), item.get("exit_isp")) == "":
            item["exit_asn"] = ""
            item["exit_isp"] = ""
    return is_p, eff_nt


VERIFY_LABELED_CHANNELS = frozenset({"@otcjlq", "@danfeng_chat", "@danfeng2", "@cmliussss_all"})
_ASN_PROBE_BUDGET_DEFAULT = 2000
_ASN_PROBE_P1_BUDGET_DEFAULT = 6000
_ASN_PROBE_RETRY_COOLDOWN = 7 * 86400  # 与墓地 7 天周期对齐：近期反查失败节点冷却期内不再重复探测
_ASN_PROBE_BUDGET: dict[str, int | None] = {
    "p1_remaining": _ASN_PROBE_P1_BUDGET_DEFAULT,
    "remaining": _ASN_PROBE_BUDGET_DEFAULT,
    "total_remaining": None,
}
_SESSION_FAILED_IPS: set[str] = set()


def _reset_asn_probe_budget(
    limit: int | None = None,
    p1_limit: int | None = None,
) -> None:
    """
    重置单轮抓取的在线 ASN 探测预算与同轮失败去重集合：
    - 默认无参调用：启用双池独立配额（P1 新抓缺失 6000 + P2/P3/P4 复核回补 2000）；
    - 仅传 `limit`：设为单轮全池硬上限（优先供给 P1，余量再给 P2/P3/P4）；
    - 显式传入 `p1_limit`：分别为 P1 与 P2/P3/P4 指定独立上限。
    """
    if limit is None and p1_limit is None:
        _ASN_PROBE_BUDGET["p1_remaining"] = _ASN_PROBE_P1_BUDGET_DEFAULT
        _ASN_PROBE_BUDGET["remaining"] = _ASN_PROBE_BUDGET_DEFAULT
        _ASN_PROBE_BUDGET["total_remaining"] = None
    elif p1_limit is None:
        cap = max(0, int(limit or 0))
        _ASN_PROBE_BUDGET["p1_remaining"] = cap
        _ASN_PROBE_BUDGET["remaining"] = cap
        _ASN_PROBE_BUDGET["total_remaining"] = cap
    else:
        eff_other = max(0, int(_ASN_PROBE_BUDGET_DEFAULT if limit is None else limit))
        eff_p1 = max(0, int(p1_limit))
        _ASN_PROBE_BUDGET["p1_remaining"] = eff_p1
        _ASN_PROBE_BUDGET["remaining"] = eff_other
        _ASN_PROBE_BUDGET["total_remaining"] = None
    _SESSION_FAILED_IPS.clear()


def _is_in_probe_cooldown(ip_cache: dict, ip: str, now_ts: int) -> bool:
    """近期（<_ASN_PROBE_RETRY_COOLDOWN）在线反查失败的 IP 本轮直接跳过，避免消耗后续配额。"""
    if not isinstance(ip_cache, dict) or not ip:
        return False
    entry = ip_cache.get(ip)
    if not isinstance(entry, dict):
        entry = ip_cache.get(ip.lower())
    if not isinstance(entry, dict):
        return False
    failed_at = entry.get("probe_failed_at")
    if isinstance(failed_at, bool) or not isinstance(failed_at, (int, float)):
        return False
    return 0 <= now_ts - int(failed_at) < _ASN_PROBE_RETRY_COOLDOWN


def _extract_row_ingress_code(row: dict) -> str:
    """统一提取行内当前有效入口 AS 编号（兼容含 raw_asn 的解析行与 CSV 加载行）。"""
    return _extract_asn_code(row.get("raw_asn") or row.get("asn"), row.get("isp")) or ""


def _sort_tier_by_never_failed_first(ips: list[str], ip_cache: dict) -> list[str]:
    """同一优先级队列内排序：从未失败的 IP 优先于曾记录 probe_failed_at 的 IP。"""
    fresh: list[str] = []
    retried: list[str] = []
    for ip in ips:
        entry = ip_cache.get(ip) if isinstance(ip_cache, dict) else None
        if isinstance(entry, dict) and entry.get("probe_failed_at"):
            retried.append(ip)
        else:
            fresh.append(ip)
    return fresh + retried


def _apply_row_hint_fallback(row: dict) -> None:
    """仅当入口仍无有效 ASN 且不存在独立出口时，消费解析阶段降级保存的 asn_hint / isp_hint 兜底。"""
    hint_asn = _extract_asn_code(row.pop("asn_hint", ""), "") or ""
    hint_isp_raw = str(row.pop("isp_hint", "") or "").strip()
    if not hint_asn or _extract_row_ingress_code(row):
        return
    ing_ip = str(row.get("ip") or "").strip()
    ex_ip = str(row.get("exit_ip") or "").strip()
    if ex_ip and ing_ip and ex_ip != ing_ip:
        return
    hint_isp = hint_isp_raw or ASN_TO_PROVIDER.get(hint_asn, "")
    if "raw_asn" in row:
        row["raw_asn"] = hint_asn
    row["isp"] = hint_isp
    row["asn"] = format_asn_isp(hint_asn, hint_isp)
    if not ex_ip or ex_ip == ing_ip:
        if not _extract_asn_code(row.get("exit_asn"), row.get("exit_isp")):
            row["exit_asn"] = hint_asn
            row["exit_isp"] = hint_isp


def _targeted_asn_probe(
    newly_scraped_rows: list[dict],
    ip_cache: dict[str, dict],
    *,
    existing_rows: list[dict] | None = None,
    cache_path: str = "",
    persist: bool = False,
    apply_hints: bool = True,
    include_whitelist: bool = True,
) -> tuple[bool, dict[str, tuple[str, str]]]:
    """
    统一靶向在线 ASN 探测与权威缓存回填引擎（覆盖附件实时抓取、正文单条与历史全量数据）：
    - Step A: 先对所有行执行权威 ip_cache 入/出口回填（含非 Cloudflare 错标纠偏）
    - Step B: P1(新抓缺失/哨兵，全频道) 与 P2(新抓白名单有标未缓存) > P3(历史缺失/哨兵) > P4(历史白名单有标未缓存)
              严格收集合法公网 IP；队列内从未失败者优先于 probe_failed_at 历史失败者；P1 与 P2/P3/P4 分池限额避免单附件大文件饿死后续频道与存量回补
    - Step C: 在线批量反查仅写命中结果与负缓存时间戳，失败绝不覆写既有标签；最后消费剩余未解析行 hint 兜底
    返回 `(ip_cache_dirty, probed_asn_map)`。
    """
    dirty = False
    resolved_map: dict[str, tuple[str, str]] = {}
    new_list = [r for r in (newly_scraped_rows or []) if isinstance(r, dict)]
    old_list = [r for r in (existing_rows or []) if isinstance(r, dict)]
    all_rows = new_list + old_list

    if not all_rows:
        return False, resolved_map

    for row in all_rows:
        ing_ip = str(row.get("ip") or "").strip()
        apply_authoritative_ip_cache(row, ing_ip, ip_cache, update_raw_asn=("raw_asn" in row))

    p1_ips: list[str] = []
    p2_ips: list[str] = []
    p3_ips: list[str] = []
    p4_ips: list[str] = []
    queued: set[str] = set()
    now_ts = int(time.time())

    def _enqueue_ip(
        ip: str,
        is_wl: bool,
        is_missing: bool,
        missing_q: list[str],
        whitelist_q: list[str],
    ) -> None:
        if not is_valid_public_ip(ip) or ip in queued or ip in _SESSION_FAILED_IPS:
            return
        if _is_in_probe_cooldown(ip_cache, ip, now_ts):
            return
        if resolve_authoritative_cache_asn(ip_cache, ip)[0]:
            return
        if is_missing:
            queued.add(ip)
            missing_q.append(ip)
        elif is_wl:
            queued.add(ip)
            whitelist_q.append(ip)

    def _enqueue_group(rows: list[dict], missing_q: list[str], whitelist_q: list[str]) -> None:
        for row in rows:
            ch = str(row.get("channel") or "").strip().lower()
            is_wl = include_whitelist and (ch in VERIFY_LABELED_CHANNELS)

            ing_ip = str(row.get("ip") or "").strip()
            ex_ip = str(row.get("exit_ip") or "").strip()
            ing_code = _extract_row_ingress_code(row)
            ex_code = _extract_asn_code(row.get("exit_asn"), row.get("exit_isp"))
            suspect_cross = bool(
                ex_ip
                and ing_ip
                and ex_ip != ing_ip
                and ing_code
                and ex_code
                and ing_code == ex_code
                and not resolve_authoritative_cache_asn(ip_cache, ing_ip)[0]
            )
            _enqueue_ip(ing_ip, is_wl, (not ing_code) or suspect_cross, missing_q, whitelist_q)

            _enqueue_ip(
                ex_ip,
                is_wl,
                not ex_code,
                missing_q,
                whitelist_q,
            )

    _enqueue_group(new_list, p1_ips, p2_ips)
    _enqueue_group(old_list, p3_ips, p4_ips)

    p1_ordered = _sort_tier_by_never_failed_first(p1_ips, ip_cache)
    other_ordered = (
        _sort_tier_by_never_failed_first(p2_ips, ip_cache)
        + _sort_tier_by_never_failed_first(p3_ips, ip_cache)
        + _sort_tier_by_never_failed_first(p4_ips, ip_cache)
    )

    total_rem = _ASN_PROBE_BUDGET.get("total_remaining")
    if total_rem is not None:
        cap = max(0, int(total_rem))
        to_probe = (p1_ordered + other_ordered)[:cap]
        if to_probe:
            _ASN_PROBE_BUDGET["total_remaining"] = max(0, cap - len(to_probe))
    else:
        p1_rem = max(0, int(_ASN_PROBE_BUDGET.get("p1_remaining") or 0))
        other_rem = max(0, int(_ASN_PROBE_BUDGET.get("remaining") or 0))
        to_probe_p1 = p1_ordered[:p1_rem]
        to_probe_other = other_ordered[:other_rem]
        to_probe = to_probe_p1 + to_probe_other
        if to_probe_p1:
            _ASN_PROBE_BUDGET["p1_remaining"] = max(0, p1_rem - len(to_probe_p1))
        if to_probe_other:
            _ASN_PROBE_BUDGET["remaining"] = max(0, other_rem - len(to_probe_other))

    if to_probe:
        probe_asn_map = resolve_asn_batch_online(
            to_probe,
            persist=persist,
            cache_path=cache_path or _ip_cache_path(),
        ) or {}

        for p_ip in to_probe:
            res_pair = probe_asn_map.get(p_ip)
            p_asn = _extract_asn_code(res_pair[0] if res_pair else "", "") or ""
            if p_asn:
                p_isp = (res_pair[1] if res_pair and len(res_pair) > 1 else "") or ASN_TO_PROVIDER.get(p_asn, "")
                existing_entry = ip_cache.get(p_ip) if isinstance(ip_cache.get(p_ip), dict) else {}
                raw_p_country = pop_online_country(p_ip) or existing_entry.get("country", "")
                p_country = get_country_code(raw_p_country) or existing_entry.get("country", "")
                p_city = pop_online_city(p_ip) or existing_entry.get("city", "")
                new_entry = {
                    "asn": p_asn,
                    "isp": p_isp,
                    "net_type": ASN_EXACT_NET_TYPE.get(p_asn) or classify_asn(p_asn, p_isp),
                    "country": p_country,
                }
                if p_city:
                    new_entry["city"] = p_city
                ip_cache[p_ip] = new_entry
                resolved_map[p_ip] = (p_asn, p_isp)
                dirty = True
            else:
                _SESSION_FAILED_IPS.add(p_ip)
                if not resolve_authoritative_cache_asn(ip_cache, p_ip)[0]:
                    existing_entry = dict(ip_cache.get(p_ip)) if isinstance(ip_cache.get(p_ip), dict) else {}
                    existing_entry.setdefault("asn", "")
                    existing_entry["probe_failed_at"] = now_ts
                    ip_cache[p_ip] = existing_entry
                    dirty = True

        if resolved_map:
            for row in all_rows:
                ing_ip = str(row.get("ip") or "").strip()
                if ing_ip in resolved_map:
                    p_asn, p_isp = resolved_map[ing_ip]
                    if "raw_asn" in row:
                        row["raw_asn"] = p_asn
                    row["isp"] = p_isp
                    row["asn"] = format_asn_isp(p_asn, p_isp)
                ex_ip = str(row.get("exit_ip") or "").strip()
                if ex_ip in resolved_map:
                    p_asn, p_isp = resolved_map[ex_ip]
                    row["exit_asn"] = p_asn
                    row["exit_isp"] = p_isp

    if apply_hints:
        for row in new_list:
            _apply_row_hint_fallback(row)

    return dirty, resolved_map


def load_existing_proxies(
    filepath: str = OUTPUT_PROXY_FILE,
    csv_path: str = OUTPUT_PROXIES_CSV,
    proxies_dir: str = OUTPUT_PROXIES_DIR,
) -> dict:
    """
    读取本地已保存的代理列表，保留历史累积有效节点及其首次收录时间与质检元数据。
    全面对齐 proxies_verify 架构，360° 全量合并 proxies.csv、proxies.txt 及 proxies/ 子目录下各单协议文件。
    """
    existing = {}
    csv_meta_by_url = {}
    csv_meta_by_key = {}
    ip_cache = load_ip_cache(filepath=_ip_cache_path())

    def _ingest_csv(path: str):
        if not os.path.isfile(path):
            return
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                for r in reader:
                    u = (r.get("url") or "").strip()
                    if not u:
                        continue
                    src_val = (r.get("source") or "").strip()
                    asn_val = r.get("asn", "")
                    isp_val = r.get("isp", "")
                    c_code = _extract_asn_code(asn_val, isp_val)
                    cur_nt = classify_asn(c_code, isp_val) if c_code else str(r.get("net_type") or "").strip().lower()

                    if is_cloudflare_node(
                        {"url": u, "host": extract_node_host(u), "egress_ip": r.get("egress_ip", ""), "asn": asn_val, "isp": isp_val},
                        ip_cache,
                        trusts_asn_label=False,
                    ):
                        continue

                    # 准入过滤：历史记录中除了频道 (@ 开头) 和用户自留 (@user/user/manual/custom)，其余外部来源若裁决为机房 (datacenter)，不再回流载入
                    if not is_channel_or_user_source(src_val) and cur_nt == "datacenter":
                        continue

                    meta = {
                        "url": u,
                        "first_seen": (r.get("first_seen") or "").strip() or LEGACY_DEFAULT_FIRST_SEEN,
                        "fail_count": safe_int(r.get("fail_count"), 0),
                        "delay_ms": safe_int(r.get("delay_ms"), 0),
                        "status": r.get("status", "pending"),
                        "colo": r.get("colo", ""),
                        "country": r.get("country", ""),
                        "egress_ip": r.get("egress_ip", ""),
                        "asn": r.get("asn", ""),
                        "isp": r.get("isp", ""),
                        "net_type": cur_nt or r.get("net_type", ""),
                        "source": src_val,
                    }
                    if u not in csv_meta_by_url:
                        csv_meta_by_url[u] = meta
                    for _, key in extract_proxies(u):
                        if key not in csv_meta_by_key:
                            csv_meta_by_key[key] = meta
                        else:
                            old = csv_meta_by_key[key]
                            if meta["fail_count"] < old["fail_count"] or (
                                meta["fail_count"] == old["fail_count"] and meta["first_seen"] > old["first_seen"]
                            ):
                                csv_meta_by_key[key] = meta
        except Exception as e:
            log.warning("读取已有代理 CSV %s 失败: %s", path, e)

    # 1. 读取总表 proxies.csv
    _ingest_csv(csv_path)

    # 2. 扫描合并 data/proxies/ 子目录各单协议 CSV（如 sstp.csv, socks5.csv 等，防止遗漏）
    if proxies_dir and os.path.isdir(proxies_dir):
        for fname in sorted(os.listdir(proxies_dir)):
            if fname.endswith(".csv"):
                _ingest_csv(os.path.join(proxies_dir, fname))

    # 3. 优先加载墓碑黑名单
    tombstone = load_tombstone()

    # 4. 兜底回填：若 proxies.txt 缺失但 CSV 索引存在，直接从 CSV 索引反解并严格过滤墓地
    if not os.path.exists(filepath):
        if csv_meta_by_key:
            for key, meta in csv_meta_by_key.items():
                if not is_tombstoned(key, tombstone):
                    existing[key] = {
                        "url": meta["url"],
                        "first_seen": meta.get("first_seen", LEGACY_DEFAULT_FIRST_SEEN),
                        "fail_count": meta.get("fail_count", 0),
                        "delay_ms": meta.get("delay_ms", 0),
                        "status": meta.get("status", "pending"),
                        "colo": meta.get("colo", ""),
                        "country": meta.get("country", ""),
                        "egress_ip": meta.get("egress_ip", ""),
                        "asn": meta.get("asn", ""),
                        "isp": meta.get("isp", ""),
                        "net_type": meta.get("net_type", ""),
                        "source": meta.get("source", ""),
                    }
            if not existing and csv_meta_by_url:
                log.warning(
                    "本地 %s 缺失，且 CSV 中读取的 %d 条记录全部命中墓碑或未匹配到有效 host:port",
                    filepath, len(csv_meta_by_url)
                )
            else:
                log.info("本地 %s 缺失，已从 CSV 兜底恢复有效代理节点: %d 个 (已执行墓碑过滤)", filepath, len(existing))
        return existing

    # 5. 正常读取 proxies.txt，优先按 canonical key (host:port) 关联 CSV 质检元数据
    def _ingest_txt(path: str):
        if not os.path.isfile(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line_s = line.strip()
                    if not line_s or line_s.startswith("#"):
                        continue
                    for url, key in extract_proxies(line_s):
                        if is_cloudflare_node({"url": url}, ip_cache, trusts_asn_label=False):
                            continue
                        if not is_tombstoned(key, tombstone) and key not in existing:
                            meta = csv_meta_by_key.get(key) or csv_meta_by_url.get(url, {})
                            existing[key] = {
                                "url": url,
                                "first_seen": meta.get("first_seen", LEGACY_DEFAULT_FIRST_SEEN),
                                "fail_count": meta.get("fail_count", 0),
                                "delay_ms": meta.get("delay_ms", 0),
                                "status": meta.get("status", "pending"),
                                "colo": meta.get("colo", ""),
                                "country": meta.get("country", ""),
                                "egress_ip": meta.get("egress_ip", ""),
                                "asn": meta.get("asn", ""),
                                "isp": meta.get("isp", ""),
                                "net_type": meta.get("net_type", ""),
                                "source": meta.get("source", ""),
                            }
        except Exception as e:
            log.warning("读取已有代理文本 %s 失败: %s", path, e)

    _ingest_txt(filepath)

    # 6. 扫描合并 data/proxies/ 子目录各独立单协议 txt（如 sstp.txt 等）
    if proxies_dir and os.path.isdir(proxies_dir):
        for fname in sorted(os.listdir(proxies_dir)):
            if fname.endswith(".txt"):
                _ingest_txt(os.path.join(proxies_dir, fname))

    log.info("已加载本地已存代理节点: %d 个（含 proxies/ 子目录协议文件，历史有效节点全部保留）", len(existing))
    return existing


def load_existing_cf_ips(filepath: str = OUTPUT_CF_FILE, label: str = "优选 IP") -> dict:
    """读取本地已保存的优选 IP，保留历史累积数据（已淘汰进入墓地的节点与 Cloudflare 入口节点跳过）"""
    existing = {}
    if not os.path.exists(filepath):
        return existing
    tombstone = load_tombstone()
    ip_cache = load_ip_cache(filepath=_ip_cache_path())
    tomb_skipped = 0
    cf_skipped = 0
    try:
        with open(filepath, "r", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            fields = list(reader.fieldnames or [])
            if not fields or "ip" not in fields or "port" not in fields:
                raise ValueError(f"{filepath} 表头无效或文件为空（缺失必需列 ip/port: {fields}）")
            for row in reader:
                ip = row.get("ip", "").strip()
                port = row.get("port", "").strip()
                if ip and port:
                    key = f"{ip}:{port}"
                    if is_tombstoned(key, tombstone):
                        tomb_skipped += 1
                        continue
                    if is_cloudflare_node(row, ip_cache, trusts_asn_label=False):
                        cf_skipped += 1
                        continue
                    row["fail_count"] = safe_int(row.get("fail_count"), 0)
                    row["first_seen"] = normalize_timestamp(str(row.get("first_seen") or row.get("tested_at") or ""))
                    raw_asn = row.get("asn", "").replace("`", "").strip()
                    raw_isp = row.get("isp", "").replace("`", "").strip()
                    row["asn"] = format_asn_isp(raw_asn, raw_isp)
                    row["isp"] = raw_isp
                    row["colo"] = row.get("colo", "").replace("`", "").strip()
                    row["cf_location"] = row.get("cf_location", "").replace("`", "").strip()
                    if "exit_ip" in row or "exit_ipv6" in row:
                        cand_exits = extract_ips([row.get("exit_ip"), row.get("exit_ipv6")])
                        v4_exits = [cip for cip in cand_exits if is_valid_ipv4(cip)]
                        v6_exits = [cip for cip in cand_exits if is_valid_ipv6(cip)]
                        row["exit_ip"] = v4_exits[0] if v4_exits else (v6_exits[0] if v6_exits else "")
                        if "exit_ipv6" in row:
                            row["exit_ipv6"] = v6_exits[0] if v6_exits else ""
                    if "exit_asn" in row or "exit_isp" in row:
                        raw_exit_asn = str(row.get("exit_asn") or "").replace("`", "").strip()
                        raw_exit_isp = str(row.get("exit_isp") or "").replace("`", "").strip()
                        exit_code = _extract_asn_code(raw_exit_asn, raw_exit_isp)
                        if exit_code:
                            row["exit_asn"] = format_asn_isp(exit_code, raw_exit_isp)
                            row["exit_isp"] = raw_exit_isp
                        else:
                            row["exit_asn"] = ""
                            row["exit_isp"] = ""
                    existing[key] = row
        if tomb_skipped or cf_skipped:
            log.info(
                "已加载本地已存%s记录: %d 条（跳过墓地冷却 %d 条, Cloudflare入口 %d 条；其余历史有效记录全部保留）",
                label,
                len(existing),
                tomb_skipped,
                cf_skipped,
            )
        else:
            log.info("已加载本地已存%s记录: %d 条（历史有效记录全部保留）", label, len(existing))
    except Exception as e:
        log.error("读取已有%s文件 (%s) 失败，中止运行以保护存量数据: %s", label, filepath, e)
        raise
    return existing


def send_tg_notification(
    proxies_count: int,
    cf_ips_count: int,
    scan_ips_count: int = 0,
    asn_count: int = 0,
    proxyips_count: int = 0,
    new_proxies: int = 0,
    updated_proxies: int = 0,
    new_cf: int = 0,
    updated_cf: int = 0,
    new_scan: int = 0,
    updated_scan: int = 0,
    new_proxyips: int = 0,
    updated_proxyips: int = 0,
    top_providers: list | None = None,
    elapsed_seconds: float = 0.0,
    unrecorded_asns: list | None = None,
):
    # 若设置了 DEFER_NOTIFY=1（如在 GitHub Actions 完整流水线中），则将抓取统计暂存至 .fetch_stats.json，由后续的 cf_verify 生成联合卡片
    if os.getenv("DEFER_NOTIFY") == "1":
        stats_data = {
            "proxies_count": proxies_count,
            "cf_ips_count": cf_ips_count,
            "scan_ips_count": scan_ips_count,
            "asn_count": asn_count,
            "proxyips_count": proxyips_count,
            "new_proxies": new_proxies,
            "updated_proxies": updated_proxies,
            "new_cf": new_cf,
            "updated_cf": updated_cf,
            "new_scan": new_scan,
            "updated_scan": updated_scan,
            "new_proxyips": new_proxyips,
            "updated_proxyips": updated_proxyips,
            "top_providers": top_providers or [],
            "unrecorded_asns": unrecorded_asns or [],
            "elapsed_seconds": elapsed_seconds,
            "channels": [ch for ch in PROXY_CHANNELS + CF_IP_CHANNELS if ch],
        }
        try:
            atomic_write_json(FETCH_STATS_FILE, stats_data)
            log.info("已将抓取阶段统计暂存至 %s (等待优选 IP 校验后统一推送)", FETCH_STATS_FILE)
            return
        except Exception as e:
            log.warning("暂存 %s 失败，将直接尝试推送: %s", FETCH_STATS_FILE, e)

    token = TG_BOT_TOKEN
    chat_id = TG_CHAT_ID
    if not token or not chat_id:
        log.info("未配置 TG_BOT_TOKEN 或 TG_CHAT_ID，跳过机器人消息推送")
        return

    bjt = datetime.now(TZ_BJT)
    date_str = bjt.strftime("%Y-%m-%d %H:%M:%S")

    total_new = new_proxies + new_cf + new_scan + new_proxyips
    total_updated = updated_proxies + updated_cf + updated_scan + updated_proxyips

    if total_new > 0:
        header = f"🚀 <b>节点与优选 IP 同步完成</b> (🟢 发现 <b>+{total_new}</b> 条新数据)"
    elif total_updated > 0:
        header = f"🚀 <b>节点与优选 IP 同步完成</b> (🔄 刷新 {total_updated} 条数据)"
    else:
        header = "⚡ <b>节点与优选 IP 同步完成</b> (数据已全部为最新)"

    div = "━━━━━━━━━━━━━━━━━━━━"

    scan_line = ""
    if scan_ips_count > 0:
        asn_suffix = f" · {asn_count} 个 ASN" if asn_count > 0 else ""
        scan_diff = format_diff(new_scan, updated_scan)
        scan_line = f"📁 <b>扫描优选</b>：<code>{scan_ips_count}</code> 条 ({scan_diff}{asn_suffix})\n"
        if top_providers:
            prov_preview = ", ".join(top_providers[:4])
            if len(top_providers) > 4:
                prov_preview += " 等"
            scan_line += f"   └ <i>涵盖: {prov_preview}</i>\n"

    proxyip_line = ""
    if proxyips_count > 0:
        proxyip_diff = format_diff(new_proxyips, updated_proxyips)
        proxyip_line = f"🔀 <b>反代 ProxyIP</b>：<code>{proxyips_count}</code> 条 ({proxyip_diff})\n"

    unmatched_block = ""
    if unrecorded_asns:
        valid_unrecorded = [item for item in unrecorded_asns if item.get("count", 0) > 0]
        if valid_unrecorded:
            items = []
            for item in valid_unrecorded[:4]:
                c = item.get("asn", "")
                o = str(ASN_TO_PROVIDER.get(c) or item.get("org") or item.get("isp") or "").strip()
                cnt = item.get("count", 0)
                name_str = f" {o}" if o else ""
                cnt_str = f" ({cnt} 条)" if cnt else ""
                items.append(f"   • <code>{c}</code>{name_str}{cnt_str}")
            suffix = f"\n   └ <i>共 {len(valid_unrecorded)} 个已自动收录入库</i>" if len(valid_unrecorded) > 4 else ""
            unmatched_block = f"💡 <b>新收录 ASN (已自动归类入库 +{len(valid_unrecorded)})</b>：\n" + "\n".join(items) + suffix + "\n"

    all_channels = []
    for ch in PROXY_CHANNELS + CF_IP_CHANNELS:
        if ch not in all_channels:
            all_channels.append(ch)
    channels_str = ", ".join(all_channels)

    # 识别 GitHub Actions 运行时环境链接
    github_server = os.getenv("GITHUB_SERVER_URL", "https://github.com")
    github_repo = os.getenv("GITHUB_REPOSITORY")
    github_run_id = os.getenv("GITHUB_RUN_ID")
    github_run_number = os.getenv("GITHUB_RUN_NUMBER")

    footer_parts = []
    if elapsed_seconds > 0:
        footer_parts.append(f"⚡ <b>耗时</b>: {elapsed_seconds:.1f}s")
    if github_repo:
        repo_url = f"{github_server}/{github_repo}"
        if github_run_id:
            run_label = f"Action #{github_run_number}" if github_run_number else "Action 日志"
            footer_parts.append(f'🔗 <a href="{repo_url}/actions/runs/{github_run_id}">{run_label}</a>')
        footer_parts.append(f'📦 <a href="{repo_url}">产物仓库</a>')

    footer_line = f"\n{div}\n" + " · ".join(footer_parts) if footer_parts else ""

    message = (
        f"{header}\n"
        f"{div}\n"
        f"📅 <b>时间</b>：{date_str} (北京时间)\n"
        f"📫 <b>可用代理</b>：<code>{proxies_count}</code> 个 ({format_diff(new_proxies, updated_proxies)})\n"
        f"🌐 <b>单条优选</b>：<code>{cf_ips_count}</code> 条 ({format_diff(new_cf, updated_cf)})\n"
        f"{scan_line}"
        f"{proxyip_line}"
        f"{unmatched_block}"
        f"{div}\n"
        f"📡 <b>频道来源</b>：{channels_str}"
        f"{footer_line}"
    )

    try:
        send_tg_message(message, token=token, chat_id=chat_id, tag="tg-fetch")
    except Exception as e:
        log.warning("发送 TG 机器人通知网络异常: %s", e)


def fetch_web_page(url: str, proxy: str = "", timeout: int = 15) -> str:
    """获取网页 HTML 内容，支持 curl 与 urllib.request 优雅降级"""
    if shutil.which("curl"):
        cmd = [
            "curl", "-sL",
            "-A", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        ]
        if proxy:
            cmd.extend(["-x", proxy])
        cmd.extend([url, "--max-time", str(timeout)])
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="ignore", timeout=timeout + 5, check=False)
            if res.returncode == 0 and res.stdout:
                return res.stdout
        except Exception as e:
            log.debug("curl 请求失败: %s，降级至 urllib", e)

    handlers = []
    if proxy and not proxy.startswith("socks"):
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"}
    )
    with opener.open(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def fetch_external_subscriptions(
    sub_urls: list[str],
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxies: dict[str, str],
) -> int:
    """拉取外部通用订阅源（如 VPNGate SSTP 订阅），解析提取节点并自动去重与墓地过滤"""
    if not sub_urls:
        return 0

    log.info("-" * 50)
    log.info("开始拉取外部通用订阅源: %d 个链接", len(sub_urls))
    total_added = 0

    for sub_url in sub_urls:
        try:
            log.info("拉取外部订阅: %s", sub_url)
            sub_content = fetch_web_page(sub_url, proxy=proxy)
            if sub_content:
                sub_proxies = extract_proxies(sub_content)
                sub_added = 0
                for url, key in sub_proxies:
                    if is_cloudflare_ingress(extract_node_host(url)):
                        continue
                    if is_tombstoned(key, tombstone):
                        continue
                    if key not in scraped_proxies:
                        src_label = "vpngate" if ("vpngate" in sub_url.lower() or "opengw" in sub_url.lower()) else "subscription"
                        scraped_proxies[key] = {"url": url, "source": src_label}
                        sub_added += 1
                total_added += sub_added
                log.info("从外部订阅 %s 成功提取节点: %d 个 (有效去重新增: %d 个)", sub_url, len(sub_proxies), sub_added)
            else:
                log.warning("外部订阅 %s 获取内容为空", sub_url)
        except Exception as e:
            log.warning("拉取外部订阅 %s 失败: %s", sub_url, e)

    return total_added


# 注：auto_enrich_and_save_asns 已提升至 providers.py 全局权威单例导出



def fetch_edt_proxies(
    proto: str,
    edt_urls: list[str],
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxies: dict[str, dict | str],
    timeout: float = 12.0,
    ip_cache: dict[str, dict] | None = None,
) -> tuple[int, list[dict]]:
    """
    拉取外部 EDT-Pages/Proxy-List 的 {proto}.json 镜像源，
    采用【多镜像并发竞速机制】(Concurrent Racing)：同时向所有候选镜像发起请求，以最先返回有效合法数据的镜像为胜出者并立即采用，彻底避免慢镜像串行阻塞。
    直接过滤剔除机房 (datacenter) 节点，仅抓取保留高价值非机房节点（ISP 宽带、高校教育网、政务网、商业专线），
    提取 clientIp 为实际 egress_ip，并自动去重与过滤墓地黑名单。
    同时动态统计未收录在权威库中的自治系统 (ASN)。
    返回: (有效新增节点数, 未收录 ASN 列表)
    """
    if not edt_urls:
        return 0, []

    proto_lower = proto.strip().lower()
    proto_upper = proto_lower.upper()

    log.info("-" * 50)
    log.info("开始拉取 EDT-Pages 外部 %s 代理镜像源: %d 个候选镜像 (并发竞速模式)", proto_upper, len(edt_urls))

    success_url = ""
    data = []

    def _fetch_single_mirror(u: str) -> tuple[str, list]:
        txt = fetch_web_page(u, proxy=proxy, timeout=int(timeout))
        if not txt or not txt.strip().startswith("["):
            raise ValueError("内容为空或非有效 JSON 列表")
        parsed = json.loads(txt)
        if not isinstance(parsed, list) or len(parsed) == 0:
            raise ValueError("返回 JSON 非列表或无有效节点")
        return u, parsed

    if len(edt_urls) == 1:
        u = edt_urls[0]
        try:
            t0 = time.time()
            success_url, data = _fetch_single_mirror(u)
            log.info("单源拉取 EDT %s 成功: %s (耗时 %.2fs, 记录数 %d)", proto_upper, u, time.time() - t0, len(data))
        except Exception as e:
            log.warning("单源拉取 EDT %s 失败: %s (%s)", proto_upper, u, e)
    else:
        t_start = time.time()
        executor = ThreadPoolExecutor(max_workers=min(len(edt_urls), 8), thread_name_prefix=f"edt-race-{proto_lower}")
        try:
            future_to_url = {executor.submit(_fetch_single_mirror, u): u for u in edt_urls}
            for future in as_completed(future_to_url):
                cand_url = future_to_url[future]
                try:
                    cand_url, cand_data = future.result()
                    success_url = cand_url
                    data = cand_data
                    cost = time.time() - t_start
                    log.info(
                        "🏆 EDT %s 镜像并发竞速胜出: %s (耗时 %.2fs, 原始记录 %d 条), 领先并率先采用！",
                        proto_upper,
                        success_url,
                        cost,
                        len(data),
                    )
                    break
                except Exception as e:
                    log.debug("候选镜像 %s 竞速未达标或较慢: %s", cand_url, e)
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    if not data:
        log.warning("所有 EDT %s 代理镜像源竞速拉取均未成功返回有效数据，跳过本次拉取", proto_upper)
        return 0, []

    log.info("成功采用 %s 的 EDT %s 代理源数据: %d 条原始记录", success_url, proto_upper, len(data))

    total_added = 0
    dc_filtered = 0
    unrecorded_asns_map: dict[str, dict] = {}

    # 预先收集候选节点中未收录的 ASN 并执行批量在线探针定性入库，避免新 ASN 因默认安全降级为 datacenter 而被提前误滤
    pre_enrich_map: dict[str, dict] = {}
    for item in data:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("ip") or "").strip()
        port = safe_int(item.get("port"), 0)
        if not ip or not (1 <= port <= 65535):
            continue
        if is_tombstoned(f"{ip}:{port}", tombstone):
            continue
        asn_raw = str(item.get("asn") or "").strip()
        asn_code = f"AS{asn_raw}" if asn_raw and not asn_raw.upper().startswith("AS") else asn_raw.upper()
        org = str(item.get("asOrganization") or "").strip()
        if is_cloudflare_ingress(ip, asn_code, org, ip_cache=ip_cache):
            continue
        probe_ip = str(item.get("clientIp") or "").strip() or ip
        if asn_code and not is_asn_recorded(asn_code):
            if asn_code not in pre_enrich_map:
                pre_enrich_map[asn_code] = {"asn": asn_code, "isp": org, "org": org, "ip": probe_ip, "count": 0}
            pre_enrich_map[asn_code]["count"] += 1

    if pre_enrich_map:
        log.info("EDT %s 发现 %d 个未收录候选 ASN，前置执行权威探针定性入库...", proto_upper, len(pre_enrich_map))
        auto_enrich_and_save_asns(list(pre_enrich_map.values()), proxy=proxy)
        for asn_code, p_item in pre_enrich_map.items():
            if is_asn_recorded(asn_code):
                auth_org = ASN_TO_PROVIDER.get(asn_code) or p_item.get("org") or p_item.get("isp") or ""
                unrecorded_asns_map[asn_code] = {
                    "asn": asn_code,
                    "org": auth_org,
                    "isp": auth_org,
                    "ip": p_item.get("ip", ""),
                    "net_type": classify_asn(asn_code, auth_org),
                    "count": max(1, safe_int(p_item.get("count"), 1)),
                    "already_enriched": True,
                }

    for item in data:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("ip") or "").strip()
        port = safe_int(item.get("port"), 0)
        if not ip or not (1 <= port <= 65535):
            continue

        asn_raw = str(item.get("asn") or "").strip()
        asn_code = f"AS{asn_raw}" if asn_raw and not asn_raw.upper().startswith("AS") else asn_raw.upper()
        org = str(item.get("asOrganization") or "").strip()
        if asn_code and asn_code in ASN_TO_PROVIDER and ASN_TO_PROVIDER[asn_code]:
            org = ASN_TO_PROVIDER[asn_code]

        # 核心策略：拒绝 Cloudflare 入口并基于权威 ASN 字典过滤机房节点，仅保留高价值非机房代理
        net_type = classify_asn(asn_code, org)
        if net_type == "datacenter" or is_cloudflare_ingress(ip, asn_code, org, ip_cache=ip_cache):
            dc_filtered += 1
            continue

        key = f"{ip}:{port}"
        if is_tombstoned(key, tombstone):
            continue

        # 兜底收集尚未收录的候选 ASN (已前置入库的 ASN 已在 pre_enrich_map 阶段完整登记)
        if asn_code and asn_code not in unrecorded_asns_map and not is_asn_recorded(asn_code, org):
            unrecorded_asns_map[asn_code] = {
                "asn": asn_code,
                "org": org,
                "isp": org,
                "ip": ip,
                "net_type": net_type,
                "count": 1,
                "already_enriched": False,
            }
        elif asn_code and asn_code in unrecorded_asns_map and not unrecorded_asns_map[asn_code].get("already_enriched"):
            unrecorded_asns_map[asn_code]["count"] += 1

        client_ip = str(item.get("clientIp") or "").strip()
        egress_ip = client_ip if client_ip else ip
        country = str(item.get("country") or "").strip().upper()
        formatted_asn = format_asn_isp(asn_code, org)
        proxy_url = f"{proto_lower}://{ip}:{port}"

        meta_dict = {
            "url": proxy_url,
            "proto": proto_lower,
            "host": ip,
            "port": port,
            "country": country,
            "egress_ip": egress_ip,
            "asn": formatted_asn,
            "isp": org,
            "net_type": net_type,
            "source": "EDT-Pages",
            "status": "pending",
        }

        if key not in scraped_proxies:
            scraped_proxies[key] = meta_dict
            total_added += 1
        elif isinstance(scraped_proxies[key], dict):
            # 若已存在但缺乏关键元数据，择优补全
            for m_k in ("country", "egress_ip", "asn", "isp", "net_type", "source"):
                if meta_dict.get(m_k) and not scraped_proxies[key].get(m_k):
                    scraped_proxies[key][m_k] = meta_dict[m_k]

    log.info(
        "EDT %s 过滤与提取完成: 剔除机房节点 %d 个, 提取非机房节点 (有效新增: %d 个), 发现未收录 ASN: %d 个",
        proto_upper,
        dc_filtered,
        total_added,
        len(unrecorded_asns_map),
    )

    return total_added, list(unrecorded_asns_map.values())


def fetch_edt_https_proxies(
    edt_urls: list[str],
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxies: dict[str, dict | str],
    ip_cache: dict[str, dict] | None = None,
) -> tuple[int, list[dict]]:
    """向后兼容历史调用，默认拉取 HTTPS"""
    return fetch_edt_proxies("https", edt_urls, proxy, tombstone, scraped_proxies, ip_cache=ip_cache)


def fetch_proxifly_https_proxies(
    urls: list[str],
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxies: dict[str, dict | str],
    timeout: float = 12.0,
    ip_cache: dict[str, dict] | None = None,
) -> int:
    """
    拉取外部 Proxifly 单协议 HTTPS 代理源 (proxies/protocols/https/data.json)。
    采用多镜像并发竞速机制 (Concurrent Racing)。
    基于本地 tombstone (死节点) 进行前置离线拦截，不预设机房硬拦截以允许通过质检穿透探测真实出口画像，来源打标为 'proxifly'。
    """
    if not urls:
        return 0

    log.info("-" * 50)
    log.info("开始拉取 Proxifly 外部 HTTPS 代理源: %d 个候选镜像 (并发竞速模式)", len(urls))

    success_url = ""
    data = []

    def _fetch_single(u: str) -> tuple[str, list]:
        txt = fetch_web_page(u, proxy=proxy, timeout=int(timeout))
        if not txt or not txt.strip().startswith("["):
            raise ValueError("内容为空或非有效 JSON 列表")
        parsed = json.loads(txt)
        if not isinstance(parsed, list) or len(parsed) == 0:
            raise ValueError("返回 JSON 非列表或无有效节点")
        return u, parsed

    if len(urls) == 1:
        try:
            t0 = time.time()
            success_url, data = _fetch_single(urls[0])
            log.info("单源拉取 Proxifly HTTPS 成功: %s (耗时 %.2fs, 记录数 %d)", urls[0], time.time() - t0, len(data))
        except Exception as e:
            log.warning("单源拉取 Proxifly 失败: %s (%s)", urls[0], e)
    else:
        t_start = time.time()
        executor = ThreadPoolExecutor(max_workers=min(len(urls), 6), thread_name_prefix="proxifly-race")
        try:
            future_to_url = {executor.submit(_fetch_single, u): u for u in urls}
            for fut in as_completed(future_to_url):
                cand_u = future_to_url[fut]
                try:
                    cand_u, cand_data = fut.result()
                    success_url = cand_u
                    data = cand_data
                    log.info("🏆 Proxifly HTTPS 镜像并发竞速胜出: %s (耗时 %.2fs, 记录数 %d)", cand_u, time.time() - t_start, len(data))
                    break
                except Exception as e:
                    log.debug("候选镜像 %s 竞速未达标: %s", cand_u, e)
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    if not data:
        log.warning("所有 Proxifly 镜像均未成功返回有效数据，跳过本次拉取")
        return 0

    log.info("成功采用 %s 的 Proxifly HTTPS 代理源数据: %d 条原始记录", success_url, len(data))

    total_added = 0
    tomb_filtered = 0

    for item in data:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("ip") or "").strip()
        port = safe_int(item.get("port"), 0)
        if not ip or not (1 <= port <= 65535):
            continue
        if is_cloudflare_ingress(ip, ip_cache=ip_cache):
            continue

        key = f"{ip}:{port}"
        # 门禁: 墓碑黑名单 (淘汰死节点)
        if is_tombstoned(key, tombstone):
            tomb_filtered += 1
            continue

        geo = item.get("geolocation") or {}
        country = str(geo.get("country") or "").strip().upper()

        # 不将入口 IP 缓存强赋给候选节点，防止多跳/动态轮换隧道入口机房属性污染真实落地出口，交由质检穿透核验
        meta_dict = {
            "url": f"https://{ip}:{port}",
            "proto": "https",
            "host": ip,
            "port": port,
            "country": country,
            "egress_ip": "",
            "asn": "",
            "isp": "",
            "net_type": "",
            "source": "proxifly",
            "status": "pending",
        }

        if key not in scraped_proxies:
            scraped_proxies[key] = meta_dict
            total_added += 1
        elif isinstance(scraped_proxies[key], dict):
            for m_k in ("country", "egress_ip", "asn", "isp", "net_type", "source"):
                if meta_dict.get(m_k) and not scraped_proxies[key].get(m_k):
                    scraped_proxies[key][m_k] = meta_dict[m_k]

    log.info(
        "Proxifly HTTPS 提取完成: 新增待检候选 %d 个 (墓碑死节点过滤 %d 个)",
        total_added,
        tomb_filtered,
    )
    return total_added


def _race_fetch_json_list(
    label: str,
    urls: list[str],
    proxy: str = "",
    timeout: float = 12.0,
) -> tuple[str, list]:
    """多镜像并发竞速拉取 JSON 列表，首个返回非空合法 list 的镜像率先胜出。"""
    if not urls:
        return "", []

    def _fetch_single(u: str) -> tuple[str, list]:
        txt = fetch_web_page(u, proxy=proxy, timeout=int(timeout))
        stripped = (txt or "").lstrip("\ufeff \t\r\n")
        if not stripped.startswith("["):
            raise ValueError("内容为空或非有效 JSON 列表")
        parsed = json.loads(stripped)
        if not isinstance(parsed, list) or len(parsed) == 0:
            raise ValueError("返回 JSON 非列表或无有效节点")
        return u, parsed

    if len(urls) == 1:
        try:
            t0 = time.time()
            win_u, data = _fetch_single(urls[0])
            log.info("单源拉取 %s 成功: %s (耗时 %.2fs, 原始记录 %d 条)", label, win_u, time.time() - t0, len(data))
            return win_u, data
        except Exception as e:
            log.warning("单源拉取 %s 失败: %s (%s)", label, urls[0], e)
            return "", []

    t_start = time.time()
    executor = ThreadPoolExecutor(max_workers=min(len(urls), 6), thread_name_prefix="json-race")
    try:
        future_to_url = {executor.submit(_fetch_single, u): u for u in urls}
        for fut in as_completed(future_to_url):
            cand_u = future_to_url[fut]
            try:
                win_u, cand_data = fut.result()
                log.info(
                    "🏆 %s 镜像并发竞速胜出: %s (耗时 %.2fs, 原始记录 %d 条)",
                    label,
                    win_u,
                    time.time() - t_start,
                    len(cand_data),
                )
                return win_u, cand_data
            except Exception as e:
                log.debug("%s 候选镜像 %s 未达标或较慢: %s", label, cand_u, e)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    log.warning("所有 %s 镜像源并发竞速均未返回有效数据，跳过本次拉取", label)
    return "", []


def _split_host_port(proxy_str: str) -> tuple[str, int]:
    """安全解析 'ip:port' 或 '[ipv6]:port'，返回 (clean_host, port)；非法则 ('', 0)。"""
    s = str(proxy_str or "").strip()
    if not s:
        return "", 0
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d{1,5})$", s)
        if not m:
            return "", 0
        host, port_s = m.group(1).strip(), m.group(2)
    else:
        if s.count(":") != 1:
            return "", 0
        host, port_s = s.rsplit(":", 1)
        host = host.strip()
    port = safe_int(port_s, 0)
    if not (1 <= port <= 65535):
        return "", 0
    if not (is_valid_host(host) or is_valid_ipv6(host)):
        return "", 0
    return host, port


def _has_unsafe_credential_chars(val: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 for ch in val)


def _format_socks5_url(
    host: str,
    port: int,
    username: str | None = None,
    password: str | None = None,
) -> str:
    """格式化规范的 socks5:// URL，对含特殊字符的完整账密进行 percent-encoding，半残/含空白控制字符返回空串。"""
    clean_host = str(host or "").strip().strip("[]")
    if not clean_host or not (1 <= port <= 65535):
        return ""
    host_fmt = f"[{clean_host}]" if ":" in clean_host else clean_host
    u_raw = "" if username is None else str(username)
    p_raw = "" if password is None else str(password)
    if bool(u_raw) != bool(p_raw):
        return ""
    if u_raw and p_raw:
        if _has_unsafe_credential_chars(u_raw) or _has_unsafe_credential_chars(p_raw):
            return ""
        q_u = urllib.parse.quote(u_raw, safe="")
        q_p = urllib.parse.quote(p_raw, safe="")
        return f"socks5://{q_u}:{q_p}@{host_fmt}:{port}"
    return f"socks5://{host_fmt}:{port}"


def _normalize_as_code(raw_asn) -> str:
    if raw_asn is None or isinstance(raw_asn, bool):
        return ""
    asn_raw = str(raw_asn).strip()
    if not asn_raw:
        return ""
    return asn_raw.upper() if asn_raw.upper().startswith("AS") else f"AS{asn_raw}"


def _enrich_and_admit_socks5_candidates(
    label: str,
    source_name: str,
    candidates: list[dict],
    pre_enrich_map: dict[str, dict],
    proxy: str,
    scraped_proxies: dict[str, dict | str],
    existing_keys: set[str],
    extra_filter_log: str = "",
    stats_counts: dict[str, int] | None = None,
) -> tuple[int, list[dict]]:
    """公共后处理：对未收录 ASN 前置权威探针定性后，执行机房过滤并写入 scraped_proxies（严禁覆写存量）。"""
    unrecorded_asns_map: dict[str, dict] = {}
    if pre_enrich_map:
        log.info("%s 发现 %d 个未收录候选 ASN，前置执行权威探针定性入库...", label, len(pre_enrich_map))
        auto_enrich_and_save_asns(list(pre_enrich_map.values()), proxy=proxy)
        for asn_code, p_item in pre_enrich_map.items():
            if is_asn_recorded(asn_code):
                auth_org = ASN_TO_PROVIDER.get(asn_code) or p_item.get("org") or p_item.get("isp") or ""
                unrecorded_asns_map[asn_code] = {
                    "asn": asn_code,
                    "org": auth_org,
                    "isp": auth_org,
                    "ip": p_item.get("ip", ""),
                    "net_type": classify_asn(asn_code, auth_org),
                    "count": max(1, safe_int(p_item.get("count"), 1)),
                    "already_enriched": True,
                }

    scraped_lower = {k.strip().lower() for k in scraped_proxies.keys()}
    total_added = 0
    dc_filtered = (stats_counts or {}).get("dc_filtered", 0)
    existing_skipped = (stats_counts or {}).get("existing_skipped", 0)
    tomb_filtered = (stats_counts or {}).get("tomb_filtered", 0)
    cf_filtered = (stats_counts or {}).get("cf_filtered", 0)

    for cand in candidates:
        asn_code = cand["asn_code"]
        org = cand["org"]
        if asn_code and asn_code in ASN_TO_PROVIDER and ASN_TO_PROVIDER[asn_code]:
            org = ASN_TO_PROVIDER[asn_code]

        net_type = classify_asn(asn_code, org)
        if net_type == "datacenter":
            dc_filtered += 1
            continue

        key = cand["key"]
        if key in existing_keys or key in scraped_proxies or key.lower() in scraped_lower:
            existing_skipped += 1
            continue

        if asn_code and asn_code not in unrecorded_asns_map and not is_asn_recorded(asn_code, org):
            unrecorded_asns_map[asn_code] = {
                "asn": asn_code,
                "org": org,
                "isp": org,
                "ip": cand["egress_ip"] or cand["host"],
                "net_type": net_type,
                "count": 1,
                "already_enriched": False,
            }
        elif asn_code and asn_code in unrecorded_asns_map and not unrecorded_asns_map[asn_code].get("already_enriched"):
            unrecorded_asns_map[asn_code]["count"] += 1

        scraped_proxies[key] = {
            "url": cand["url"],
            "proto": "socks5",
            "host": cand["host"],
            "port": cand["port"],
            "country": cand["country"],
            "egress_ip": cand["egress_ip"],
            "asn": format_asn_isp(asn_code, org),
            "isp": org,
            "net_type": net_type,
            "source": source_name,
            "status": "pending",
        }
        scraped_lower.add(key.lower())
        total_added += 1

    log.info(
        "%s 提取完成: 新增非机房候选 %d 个 (剔除机房 %d, 跳过存量/已抓取 %d, 墓地拦截 %d, CF拦截 %d%s, 未收录ASN %d)",
        label,
        total_added,
        dc_filtered,
        existing_skipped,
        tomb_filtered,
        cf_filtered,
        extra_filter_log,
        len(unrecorded_asns_map),
    )
    return total_added, list(unrecorded_asns_map.values())


def fetch_monosans_socks5_proxies(
    urls: list[str],
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxies: dict[str, dict | str],
    existing_proxies: dict[str, dict | str] | None = None,
    timeout: float = 12.0,
    ip_cache: dict[str, dict] | None = None,
    max_pre_enrich: int = 20,
) -> tuple[int, list[dict]]:
    """
    专属拉取 monosans/proxy-list (proxies.json) 中的非机房 SOCKS5 节点：
    - 解析嵌套 asn.autonomous_system_number / geolocation.country.iso_code 与可选账密；
    - 严格跳过 existing_proxies 与 scraped_proxies 已有 key（纯补漏、绝不覆盖存量频道或他协议节点）；
    - 对入口与出口分别执行 Cloudflare 拦截及非机房 ASN 过滤。
    """
    if not urls:
        return 0, []

    log.info("-" * 50)
    log.info("开始拉取 Monosans 外部 SOCKS5 代理源: %d 个候选镜像 (并发竞速模式)", len(urls))
    _, data = _race_fetch_json_list("Monosans SOCKS5", urls, proxy=proxy, timeout=timeout)
    if not data:
        return 0, []

    existing_keys = {k.strip().lower() for k in existing_proxies.keys()} if existing_proxies else set()
    scraped_lower = {k.strip().lower() for k in scraped_proxies.keys()}
    candidates: list[dict] = []
    pre_enrich_map: dict[str, dict] = {}
    stats = {"tomb_filtered": 0, "existing_skipped": 0, "cf_filtered": 0, "dc_filtered": 0}

    for item in data:
        if not isinstance(item, dict):
            continue
        if str(item.get("protocol") or "").strip().lower() != "socks5":
            continue

        host = str(item.get("host") or "").strip().strip("[]")
        port = safe_int(item.get("port"), 0)
        if not (1 <= port <= 65535) or not (is_valid_host(host) or is_valid_ipv6(host)):
            continue

        key = canonical_key(host, port)
        if is_tombstoned(key, tombstone):
            stats["tomb_filtered"] += 1
            continue
        if key in existing_keys or key in scraped_proxies or key.lower() in scraped_lower:
            stats["existing_skipped"] += 1
            continue
        if is_cloudflare_ingress(host, ip_cache=ip_cache):
            stats["cf_filtered"] += 1
            continue

        proxy_url = _format_socks5_url(host, port, item.get("username"), item.get("password"))
        if not proxy_url:
            continue

        asn_obj = item.get("asn") if isinstance(item.get("asn"), dict) else {}
        asn_code = _normalize_as_code(asn_obj.get("autonomous_system_number"))
        org = str(asn_obj.get("autonomous_system_organization") or "").strip()

        exit_ip = str(item.get("exit_ip") or "").strip()
        egress_ip = exit_ip if is_valid_public_ip(exit_ip) else ""

        if (asn_code and is_cloudflare_asn_or_isp(asn_code, org)) or (
            egress_ip and is_cloudflare_ingress(egress_ip, asn_code, org, ip_cache=ip_cache)
        ):
            stats["cf_filtered"] += 1
            continue

        geo = item.get("geolocation") if isinstance(item.get("geolocation"), dict) else {}
        geo_country = geo.get("country") if isinstance(geo.get("country"), dict) else {}
        country = str(geo_country.get("iso_code") or "").strip().upper()

        if asn_code and not is_asn_recorded(asn_code):
            probe_ip = egress_ip or (host if is_valid_public_ip(host) else "")
            if asn_code in pre_enrich_map:
                pre_enrich_map[asn_code]["count"] += 1
            elif len(pre_enrich_map) < max_pre_enrich:
                pre_enrich_map[asn_code] = {"asn": asn_code, "isp": org, "org": org, "ip": probe_ip, "count": 1}

        candidates.append({
            "key": key,
            "url": proxy_url,
            "host": host,
            "port": port,
            "country": country,
            "egress_ip": egress_ip,
            "asn_code": asn_code,
            "org": org,
        })

    return _enrich_and_admit_socks5_candidates(
        "Monosans SOCKS5",
        "monosans",
        candidates,
        pre_enrich_map,
        proxy,
        scraped_proxies,
        existing_keys,
        stats_counts=stats,
    )


def fetch_maximilianfeix_socks5_proxies(
    urls: list[str],
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxies: dict[str, dict | str],
    existing_proxies: dict[str, dict | str] | None = None,
    timeout: float = 12.0,
    ip_cache: dict[str, dict] | None = None,
    max_pre_enrich: int = 20,
    require_https: bool = False,
) -> tuple[int, list[dict]]:
    """
    专属拉取 maximilianfeix/free-proxy-list (proxies.json) 中的高纯度 SOCKS5 节点：
    - 仅提取 ptype == 'socks5'，过滤 hosting is True；require_https 默认 False 以免误杀被上游单站点超时误标的真 TLS 家宽，由质检端 probe_socks5 执行权威 443 TLS + 抗 MITM 裁决；
    - 严格跳过 existing_proxies 与 scraped_proxies 已有 key，防止覆盖存量节点；
    - 经权威 classify_asn 对剩余 ASN 做二次机房兜底剔除。
    """
    if not urls:
        return 0, []

    log.info("-" * 50)
    log.info("开始拉取 Maximilianfeix 外部 SOCKS5 代理源: %d 个候选镜像 (并发竞速模式)", len(urls))
    _, data = _race_fetch_json_list("Maximilianfeix SOCKS5", urls, proxy=proxy, timeout=timeout)
    if not data:
        return 0, []

    existing_keys = {k.strip().lower() for k in existing_proxies.keys()} if existing_proxies else set()
    scraped_lower = {k.strip().lower() for k in scraped_proxies.keys()}
    candidates: list[dict] = []
    pre_enrich_map: dict[str, dict] = {}
    non_https_filtered = 0
    stats = {"tomb_filtered": 0, "existing_skipped": 0, "cf_filtered": 0, "dc_filtered": 0}

    for item in data:
        if not isinstance(item, dict):
            continue
        if str(item.get("ptype") or "").strip().lower() != "socks5":
            continue
        if require_https and item.get("https") is not True:
            non_https_filtered += 1
            continue
        if item.get("hosting") is True:
            stats["dc_filtered"] += 1
            continue

        host, port = _split_host_port(str(item.get("proxy") or ""))
        if not host or not port:
            continue

        key = canonical_key(host, port)
        if is_tombstoned(key, tombstone):
            stats["tomb_filtered"] += 1
            continue
        if key in existing_keys or key in scraped_proxies or key.lower() in scraped_lower:
            stats["existing_skipped"] += 1
            continue
        if is_cloudflare_ingress(host, ip_cache=ip_cache):
            stats["cf_filtered"] += 1
            continue

        proxy_url = _format_socks5_url(host, port)
        if not proxy_url:
            continue

        asn_code = _normalize_as_code(item.get("asn"))
        org = str(item.get("org") or "").strip()

        exit_ip = str(item.get("exit_ip") or "").strip()
        egress_ip = exit_ip if is_valid_public_ip(exit_ip) else ""

        if (asn_code and is_cloudflare_asn_or_isp(asn_code, org)) or (
            egress_ip and is_cloudflare_ingress(egress_ip, asn_code, org, ip_cache=ip_cache)
        ):
            stats["cf_filtered"] += 1
            continue

        country = str(item.get("country") or "").strip().upper()

        if asn_code and not is_asn_recorded(asn_code):
            probe_ip = egress_ip or (host if is_valid_public_ip(host) else "")
            if asn_code in pre_enrich_map:
                pre_enrich_map[asn_code]["count"] += 1
            elif len(pre_enrich_map) < max_pre_enrich:
                pre_enrich_map[asn_code] = {"asn": asn_code, "isp": org, "org": org, "ip": probe_ip, "count": 1}

        candidates.append({
            "key": key,
            "url": proxy_url,
            "host": host,
            "port": port,
            "country": country,
            "egress_ip": egress_ip,
            "asn_code": asn_code,
            "org": org,
        })

    return _enrich_and_admit_socks5_candidates(
        "Maximilianfeix SOCKS5",
        "maximilianfeix",
        candidates,
        pre_enrich_map,
        proxy,
        scraped_proxies,
        existing_keys,
        extra_filter_log=f", 非TLS过滤 {non_https_filtered}" if non_https_filtered > 0 else "",
        stats_counts=stats,
    )


def _format_https_url(host: str, port: int) -> str:
    """格式化规范的 https:// URL，支持 IPv4/域名与 IPv6 字面量；无效地址或端口返回空串。"""
    clean_host = str(host or "").strip().strip("[]")
    if not clean_host or not (1 <= port <= 65535):
        return ""
    if not (is_valid_host(clean_host) or is_valid_ipv6(clean_host)):
        return ""
    host_fmt = f"[{clean_host}]" if ":" in clean_host else clean_host
    return f"https://{host_fmt}:{port}"


def _normalize_iso2_country(raw_country) -> str:
    """将国家编码或英文国家全称归一化为两位大写 ISO-2 代码，无法识别或 UN 返回空串。"""
    s = str(raw_country or "").strip()
    if not s:
        return ""
    if len(s) == 2 and s.isascii() and s.isalpha():
        code = s.upper()
        return "" if code == "UN" else code
    mapped = str(get_country_code(s) or "").strip().upper()
    if len(mapped) == 2 and mapped.isascii() and mapped.isalpha() and mapped != "UN":
        return mapped
    return ""


def _admit_external_https_candidates(
    label: str,
    source_name: str,
    candidates: list[tuple[str, int, str]],
    tombstone: dict[str, int],
    scraped_proxies: dict[str, dict | str],
    existing_proxies: dict[str, dict | str] | None,
    ip_cache: dict[str, dict] | None,
    extra_filter_log: str = "",
) -> int:
    """外部无 ASN 真 TLS HTTPS 代理通用准入：墓碑拦截、存量/同轮严格不覆写、CF 入口拦截，留空出口/ASN 交由质检实测补全。"""
    existing_keys = {k.strip().lower() for k in existing_proxies.keys()} if existing_proxies else set()
    scraped_lower = {k.strip().lower() for k in scraped_proxies.keys()}
    total_added = 0
    tomb_filtered = 0
    existing_skipped = 0
    cf_filtered = 0

    for raw_host, port, raw_country in candidates:
        host = str(raw_host or "").strip().strip("[]")
        proxy_url = _format_https_url(host, port)
        if not proxy_url:
            continue

        key = canonical_key(host, port)
        if is_tombstoned(key, tombstone):
            tomb_filtered += 1
            continue
        if key.lower() in existing_keys or key in scraped_proxies or key.lower() in scraped_lower:
            existing_skipped += 1
            continue
        if is_cloudflare_ingress(host, ip_cache=ip_cache):
            cf_filtered += 1
            continue

        scraped_proxies[key] = {
            "url": proxy_url,
            "proto": "https",
            "host": host,
            "port": port,
            "country": _normalize_iso2_country(raw_country),
            "egress_ip": "",
            "asn": "",
            "isp": "",
            "net_type": "",
            "source": source_name,
            "status": "pending",
        }
        scraped_lower.add(key.lower())
        total_added += 1

    log.info(
        "%s 提取完成: 新增候选 %d 个 (跳过存量/已抓取 %d, 墓地拦截 %d, CF拦截 %d%s)",
        label,
        total_added,
        existing_skipped,
        tomb_filtered,
        cf_filtered,
        extra_filter_log,
    )
    return total_added


def fetch_proxygenerator_https_proxies(
    urls: list[str],
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxies: dict[str, dict | str],
    existing_proxies: dict[str, dict | str] | None = None,
    timeout: float = 20.0,
    ip_cache: dict[str, dict] | None = None,
) -> int:
    """
    专属拉取 proxygenerator1/ProxyGenerator (ALL/all.json) 中的真 TLS HTTPS 代理：
    - 仅提取 protocol == 'https'，前置过滤 auth_required 与明确标定的 MITM/自签证书；
    - 不过滤 ssl_cert_valid/tls_to_target=False，避免误杀仅测 google.com 失败的国内/台港澳 ISP 节点；
    - 留空 egress_ip/asn，由后续 probe_https + enrich_proxies_metadata 实测真实出口与非机房属性。
    """
    if not urls:
        return 0

    log.info("-" * 50)
    log.info("开始拉取 ProxyGenerator 外部 HTTPS 代理源: %d 个候选镜像 (并发竞速模式)", len(urls))
    _, data = _race_fetch_json_list("ProxyGenerator HTTPS", urls, proxy=proxy, timeout=timeout)
    if not data:
        return 0

    candidates: list[tuple[str, int, str]] = []
    auth_filtered = 0
    mitm_filtered = 0

    for item in data:
        if not isinstance(item, dict):
            continue
        if str(item.get("protocol") or "").strip().lower() != "https":
            continue
        if item.get("auth_required") is True:
            auth_filtered += 1
            continue
        tls = item.get("tls") if isinstance(item.get("tls"), dict) else {}
        if tls.get("mitm_suspected") is True or tls.get("cert_self_signed") is True:
            mitm_filtered += 1
            continue

        host = str(item.get("ip") or "").strip().strip("[]")
        port = safe_int(item.get("port"), 0)
        if not host or not (1 <= port <= 65535):
            continue
        candidates.append((host, port, str(item.get("country") or "")))

    return _admit_external_https_candidates(
        "ProxyGenerator HTTPS",
        "proxygenerator",
        candidates,
        tombstone,
        scraped_proxies,
        existing_proxies,
        ip_cache,
        extra_filter_log=f", 认证过滤 {auth_filtered}, MITM/自签过滤 {mitm_filtered}",
    )


def fetch_cbx2jun_https_proxies(
    urls: list[str],
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxies: dict[str, dict | str],
    existing_proxies: dict[str, dict | str] | None = None,
    timeout: float = 12.0,
    ip_cache: dict[str, dict] | None = None,
) -> int:
    """
    专属拉取 CB-X2-Jun/proxy-lists (public/proxies.json) 中的已校验真 TLS HTTPS 代理：
    - 仅采信 protocol == 'https' 且 success > 0 的条目（跳过未校验噪声列表 proxy.txt）；
    - 严格跳过存量与同轮已抓取 key，留空出口/ASN 交由后续质检实测与非机房过滤。
    """
    if not urls:
        return 0

    log.info("-" * 50)
    log.info("开始拉取 CB-X2-Jun 外部 HTTPS 代理源: %d 个候选镜像 (并发竞速模式)", len(urls))
    _, data = _race_fetch_json_list("CB-X2-Jun HTTPS", urls, proxy=proxy, timeout=timeout)
    if not data:
        return 0

    candidates: list[tuple[str, int, str]] = []
    zero_success_filtered = 0

    for item in data:
        if not isinstance(item, dict):
            continue
        if str(item.get("protocol") or "").strip().lower() != "https":
            continue
        if safe_int(item.get("success"), 0) <= 0:
            zero_success_filtered += 1
            continue

        host = str(item.get("ip") or "").strip().strip("[]")
        port = safe_int(item.get("port"), 0)
        if not host or not (1 <= port <= 65535):
            continue
        candidates.append((host, port, str(item.get("country") or "")))

    return _admit_external_https_candidates(
        "CB-X2-Jun HTTPS",
        "cb-x2-jun",
        candidates,
        tombstone,
        scraped_proxies,
        existing_proxies,
        ip_cache,
        extra_filter_log=f", 零成功过滤 {zero_success_filtered}",
    )


_RE_IATA_COLO = re.compile(r"^[A-Z]{3}$")
_RE_GH_RAW_OWNER_REPO = re.compile(r"(?:^|/)raw\.githubusercontent\.com/([^/\s]+)/([^/\s]+)/")
_RE_JSDELIVR_OWNER_REPO = re.compile(r"cdn\.jsdelivr\.net/gh/([^/\s]+)/([^/\s@/]+)(?:@|/|(?=$))")
_RE_GH_RAW_FULL_PATH = re.compile(r"(?:^|/)raw\.githubusercontent\.com/[^/\s]+/[^/\s]+/([^?#\s]+)")
_RE_JSDELIVR_FULL_PATH = re.compile(r"cdn\.jsdelivr\.net/gh/[^/\s]+/[^/\s@/]+(?:@([^/\s?#]+))?/([^?#\s]*)")


def _canonical_json_source_group_key(url: str) -> tuple[str, str]:
    """生成 (来源标签, 规范化仓库/URL 路径) 分组键：同文件多镜像并发竞速，同仓不同路径文件独立抓取。"""
    u = str(url or "").strip()
    tag = _channel_tag_for_url(u)
    m_gh = _RE_GH_RAW_FULL_PATH.search(u)
    if m_gh:
        return tag, m_gh.group(1).lstrip("/")
    m_cdn = _RE_JSDELIVR_FULL_PATH.search(u)
    if m_cdn:
        branch = (m_cdn.group(1) or "main").strip()
        subpath = (m_cdn.group(2) or "").lstrip("/")
        return tag, f"{branch}/{subpath}"
    try:
        path_key = (urllib.parse.urlparse(u).path or "").lstrip("/")
    except Exception:
        path_key = ""
    return tag, path_key


def _group_proxyip_json_sources(zip_urls: list[str]) -> list[tuple[str, list[str]]]:
    """按 (来源标签, 规范化路径) 分组聚合 JSON URL：同文件多镜像并发竞速，不同来源/文件顺序独立抓取。"""
    groups: list[tuple[str, list[str]]] = []
    index_by_key: dict[tuple[str, str], int] = {}
    for raw_url in zip_urls or []:
        u = str(raw_url or "").strip()
        if not u:
            continue
        g_key = _canonical_json_source_group_key(u)
        if g_key not in index_by_key:
            index_by_key[g_key] = len(groups)
            groups.append((g_key[0], [u]))
        else:
            urls = groups[index_by_key[g_key]][1]
            if u not in urls:
                urls.append(u)
    return groups


def _is_xiaobei_record_schema(item: dict) -> bool:
    """识别 Xiaobei09/proxyip 专属记录结构（四键联动，避免仅凭 'type' 误判通用 JSON 源）。"""
    return (
        isinstance(item, dict)
        and {"type", "family", "rep", "cn"} <= item.keys()
        and item.get("type") in (None, "DC", "RES", "MOB", "PROXY")
        and isinstance(item.get("cn"), bool)
    )


def _detect_json_proxyip_source_kind(src_tag: str, data: list) -> str:
    """显式识别 JSON ProxyIP 数据源契约类型: 'cmliussss' | 'xiaobei09' | 'generic'。"""
    if src_tag == "@cmliussss_all":
        return "cmliussss"
    if src_tag == "@Xiaobei09/proxyip":
        return "xiaobei09"
    checked = 0
    for it in data or []:
        if not isinstance(it, dict):
            continue
        checked += 1
        meta = it.get("meta")
        if isinstance(meta, dict) and str(meta.get("hostname") or "").strip().lower() == "speed.cloudflare.com":
            return "cmliussss"
        if _is_xiaobei_record_schema(it):
            return "xiaobei09"
        if checked >= 50:
            break
    return "generic"


def _should_keep_json_proxyip_record(item: dict, source_kind: str = "generic") -> bool:
    """
    显式按数据源类型执行前置记录校验与筛选（避免用 'type' in item 隐式误杀通用 JSON 源）：
    - xiaobei09: 丢弃 type=None / DC / PROXY，仅放行 MOB 与 V4/DS/高信誉(rep>=95且cn=True) RES。
    - cmliussss: 要求包含有效 CF /meta (有效 asn 与真实出口 IP)，直接丢弃 404/错误响应。
    - generic: 全量放行，交由后续 CF/出口/机房门禁裁决。
    """
    if not isinstance(item, dict):
        return False
    if source_kind == "xiaobei09":
        raw_type = str(item.get("type") or "").strip().upper()
        if raw_type == "MOB":
            return True
        if raw_type == "RES":
            family = str(item.get("family") or "").strip().upper()
            if family in ("V4", "DS"):
                return True
            return safe_int(item.get("rep"), 0) >= 95 and item.get("cn") is True
        return False
    if source_kind == "cmliussss":
        meta = item.get("meta")
        if not isinstance(meta, dict):
            return False
        m_isp = str(meta.get("asOrganization") or meta.get("isp") or "").strip()
        m_code = _extract_asn_code(str(meta.get("asn") or "").strip(), m_isp)
        if not m_code:
            return False
        ex_ip, _ = _extract_json_record_exits(item, meta, {})
        return bool(ex_ip)
    return True


def _extract_json_record_ports(raw_port) -> list[int]:
    """安全提取并去重 JSON 节点条目中的合法端口列表。"""
    if isinstance(raw_port, list):
        candidates = [safe_int(p, 0) for p in raw_port]
    elif isinstance(raw_port, (int, str)):
        candidates = [safe_int(raw_port, 0)]
    else:
        candidates = [443]
    seen: set[int] = set()
    ports: list[int] = []
    for p in candidates:
        if 1 <= p <= 65535 and p not in seen:
            seen.add(p)
            ports.append(p)
    return ports


def _extract_json_record_exits(item: dict, meta: dict, real_exit: dict) -> tuple[str, str]:
    """
    从 meta / item / real_exit 中统一提取真实出口 IP，严格按 IPv4/IPv6 校验分流，
    避免上游把同个单栈 IP 同时写入 v4 与 v6 字段时引发类型错乱。
    返回: (exit_ip, exit_ipv6)
    """
    cand_ips: list[str] = []
    seen_raw: set[str] = set()
    for raw_field in (
        meta.get("clientIps"),
        meta.get("client_ips"),
        meta.get("clientIpv4"),
        meta.get("client_ipv4"),
        meta.get("clientIp"),
        meta.get("client_ip"),
        meta.get("clientIpv6"),
        meta.get("client_ipv6"),
        item.get("clientIp"),
        item.get("client_ip"),
        real_exit.get("v4"),
        real_exit.get("v6"),
        real_exit.get("ip"),
        real_exit.get("ips"),
    ):
        if raw_field:
            for ip_item in extract_ips(raw_field):
                if ip_item not in seen_raw:
                    seen_raw.add(ip_item)
                    cand_ips.append(ip_item)
    v4_candidates = [cip for cip in cand_ips if is_valid_ipv4(cip)]
    v6_candidates = [cip for cip in cand_ips if is_valid_ipv6(cip)]
    exit_v4 = v4_candidates[0] if v4_candidates else ""
    exit_v6 = v6_candidates[0] if v6_candidates else ""
    return (exit_v4 or exit_v6), exit_v6


def _extract_json_record_colo_and_location(
    item: dict,
    meta: dict,
    real_exit: dict,
    target_ip: str,
    local_ip_cache: dict[str, dict],
    overlay_cache: dict[str, dict] | None = None,
) -> tuple[str, str]:
    """安全提取 3 位大写机场码 colo 与规范 cf_location（绝不泄露上游 'ALL'/'-' 伪地区标签）。"""
    re_geo = real_exit.get("geo") if isinstance(real_exit.get("geo"), dict) else {}
    colo_obj = meta.get("colo")
    if isinstance(colo_obj, dict):
        raw_colo = str(colo_obj.get("iata") or "").strip().upper()
    elif colo_obj:
        raw_colo = str(colo_obj).strip().upper()
    else:
        raw_colo = str(re_geo.get("colo") or "").strip().upper()
    colo = raw_colo if _RE_IATA_COLO.fullmatch(raw_colo) else ""

    loc_parts: list[str] = []
    for part in (
        meta.get("continent_cn"),
        meta.get("country_cn") or meta.get("country"),
        meta.get("city") or meta.get("region"),
    ):
        p_str = str(part or "").strip()
        if p_str and p_str != "-" and p_str not in loc_parts:
            loc_parts.append(p_str)
    if loc_parts:
        return colo, " · ".join(loc_parts)

    cache_country = ""
    for src_cache in (overlay_cache, local_ip_cache):
        if isinstance(src_cache, dict):
            c_ent = src_cache.get(target_ip)
            if isinstance(c_ent, dict) and c_ent.get("country"):
                cache_country = c_ent.get("country")
                break
    re_cc = str(re_geo.get("country") or "").strip().upper()
    cc_code = ""
    for cand_cc in (re_cc, cache_country, item.get("exit")):
        c_u = str(cand_cc or "").strip().upper()
        if len(c_u) == 2 and c_u.isalpha() and c_u not in ("ALL", "UN"):
            cc_code = c_u
            break
    if not cc_code:
        return colo, ""

    c_name = COUNTRY_NAME_MAP.get(cc_code, cc_code)
    geo_parts = [c_name]
    city_str = str(re_geo.get("city") or "").strip() if (not re_cc or re_cc == cc_code) else ""
    if city_str and city_str.upper() not in ("-", "ALL", "UN", cc_code) and city_str != c_name:
        geo_parts.append(city_str)
    return colo, " · ".join(geo_parts)


def _fetch_json_proxyip_group(
    src_tag: str,
    mirror_urls: list[str],
    proxy: str,
    timeout: float,
) -> tuple[str, list]:
    """对同源多镜像执行并发竞速拉取（单源直拉），返回 (胜出URL, 原始列表)。"""
    def _fetch_single_zip_mirror(u: str) -> tuple[str, list]:
        txt = fetch_web_page(u, proxy=proxy, timeout=int(timeout))
        if not txt:
            raise ValueError("内容为空")
        parsed = json.loads(txt)
        if isinstance(parsed, dict):
            parsed = parsed.get("data", [])
        if not isinstance(parsed, list) or len(parsed) == 0:
            raise ValueError("返回 JSON 无有效节点数据列表")
        return u, parsed

    if len(mirror_urls) == 1:
        u = mirror_urls[0]
        try:
            t0 = time.time()
            success_url, data = _fetch_single_zip_mirror(u)
            log.info("单源拉取 ProxyIP [%s] 成功: %s (耗时 %.2fs, 原始记录数 %d)", src_tag, u, time.time() - t0, len(data))
            return success_url, data
        except Exception as e:
            log.warning("单源拉取 ProxyIP [%s] 失败: %s (%s)", src_tag, u, e)
            return "", []

    t_start = time.time()
    executor = ThreadPoolExecutor(max_workers=min(len(mirror_urls), 8), thread_name_prefix="proxyip-zip-race")
    try:
        future_to_url = {executor.submit(_fetch_single_zip_mirror, u): u for u in mirror_urls}
        for future in as_completed(future_to_url):
            cand_url = future_to_url[future]
            try:
                success_url, cand_data = future.result()
                cost = time.time() - t_start
                log.info(
                    "🏆 ProxyIP [%s] 镜像并发竞速胜出: %s (耗时 %.2fs, 原始记录 %d 条), 领先并率先采用！",
                    src_tag,
                    success_url,
                    cost,
                    len(cand_data),
                )
                return success_url, cand_data
            except Exception as e:
                log.debug("候选镜像 %s 竞速未达标或较慢: %s", cand_url, e)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    log.warning("ProxyIP [%s] 所有 %d 个候选镜像竞速拉取均失败，跳过该源", src_tag, len(mirror_urls))
    return "", []


def fetch_zip_proxyips(
    zip_urls: list[str],
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxyips: dict[str, dict],
    timeout: float = 30.0,
    ip_cache: dict[str, dict] | None = None,
    existing_proxyips: dict | None = None,
    existing_scan_ips: dict | None = None,
) -> tuple[int, list[dict]]:
    """
    拉取外部 ProxyIP 在线 JSON 聚合源（支持按规范路径自动分组，组内多镜像并发竞速、组间独立聚合）：
      - 显式识别并分流来源契约：cmliussss（提取出口 meta.asn 并过滤异常/已存重复）/ xiaobei09（高纯度子集筛选与同键全栈合并）/ generic（通用 JSON 全量提取）。
      - 严格遵循「出口即正义」：正确解析 real_exit / clientIps 并防错配校验 IPv4/IPv6，
        对需补全记录按需批量补全入/出口 ASN 画像，未收录 ASN 前置权威定性入库。
      - 拒收 Cloudflare 入口与 WARP/云主机出口，仅收录非机房精品 ProxyIP。
    返回: (有效新增 ProxyIP 条数, 未收录 ASN 列表)
    """
    source_groups = _group_proxyip_json_sources(zip_urls)
    if not source_groups:
        return 0, []

    log.info("-" * 50)
    log.info("开始拉取外部 ProxyIP JSON 聚合源: 共 %d 个来源组 (严控只收录非机房)", len(source_groups))

    cache_path = _ip_cache_path()
    local_ip_cache = ip_cache if isinstance(ip_cache, dict) else load_ip_cache(filepath=cache_path)
    existing_proxyips = existing_proxyips or {}
    existing_scan_ips = existing_scan_ips or {}
    now_bjt = datetime.now(TZ_BJT).strftime("%Y-%m-%d %H:%M:%S")
    total_added = 0
    unrecorded_asns_map: dict[str, dict] = {}

    for src_tag, mirror_urls in source_groups:
        success_url, data = _fetch_json_proxyip_group(src_tag, mirror_urls, proxy, timeout)
        if not data:
            continue

        source_kind = _detect_json_proxyip_source_kind(src_tag, data)
        probe_overlay: dict[str, dict] = {}

        def _resolve_effective_asn(*keys: str) -> tuple[str, str]:
            c_code, c_isp = resolve_authoritative_cache_asn(probe_overlay, *keys)
            if c_code:
                return c_code, c_isp
            return resolve_authoritative_cache_asn(local_ip_cache, *keys)

        # Pass 1: 显式分源校验筛选、同源 ip:port 去重/全栈归并、提取真实出口 IP 与 Cloudflare 拦截
        candidates: list[dict] = []
        seen_source_candidates: dict[str, dict] = {}
        type_filtered = 0
        existing_skipped = 0
        cf_filtered = 0
        tomb_filtered = 0
        dc_filtered = 0
        source_added = 0

        cf_tainted_keys: set[str] = set()
        cf_counted_keys: set[str] = set()
        if source_kind == "xiaobei09":
            for raw_it in data:
                if not isinstance(raw_it, dict):
                    continue
                raw_ip = str(raw_it.get("ip") or "").strip()
                raw_ports = _extract_json_record_ports(raw_it.get("port"))
                if not raw_ip or not raw_ports or not is_valid_host(raw_ip):
                    continue
                raw_re = raw_it.get("real_exit") if isinstance(raw_it.get("real_exit"), dict) else {}
                r_ex_ip, r_ex_v6 = _extract_json_record_exits(raw_it, {}, raw_re)
                if (
                    is_cloudflare_ingress(raw_ip, "", "", ip_cache=local_ip_cache)
                    or (r_ex_ip and is_cloudflare_ingress(r_ex_ip, "", "", ip_cache=local_ip_cache))
                    or (r_ex_v6 and is_cloudflare_ingress(r_ex_v6, "", "", ip_cache=local_ip_cache))
                ):
                    for rp in raw_ports:
                        cf_tainted_keys.add(f"{raw_ip}:{rp}")

        for item in data:
            if not isinstance(item, dict):
                continue
            if not _should_keep_json_proxyip_record(item, source_kind=source_kind):
                type_filtered += 1
                continue
            ip = str(item.get("ip") or "").strip()
            ports = _extract_json_record_ports(item.get("port"))
            if not ip or not ports or not is_valid_host(ip):
                continue

            meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
            real_exit = item.get("real_exit") if isinstance(item.get("real_exit"), dict) else {}

            if source_kind == "cmliussss":
                exit_ip, exit_ipv6 = _extract_json_record_exits(item, meta, {})
                meta_exit_isp = str(meta.get("asOrganization") or meta.get("isp") or "").strip()
                meta_exit_code = _extract_asn_code(str(meta.get("asn") or "").strip(), meta_exit_isp)
                if (
                    is_cloudflare_ingress(ip, "", "", ip_cache=local_ip_cache)
                    or (exit_ip and is_cloudflare_ingress(exit_ip, "", "", ip_cache=local_ip_cache))
                    or (exit_ipv6 and is_cloudflare_ingress(exit_ipv6, "", "", ip_cache=local_ip_cache))
                    or is_cloudflare_asn_or_isp(meta_exit_code, meta_exit_isp)
                ):
                    cf_filtered += 1
                    continue
                cached_ex_code, cached_ex_isp = resolve_authoritative_cache_asn(local_ip_cache, exit_ip, exit_ipv6)
                eff_ex_code = cached_ex_code or meta_exit_code
                eff_ex_isp = ASN_TO_PROVIDER.get(eff_ex_code) or cached_ex_isp or meta_exit_isp
                if eff_ex_code and is_asn_recorded(eff_ex_code):
                    if classify_asn(eff_ex_code, eff_ex_isp) == "datacenter" or is_cloudflare_asn_or_isp(eff_ex_code, eff_ex_isp):
                        dc_filtered += 1
                        continue
                valid_ports: list[int] = []
                for p in ports:
                    key = f"{ip}:{p}"
                    if key in seen_source_candidates:
                        continue
                    if is_tombstoned(key, tombstone):
                        tomb_filtered += 1
                        continue
                    if key in existing_proxyips or key in existing_scan_ips:
                        existing_skipped += 1
                        continue
                    existing_scraped = scraped_proxyips.get(key)
                    if isinstance(existing_scraped, dict) and existing_scraped.get("exit_ip"):
                        existing_skipped += 1
                        continue
                    valid_ports.append(p)
                if not valid_ports:
                    continue
                cand = {
                    "source_kind": "cmliussss",
                    "item": item,
                    "meta": meta,
                    "real_exit": {},
                    "ip": ip,
                    "ports": valid_ports,
                    "raw_asn": "",
                    "raw_isp": "",
                    "ing_code": "",
                    "meta_exit_code": meta_exit_code,
                    "meta_exit_isp": meta_exit_isp,
                    "exit_ip": exit_ip,
                    "exit_ipv6": exit_ipv6,
                    "needs_online_asn": False,
                }
                candidates.append(cand)
                for p in valid_ports:
                    seen_source_candidates[f"{ip}:{p}"] = cand
                continue

            if source_kind == "xiaobei09":
                exit_ip, exit_ipv6 = _extract_json_record_exits(item, {}, real_exit)
                cur_v4 = exit_ip if is_valid_ipv4(exit_ip) else ""
                cur_v6 = exit_ipv6 if is_valid_ipv6(exit_ipv6) else ""
                for p in ports:
                    key = f"{ip}:{p}"
                    if key in cf_tainted_keys:
                        if key not in cf_counted_keys:
                            cf_filtered += 1
                            cf_counted_keys.add(key)
                        continue
                    if key in seen_source_candidates:
                        prev = seen_source_candidates[key]
                        if cur_v4 and not prev["exit_v4"]:
                            prev["exit_v4"] = cur_v4
                        if cur_v6 and not prev["exit_v6"]:
                            prev["exit_v6"] = cur_v6
                        prev["exit_ip"] = prev["exit_v4"] or prev["exit_v6"]
                        prev["exit_ipv6"] = prev["exit_v6"]
                        cur_geo = real_exit.get("geo") if isinstance(real_exit.get("geo"), dict) else {}
                        prev_geo = prev["real_exit"].get("geo") if isinstance(prev["real_exit"].get("geo"), dict) else {}
                        if cur_geo and (not prev_geo or (cur_geo.get("colo") and not prev_geo.get("colo"))):
                            merged_re = dict(prev["real_exit"])
                            merged_re["geo"] = cur_geo
                            prev["real_exit"] = merged_re
                        cur_exit_cc = str(item.get("exit") or "").strip().upper()
                        prev_exit_cc = str(prev["item"].get("exit") or "").strip().upper()
                        if cur_exit_cc and cur_exit_cc != "ALL" and (not prev_exit_cc or prev_exit_cc == "ALL"):
                            prev["item"] = item
                        continue
                    if is_tombstoned(key, tombstone):
                        tomb_filtered += 1
                        continue
                    if key in existing_proxyips or key in existing_scan_ips or key in scraped_proxyips:
                        existing_skipped += 1
                        continue
                    cand = {
                        "source_kind": "xiaobei09",
                        "item": item,
                        "meta": {},
                        "real_exit": dict(real_exit) if real_exit else {},
                        "ip": ip,
                        "ports": [p],
                        "raw_asn": "",
                        "raw_isp": "",
                        "ing_code": "",
                        "meta_exit_code": "",
                        "meta_exit_isp": "",
                        "exit_v4": cur_v4,
                        "exit_v6": cur_v6,
                        "exit_ip": cur_v4 or cur_v6,
                        "exit_ipv6": cur_v6,
                        "needs_online_asn": True,
                    }
                    candidates.append(cand)
                    seen_source_candidates[key] = cand
                continue

            # generic 通用 JSON 数据源（自定义 PROXYIP_ZIP_URLS 等）
            raw_asn = str(meta.get("asn") or item.get("asn") or "").strip()
            raw_isp = str(meta.get("asOrganization") or meta.get("isp") or item.get("asOrganization") or item.get("isp") or "").strip()
            ing_code = _extract_asn_code(raw_asn, raw_isp)
            exit_ip, exit_ipv6 = _extract_json_record_exits(item, meta, real_exit)
            if (
                is_cloudflare_ingress(ip, ing_code, raw_isp, ip_cache=local_ip_cache)
                or (exit_ip and is_cloudflare_ingress(exit_ip, "", "", ip_cache=local_ip_cache))
                or (exit_ipv6 and is_cloudflare_ingress(exit_ipv6, "", "", ip_cache=local_ip_cache))
            ):
                cf_filtered += 1
                continue

            valid_ports = []
            for p in ports:
                key = f"{ip}:{p}"
                if key in seen_source_candidates:
                    prev = seen_source_candidates[key]
                    if exit_ip and not prev["exit_ip"] and len(prev["ports"]) == 1:
                        prev["exit_ip"] = exit_ip
                        prev["exit_ipv6"] = exit_ipv6
                        prev["real_exit"] = real_exit
                        if item.get("exit") and not prev["item"].get("exit"):
                            prev["item"] = item
                    continue
                if is_tombstoned(key, tombstone):
                    tomb_filtered += 1
                    continue
                if key in existing_proxyips or key in existing_scan_ips:
                    existing_skipped += 1
                    continue
                if not raw_asn and key in scraped_proxyips:
                    existing_skipped += 1
                    continue
                valid_ports.append(p)

            if not valid_ports:
                continue

            cand = {
                "source_kind": "generic",
                "item": item,
                "meta": meta,
                "real_exit": real_exit,
                "ip": ip,
                "ports": valid_ports,
                "raw_asn": raw_asn,
                "raw_isp": raw_isp,
                "ing_code": ing_code,
                "meta_exit_code": "",
                "meta_exit_isp": "",
                "exit_ip": exit_ip,
                "exit_ipv6": exit_ipv6,
                "needs_online_asn": not bool(raw_asn),
            }
            candidates.append(cand)
            for p in valid_ports:
                seen_source_candidates[f"{ip}:{p}"] = cand

        if not candidates:
            log.info(
                "外部 ProxyIP 源 [%s] 无新候选需处理 (类型筛选 %d, 已有跳过 %d, CF 拦截 %d, 机房跳过 %d, 墓地 %d)",
                src_tag, type_filtered, existing_skipped, cf_filtered, dc_filtered, tomb_filtered,
            )
            continue

        # Pass 2: 仅对需补全 ASN 的纯新增记录，按需批量在线补全入/出口 IP 画像（跳过已知机房出口对应的入口及冷却期内 IP，零写临时机房缓存）
        now_ts = int(time.time())
        missing_ips: list[str] = []
        missing_seen: set[str] = set()
        for c in candidates:
            if not c["needs_online_asn"]:
                continue
            ip = c["ip"]
            ex_ip = c["exit_ip"]
            ex_ipv6 = c["exit_ipv6"]
            has_sep = bool((ex_ip and ex_ip != ip) or (ex_ipv6 and ex_ipv6 != ip))
            if has_sep:
                ce_code, ce_isp = resolve_authoritative_cache_asn(local_ip_cache, ex_ip, ex_ipv6)
                if ce_code and is_asn_recorded(ce_code) and (
                    classify_asn(ce_code, ce_isp) == "datacenter" or is_cloudflare_asn_or_isp(ce_code, ce_isp)
                ):
                    continue
            for check_ip in (ex_ip, ex_ipv6, ip):
                if (
                    not check_ip
                    or check_ip in missing_seen
                    or check_ip in _SESSION_FAILED_IPS
                    or not is_valid_public_ip(check_ip)
                    or _is_in_probe_cooldown(local_ip_cache, check_ip, now_ts)
                ):
                    continue
                ent = local_ip_cache.get(check_ip)
                if isinstance(ent, dict) and ent.get("asn") and ent.get("country"):
                    continue
                missing_seen.add(check_ip)
                missing_ips.append(check_ip)

        if missing_ips:
            log.info("外部 ProxyIP 源 [%s] 发现 %d 个缺失缓存公网 IP，启动批量 ASN 在线补全...", src_tag, len(missing_ips))
            batch_res = resolve_asn_batch_online(missing_ips, persist=False, cache_path=cache_path) or {}
            for mip in missing_ips:
                if mip in batch_res and batch_res[mip] and batch_res[mip][0]:
                    b_asn, b_isp = batch_res[mip]
                    b_code = _extract_asn_code(b_asn, b_isp) or b_asn
                    std_b_isp = ASN_TO_PROVIDER.get(b_code) or b_isp
                    old_cc = (local_ip_cache.get(mip) or {}).get("country", "") if isinstance(local_ip_cache.get(mip), dict) else ""
                    b_cc = pop_online_country(mip) or old_cc or ""
                    b_city = pop_online_city(mip) or ""
                    ov_entry = {
                        "asn": b_code,
                        "isp": std_b_isp,
                        "net_type": ASN_EXACT_NET_TYPE.get(b_code) or classify_asn(b_code, std_b_isp),
                        "country": get_country_code(b_cc) or b_cc,
                    }
                    if b_city:
                        ov_entry["city"] = b_city
                    probe_overlay[mip] = ov_entry
                else:
                    _SESSION_FAILED_IPS.add(mip)
                    if not resolve_authoritative_cache_asn(local_ip_cache, mip)[0]:
                        failed_ent = dict(local_ip_cache.get(mip)) if isinstance(local_ip_cache.get(mip), dict) else {}
                        failed_ent.setdefault("asn", "")
                        failed_ent["probe_failed_at"] = now_ts
                        local_ip_cache[mip] = failed_ent

        # Pass 3: 前置定性入/出口未收录 ASN，确保后续 DC 过滤不误杀新收录 ISP（若已知出口为机房则跳过入口预丰富）
        pre_enrich_map: dict[str, dict] = {}
        for c in candidates:
            ip = c["ip"]
            ex_ip = c["exit_ip"]
            ex_ipv6 = c["exit_ipv6"]
            n_ports = len(c["ports"])
            if c["source_kind"] == "cmliussss":
                c_ex_code, c_ex_isp = _resolve_effective_asn(ex_ip, ex_ipv6)
                eff_ex_code = c_ex_code or c["meta_exit_code"]
                eff_ex_isp = ASN_TO_PROVIDER.get(eff_ex_code) or c_ex_isp or c["meta_exit_isp"]
                if eff_ex_code and is_asn_recorded(eff_ex_code) and (
                    classify_asn(eff_ex_code, eff_ex_isp) == "datacenter" or is_cloudflare_asn_or_isp(eff_ex_code, eff_ex_isp)
                ):
                    continue
                if eff_ex_code and not is_cloudflare_asn_or_isp(eff_ex_code, eff_ex_isp) and not is_asn_recorded(eff_ex_code):
                    if eff_ex_code not in pre_enrich_map:
                        pre_enrich_map[eff_ex_code] = {"asn": eff_ex_code, "isp": eff_ex_isp, "org": eff_ex_isp, "ip": ex_ip or ex_ipv6 or ip, "count": 0}
                    pre_enrich_map[eff_ex_code]["count"] += n_ports
                c_ing_code, c_ing_isp = _resolve_effective_asn(ip)
                if c_ing_code and not is_cloudflare_asn_or_isp(c_ing_code, c_ing_isp) and not is_asn_recorded(c_ing_code):
                    if c_ing_code not in pre_enrich_map:
                        pre_enrich_map[c_ing_code] = {"asn": c_ing_code, "isp": c_ing_isp, "org": c_ing_isp, "ip": ip, "count": 0}
                    pre_enrich_map[c_ing_code]["count"] += n_ports
                continue

            has_sep = bool((ex_ip and ex_ip != ip) or (ex_ipv6 and ex_ipv6 != ip))
            if has_sep:
                c_ex_code, c_ex_isp = _resolve_effective_asn(ex_ip, ex_ipv6)
                if c_ex_code and is_asn_recorded(c_ex_code) and (
                    classify_asn(c_ex_code, c_ex_isp) == "datacenter" or is_cloudflare_asn_or_isp(c_ex_code, c_ex_isp)
                ):
                    continue
                if c_ex_code and not is_cloudflare_asn_or_isp(c_ex_code, c_ex_isp) and not is_asn_recorded(c_ex_code):
                    if c_ex_code not in pre_enrich_map:
                        pre_enrich_map[c_ex_code] = {"asn": c_ex_code, "isp": c_ex_isp, "org": c_ex_isp, "ip": ex_ip or ex_ipv6, "count": 0}
                    pre_enrich_map[c_ex_code]["count"] += n_ports
            c_ing_code, c_ing_isp = _resolve_effective_asn(ip)
            eff_ing_code = c_ing_code or c["ing_code"]
            eff_ing_isp = c_ing_isp or c["raw_isp"]
            if eff_ing_code and not is_cloudflare_asn_or_isp(eff_ing_code, eff_ing_isp) and not is_asn_recorded(eff_ing_code):
                if eff_ing_code not in pre_enrich_map:
                    pre_enrich_map[eff_ing_code] = {"asn": eff_ing_code, "isp": eff_ing_isp, "org": eff_ing_isp, "ip": ip, "count": 0}
                pre_enrich_map[eff_ing_code]["count"] += n_ports

        if pre_enrich_map:
            log.info("外部 ProxyIP 源 [%s] 发现 %d 个未收录候选 ASN，前置执行权威探针定性入库...", src_tag, len(pre_enrich_map))
            auto_enrich_and_save_asns(list(pre_enrich_map.values()), proxy=proxy)
            for asn_code, p_item in pre_enrich_map.items():
                if is_asn_recorded(asn_code):
                    auth_org = ASN_TO_PROVIDER.get(asn_code) or p_item.get("org") or p_item.get("isp") or ""
                    unrecorded_asns_map[asn_code] = {
                        "asn": asn_code,
                        "org": auth_org,
                        "isp": auth_org,
                        "ip": p_item.get("ip", ""),
                        "net_type": classify_asn(asn_code, auth_org),
                        "count": max(1, safe_int(p_item.get("count"), 1)),
                        "already_enriched": True,
                    }

        # Pass 4: 出口优先裁决非机房准入，并标准化填充 17 列结构（仅将准入节点的临时缓存晋升至 local_ip_cache）
        for c in candidates:
            c_kind = c["source_kind"]
            item = c["item"]
            meta = c["meta"]
            real_exit = c["real_exit"]
            ip = c["ip"]
            ports = c["ports"]
            raw_asn = c["raw_asn"]
            raw_isp = c["raw_isp"]
            asn_code = c["ing_code"]
            exit_ip = c["exit_ip"]
            exit_ipv6 = c["exit_ipv6"]
            has_separate_exit = bool((exit_ip and exit_ip != ip) or (exit_ipv6 and exit_ipv6 != ip))

            if c_kind == "cmliussss":
                cached_ex_code, cached_ex_isp = _resolve_effective_asn(exit_ip, exit_ipv6)
                eff_ex_code = cached_ex_code or c["meta_exit_code"]
                eff_ex_isp = cached_ex_isp or c["meta_exit_isp"]
                if eff_ex_code and eff_ex_code in ASN_TO_PROVIDER and ASN_TO_PROVIDER[eff_ex_code]:
                    eff_ex_isp = ASN_TO_PROVIDER[eff_ex_code]
                eff_net_type = classify_asn(eff_ex_code, eff_ex_isp)
                if eff_net_type == "datacenter" or is_cloudflare_asn_or_isp(eff_ex_code, eff_ex_isp):
                    dc_filtered += 1
                    continue

                cached_ing_code, cached_ing_isp = _resolve_effective_asn(ip)
                if cached_ing_code:
                    asn_code = cached_ing_code
                    raw_isp = ASN_TO_PROVIDER.get(cached_ing_code) or cached_ing_isp
                elif not has_separate_exit:
                    asn_code = eff_ex_code
                    raw_isp = eff_ex_isp
                else:
                    asn_code = ""
                    raw_isp = ""
                if is_cloudflare_ingress(ip, asn_code, raw_isp, ip_cache=local_ip_cache):
                    cf_filtered += 1
                    continue

                formatted_asn = format_asn_isp(asn_code, raw_isp) if asn_code else ""
                formatted_exit_asn = format_asn_isp(eff_ex_code, eff_ex_isp) if eff_ex_code else ""
                formatted_exit_isp = eff_ex_isp
                eff_asn_code = eff_ex_code
                eff_isp = eff_ex_isp
            else:
                cached_ing_code, cached_ing_isp = _resolve_effective_asn(ip)
                if cached_ing_code:
                    asn_code = cached_ing_code
                    raw_isp = cached_ing_isp or raw_isp
                if asn_code and asn_code in ASN_TO_PROVIDER and ASN_TO_PROVIDER[asn_code]:
                    raw_isp = ASN_TO_PROVIDER[asn_code]

                if (
                    is_cloudflare_ingress(ip, asn_code, raw_isp, ip_cache=local_ip_cache)
                    or (probe_overlay and is_cloudflare_ingress(ip, asn_code, raw_isp, ip_cache=probe_overlay))
                ):
                    cf_filtered += 1
                    continue

                sep_exit_asn = ""
                sep_exit_isp = ""
                eff_asn_code = asn_code
                eff_isp = raw_isp

                if has_separate_exit:
                    if (
                        (exit_ip and (is_cloudflare_ingress(exit_ip, "", "", ip_cache=local_ip_cache) or is_cloudflare_ingress(exit_ip, "", "", ip_cache=probe_overlay)))
                        or (exit_ipv6 and (is_cloudflare_ingress(exit_ipv6, "", "", ip_cache=local_ip_cache) or is_cloudflare_ingress(exit_ipv6, "", "", ip_cache=probe_overlay)))
                    ):
                        dc_filtered += 1
                        continue
                    cached_ex_code, cached_ex_isp = _resolve_effective_asn(exit_ip, exit_ipv6)
                    if cached_ex_code:
                        if cached_ex_code in ASN_TO_PROVIDER and ASN_TO_PROVIDER[cached_ex_code]:
                            cached_ex_isp = ASN_TO_PROVIDER[cached_ex_code]
                        eff_exit_nt = classify_asn(cached_ex_code, cached_ex_isp)
                        if eff_exit_nt == "datacenter" or is_cloudflare_asn_or_isp(cached_ex_code, cached_ex_isp):
                            dc_filtered += 1
                            continue
                        sep_exit_asn = format_asn_isp(cached_ex_code, cached_ex_isp)
                        sep_exit_isp = cached_ex_isp
                        eff_net_type = eff_exit_nt
                        eff_asn_code = cached_ex_code
                        eff_isp = cached_ex_isp
                    else:
                        ing_net_type = classify_asn(asn_code, raw_isp)
                        if ing_net_type == "datacenter":
                            dc_filtered += 1
                            continue
                        eff_net_type = ing_net_type
                else:
                    ing_net_type = classify_asn(asn_code, raw_isp)
                    if ing_net_type == "datacenter":
                        dc_filtered += 1
                        continue
                    eff_net_type = ing_net_type

                formatted_asn = format_asn_isp(asn_code or raw_asn, raw_isp)
                formatted_exit_asn = sep_exit_asn if has_separate_exit else (formatted_asn if (exit_ip or exit_ipv6) else "")
                formatted_exit_isp = sep_exit_isp if has_separate_exit else (raw_isp if (exit_ip or exit_ipv6) else "")

            colo, cf_location = _extract_json_record_colo_and_location(
                item, meta, real_exit, exit_ip or ip, local_ip_cache, overlay_cache=probe_overlay
            )

            admitted_any = False
            for port in ports:
                key = f"{ip}:{port}"
                if is_tombstoned(key, tombstone):
                    continue

                tls = "false" if port in _PLAIN_HTTP_PORTS else "true"
                proxyip_item = {
                    "ip": ip,
                    "port": str(port),
                    "tls": tls,
                    "delay_ms": 0,
                    "speed_kbs": 0,
                    "colo": colo,
                    "cf_location": cf_location,
                    "isp": raw_isp,
                    "asn": formatted_asn,
                    "raw_asn": asn_code,
                    "exit_ip": exit_ip,
                    "exit_ipv6": exit_ipv6,
                    "exit_asn": formatted_exit_asn,
                    "exit_isp": formatted_exit_isp,
                    "first_seen": now_bjt,
                    "channel": src_tag,
                    "fail_count": 0,
                    "net_type": eff_net_type,
                }

                if key not in scraped_proxyips:
                    scraped_proxyips[key] = proxyip_item
                    source_added += 1
                    total_added += 1
                    admitted_any = True
                    if eff_asn_code and eff_asn_code not in unrecorded_asns_map and not is_asn_recorded(eff_asn_code, eff_isp):
                        unrecorded_asns_map[eff_asn_code] = {
                            "asn": eff_asn_code,
                            "org": eff_isp,
                            "isp": eff_isp,
                            "ip": (exit_ip or exit_ipv6 or ip) if has_separate_exit else ip,
                            "net_type": eff_net_type,
                            "count": 1,
                            "already_enriched": False,
                        }
                    elif eff_asn_code and eff_asn_code in unrecorded_asns_map and not unrecorded_asns_map[eff_asn_code].get("already_enriched"):
                        unrecorded_asns_map[eff_asn_code]["count"] += 1
                elif isinstance(scraped_proxyips[key], dict):
                    admitted_any = True
                    for mk in ("colo", "cf_location", "isp", "asn", "net_type", "exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "raw_asn"):
                        if proxyip_item.get(mk) and not scraped_proxyips[key].get(mk):
                            scraped_proxyips[key][mk] = proxyip_item[mk]
            if admitted_any and probe_overlay:
                for aip in (ip, exit_ip, exit_ipv6):
                    if aip and aip in probe_overlay:
                        local_ip_cache[aip] = probe_overlay[aip]

        log.info(
            "外部 ProxyIP 源 [%s] 过滤与提取完成 (%s): 类型过滤 %d, 已有跳过 %d, CF 拦截 %d, 剔除机房 %d, 新增非机房 %d",
            src_tag,
            success_url,
            type_filtered,
            existing_skipped,
            cf_filtered,
            dc_filtered,
            source_added,
        )

    log.info(
        "外部 ProxyIP JSON 聚合源全组汇总完成: 新增非机房 %d 条, 发现/定性未收录 ASN %d 个",
        total_added,
        len(unrecorded_asns_map),
    )

    return total_added, list(unrecorded_asns_map.values())


_HTML_OR_CHALLENGE_MARKERS = (
    "<!doctype",
    "<html",
    "just a moment",
    "challenge-platform",
    "cf-error",
    "access denied",
    "enable javascript",
)


def _looks_like_html_or_challenge(raw_text: str) -> bool:
    """识别 HTML 错误页、WAF Challenge 或 JSON 错误响应，防止将非纯文本页面误解析入池。"""
    stripped = str(raw_text or "").lstrip()
    if not stripped:
        return True
    head_lower = stripped[:4096].lower()
    if head_lower.startswith(("<!doctype", "<html", "{", "[")):
        return True
    return any(marker in head_lower for marker in _HTML_OR_CHALLENGE_MARKERS)


def _extract_plain_text_proxyip_endpoints(raw_text: str) -> list[tuple[str, int]] | None:
    """
    安全解析纯文本 ProxyIP/反代列表（支持 IPv4:Port、[IPv6]:Port 与 # 备注）；
    若响应为空或疑似 HTML/WAF 拦截页，返回 None。
    """
    if _looks_like_html_or_challenge(raw_text):
        return None
    cleaned_lines: list[str] = []
    for raw_line in raw_text.splitlines():
        clean_line = raw_line.split("#", 1)[0].strip()
        if clean_line:
            cleaned_lines.append(clean_line)
    if not cleaned_lines:
        return []
    return parse_proxyip_txt_endpoints(cleaned_lines, default_port=443, allow_bare_ip=False)


def _channel_tag_for_url(url: str) -> str:
    """从外部 ProxyIP URL 生成简洁可溯源标签（如 @cmliussss_all / @owner/repo / @host）。"""
    url_str = str(url or "").strip()
    if not url_str:
        return "@external_txt"
    try:
        parsed = urllib.parse.urlparse(url_str)
        host = (parsed.hostname or "").strip().lower()
    except Exception:
        host = ""
    if "zip.cm.edu.kg" in host:
        return "@cmliussss_all"
    m_gh = _RE_GH_RAW_OWNER_REPO.search(url_str)
    if m_gh:
        return f"@{m_gh.group(1)}/{m_gh.group(2)}"
    m_cdn = _RE_JSDELIVR_OWNER_REPO.search(url_str)
    if m_cdn:
        return f"@{m_cdn.group(1)}/{m_cdn.group(2)}"
    return f"@{host}" if host else "@external_txt"


def fetch_text_proxyips(
    text_urls: list[str],
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxyips: dict[str, dict],
    scraped_scan_ips: dict[str, dict],
    existing_proxyips: dict | None = None,
    existing_scan_ips: dict | None = None,
    ip_cache: dict[str, dict] | None = None,
    timeout: float = 15.0,
) -> tuple[int, int, list[dict]]:
    """
    拉取外部纯文本 IP:Port ProxyIP/优选反代源，严格过滤 HTML/WAF 页、Cloudflare 入口、
    墓地黑名单与已有/前置来源节点；仅对纯新增节点补全 ASN 画像并按非机房/机房双路分流。
    返回: (新增非机房 ProxyIP 条数, 新增机房 ScanIP 条数, 未收录 ASN 列表)
    """
    if not text_urls:
        return 0, 0, []

    log.info("-" * 50)
    log.info("开始拉取外部纯文本 ProxyIP 源: %d 个链接 (仅收纯新增并按属性双路分流)", len(text_urls))

    existing_proxyips = existing_proxyips or {}
    existing_scan_ips = existing_scan_ips or {}

    candidate_endpoints: list[tuple[str, str, int]] = []
    seen_keys: set[str] = set()
    existing_skipped = 0
    tomb_filtered = 0
    cf_filtered = 0
    failed_sources = 0

    for url in text_urls:
        try:
            raw_text = fetch_web_page(url, proxy=proxy, timeout=int(timeout))
        except Exception as e:
            failed_sources += 1
            log.warning("拉取外部文本 ProxyIP 源失败 (%s): %s", url, e)
            continue

        parsed_eps = _extract_plain_text_proxyip_endpoints(raw_text)
        if parsed_eps is None:
            failed_sources += 1
            log.warning("外部文本 ProxyIP 源返回空响应或疑似 HTML/WAF 拦截页，已跳过: %s", url)
            continue

        src_tag = _channel_tag_for_url(url)
        for ip_val, port_val in parsed_eps:
            key = f"{ip_val}:{port_val}"
            if key in seen_keys:
                continue
            seen_keys.add(key)

            if (
                key in existing_proxyips
                or key in existing_scan_ips
                or key in scraped_proxyips
                or key in scraped_scan_ips
            ):
                existing_skipped += 1
                continue
            if is_cloudflare_ingress(ip_val, "", ""):
                cf_filtered += 1
                continue
            if is_tombstoned(key, tombstone):
                tomb_filtered += 1
                continue

            candidate_endpoints.append((src_tag, ip_val, port_val))

    if not candidate_endpoints:
        log.info(
            "外部文本 ProxyIP 源提取完成: 无纯新增候选 (已有/重复跳过 %d, 墓地跳过 %d, CF 拦截 %d, 异常/HTML 源跳过 %d)",
            existing_skipped,
            tomb_filtered,
            cf_filtered,
            failed_sources,
        )
        return 0, 0, []

    active_endpoints, local_cache, unrecorded_asns_map, extra_tomb = _prepare_domain_candidates(
        candidate_endpoints, tombstone, ip_cache, proxy, pool_label="外部文本 ProxyIP"
    )
    tomb_filtered += extra_tomb

    now_bjt = datetime.now(TZ_BJT).strftime("%Y-%m-%d %H:%M:%S")
    proxy_added = 0
    scan_added = 0

    for src_tag, ip_val, port_val in active_endpoints:
        asn_code, raw_isp, formatted_asn, cf_location, net_type = _enrich_domain_endpoint_meta(ip_val, local_cache)
        if is_cloudflare_ingress(ip_val, asn_code, raw_isp, ip_cache=local_cache):
            cf_filtered += 1
            continue

        key = f"{ip_val}:{port_val}"
        item = {
            "ip": ip_val,
            "port": str(port_val),
            "tls": "false" if port_val in _PLAIN_HTTP_PORTS else "true",
            "delay_ms": 0,
            "speed_kbs": 0,
            "colo": "",
            "cf_location": cf_location,
            "isp": raw_isp,
            "asn": formatted_asn,
            "raw_asn": asn_code,
            "exit_ip": "",
            "exit_ipv6": "",
            "exit_asn": "",
            "exit_isp": "",
            "first_seen": now_bjt,
            "channel": src_tag,
            "fail_count": 0,
            "net_type": net_type,
        }
        is_p, eff_nt = classify_node_proxyip_or_scan(item, local_cache)
        item["net_type"] = eff_nt
        _record_unrecorded_asn(unrecorded_asns_map, asn_code, raw_isp, ip_val, eff_nt)

        if is_p:
            if key not in scraped_proxyips:
                scraped_proxyips[key] = item
                proxy_added += 1
        elif key not in scraped_scan_ips:
            scraped_scan_ips[key] = item
            scan_added += 1

    log.info(
        "外部文本 ProxyIP 源提取完成: 非机房 ProxyIP 新增 %d 条, 机房扫描优选新增 %d 条 (已有/重复跳过 %d, 墓地跳过 %d, CF 拦截 %d, 异常/HTML 源跳过 %d, 未收录 ASN %d)",
        proxy_added,
        scan_added,
        existing_skipped,
        tomb_filtered,
        cf_filtered,
        failed_sources,
        len(unrecorded_asns_map),
    )
    return proxy_added, scan_added, list(unrecorded_asns_map.values())


def load_domain_manifest(filepath: str) -> list[str]:
    """
    读取人工维护的域名清单文件（每行一个 domain 或 domain:port，忽略空行与 # 注释）。
    文件不存在时返回空列表；遇到格式无效的非空行仅记录告警并跳过。
    """
    if not filepath or not os.path.isfile(filepath):
        return []
    try:
        with open(filepath, "r", encoding="utf-8-sig") as f:
            raw_lines = f.read().splitlines()
    except OSError as e:
        log.warning("读取域名清单文件失败 (%s): %s", filepath, e)
        return []

    specs: list[str] = []
    seen_domains: set[str] = set()
    for line_no, raw_line in enumerate(raw_lines, start=1):
        clean_line = raw_line.split("#", 1)[0].strip()
        if not clean_line:
            continue
        parsed = parse_proxyip_domain_spec(clean_line)
        if not parsed:
            log.warning("域名清单 %s 第 %d 行格式无效，已跳过: %r", filepath, line_no, clean_line)
            continue
        dom, port = parsed
        if dom in seen_domains:
            continue
        seen_domains.add(dom)
        specs.append(f"{dom}:{port}" if port != 443 else dom)
    return specs


def _parse_domain_manifest_specs(domain_specs: list[str]) -> list[tuple[str, int]]:
    """规范化并按域名去重解析清单配置列表。"""
    parsed_specs: list[tuple[str, int]] = []
    seen_domains: set[str] = set()
    for raw_spec in domain_specs:
        parsed = parse_proxyip_domain_spec(raw_spec)
        if parsed and parsed[0] not in seen_domains:
            seen_domains.add(parsed[0])
            parsed_specs.append(parsed)
    return parsed_specs


def _resolve_domain_endpoints_doh(
    parsed_specs: list[tuple[str, int]],
    *,
    include_txt: bool,
    timeout: float,
    proxy: str,
    pool_label: str,
) -> list[tuple[str, str, int]]:
    """并发通过 DoH 查询域名 A（以及可选 TXT）记录并返回去重后的公网 IP:Port 列表。"""

    def _resolve_single_domain(
        spec: tuple[str, int],
    ) -> tuple[str, list[tuple[str, int]], list[str], bool, str, list[str], bool, str]:
        dom, def_port = spec
        a_ips, a_ok, a_detail = doh_query_dns_records(dom, record_type="A", timeout=timeout, proxy=proxy)
        txt_recs: list[str] = []
        txt_ok, txt_detail = True, "skipped"
        txt_eps: list[tuple[str, int]] = []
        if include_txt:
            txt_recs, txt_ok, txt_detail = doh_query_dns_records(dom, record_type="TXT", timeout=timeout, proxy=proxy)
            txt_eps = parse_proxyip_txt_endpoints(txt_recs, default_port=def_port, allow_bare_ip=False)

        eps: list[tuple[str, int]] = []
        seen_ep: set[tuple[str, int]] = set()
        for ip_val in a_ips:
            if is_valid_public_ip(ip_val):
                pair = (ip_val, def_port)
                if pair not in seen_ep:
                    seen_ep.add(pair)
                    eps.append(pair)
        for ip_val, port_val in txt_eps:
            if is_valid_public_ip(ip_val) and 1 <= port_val <= 65535:
                pair = (ip_val, port_val)
                if pair not in seen_ep:
                    seen_ep.add(pair)
                    eps.append(pair)
        return dom, eps, a_ips, a_ok, a_detail, txt_recs, txt_ok, txt_detail

    domain_endpoints: list[tuple[str, str, int]] = []
    workers = min(8, max(1, len(parsed_specs)))
    thread_prefix = "proxyip-doh" if include_txt else "cfip-doh"
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=thread_prefix) as pool:
        futures = {pool.submit(_resolve_single_domain, spec): spec[0] for spec in parsed_specs}
        for fut in as_completed(futures):
            dom_name = futures[fut]
            try:
                dom, eps, a_ips, a_ok, a_detail, txt_recs, txt_ok, txt_detail = fut.result()
                if not a_ok:
                    log.warning("%s 域名 %s DoH A 记录查询失败: %s", pool_label, dom, a_detail)
                if include_txt and not txt_ok:
                    log.warning(
                        "%s 域名 %s DoH TXT 记录查询失败（非权威确认空值，可能缺失非 443 端口端点）: %s",
                        pool_label,
                        dom,
                        txt_detail,
                    )
                if eps:
                    for ip_val, port_val in eps:
                        domain_endpoints.append((dom, ip_val, port_val))
                    if include_txt:
                        log.info(
                            "%s 域名 %s DoH 展开候选: A=%d 条 (%s), TXT=%d 条 (%s) -> 提取 %d 个 IP:Port",
                            pool_label,
                            dom,
                            len(a_ips),
                            a_detail,
                            len(txt_recs),
                            txt_detail,
                            len(eps),
                        )
                    else:
                        log.info(
                            "%s 域名 %s DoH 展开候选: A=%d 条 (%s) -> 提取 %d 个 IP:Port",
                            pool_label,
                            dom,
                            len(a_ips),
                            a_detail,
                            len(eps),
                        )
                elif a_ok and (not include_txt or txt_ok):
                    log.info(
                        "%s 域名 %s DoH 权威确认无可用公网 IP 记录 (A=%s%s)",
                        pool_label,
                        dom,
                        a_detail,
                        f", TXT={txt_detail}" if include_txt else "",
                    )
                else:
                    log.warning(
                        "%s 域名 %s DoH 未获取到任何有效公网 IP:Port 且存在查询失败 (A=%s%s)",
                        pool_label,
                        dom,
                        a_detail,
                        f", TXT={txt_detail}" if include_txt else "",
                    )
            except Exception as e:
                log.warning("%s 域名 %s DoH 解析异常: %s", pool_label, dom_name, e)
    return domain_endpoints


def _prepare_domain_candidates(
    domain_endpoints: list[tuple[str, str, int]],
    tombstone: dict[str, int],
    ip_cache: dict[str, dict] | None,
    proxy: str,
    pool_label: str,
) -> tuple[list[tuple[str, str, int]], dict[str, dict], dict[str, dict], int]:
    """对域名展开端点执行墓地过滤、IP/ASN 缓存补全与未收录 ASN 前置探针。"""
    active_endpoints: list[tuple[str, str, int]] = []
    unique_ips: list[str] = []
    seen_ips: set[str] = set()
    tomb_filtered = 0
    for dom, ip_val, port_val in domain_endpoints:
        key = f"{ip_val}:{port_val}"
        if is_tombstoned(key, tombstone):
            tomb_filtered += 1
            continue
        active_endpoints.append((dom, ip_val, port_val))
        if ip_val not in seen_ips:
            seen_ips.add(ip_val)
            unique_ips.append(ip_val)

    cache_path = _ip_cache_path()
    local_cache = ip_cache if ip_cache is not None else load_ip_cache(filepath=cache_path)
    if not active_endpoints:
        return [], local_cache, {}, tomb_filtered

    missing_ips = [
        ip_val
        for ip_val in unique_ips
        if not (
            isinstance(local_cache.get(ip_val), dict)
            and local_cache[ip_val].get("asn")
            and local_cache[ip_val].get("country")
        )
    ]
    if missing_ips:
        resolve_asn_batch_online(missing_ips, persist=True, cache_path=cache_path)
        disk_cache = load_ip_cache(filepath=cache_path)
        for ip_val in missing_ips:
            if ip_val in disk_cache and isinstance(disk_cache[ip_val], dict):
                local_cache[ip_val] = disk_cache[ip_val]

    pre_enrich_map: dict[str, dict] = {}
    ip_ep_counts: dict[str, int] = {}
    for _, ip_val, _ in active_endpoints:
        ip_ep_counts[ip_val] = ip_ep_counts.get(ip_val, 0) + 1
    for ip_val in unique_ips:
        c_entry = local_cache.get(ip_val) if isinstance(local_cache.get(ip_val), dict) else {}
        raw_asn = str(c_entry.get("asn") or "").strip()
        raw_isp = str(c_entry.get("isp") or "").strip()
        asn_code = _extract_asn_code(raw_asn, raw_isp)
        if asn_code and not is_asn_recorded(asn_code):
            if asn_code not in pre_enrich_map:
                pre_enrich_map[asn_code] = {
                    "asn": asn_code,
                    "isp": raw_isp,
                    "org": raw_isp,
                    "ip": ip_val,
                    "count": 0,
                }
            pre_enrich_map[asn_code]["count"] += ip_ep_counts.get(ip_val, 1)

    unrecorded_asns_map: dict[str, dict] = {}
    if pre_enrich_map:
        log.info("%s 动态域名发现 %d 个未收录候选 ASN，前置执行权威探针定性入库...", pool_label, len(pre_enrich_map))
        auto_enrich_and_save_asns(list(pre_enrich_map.values()), proxy=proxy)
        for asn_code, p_item in pre_enrich_map.items():
            if is_asn_recorded(asn_code):
                auth_org = ASN_TO_PROVIDER.get(asn_code) or p_item.get("org") or p_item.get("isp") or ""
                unrecorded_asns_map[asn_code] = {
                    "asn": asn_code,
                    "org": auth_org,
                    "isp": auth_org,
                    "ip": p_item.get("ip", ""),
                    "net_type": classify_asn(asn_code, auth_org),
                    "count": max(1, safe_int(p_item.get("count"), 1)),
                    "already_enriched": True,
                }

    return active_endpoints, local_cache, unrecorded_asns_map, tomb_filtered


def _enrich_domain_endpoint_meta(ip_val: str, local_cache: dict[str, dict]) -> tuple[str, str, str, str, str]:
    """提取域名展开端点的 (asn_code, raw_isp, formatted_asn, cf_location, net_type)。"""
    c_entry = local_cache.get(ip_val) if isinstance(local_cache.get(ip_val), dict) else {}
    raw_asn = str(c_entry.get("asn") or "").strip()
    raw_isp = str(c_entry.get("isp") or "").strip()
    asn_code = _extract_asn_code(raw_asn, raw_isp)
    if asn_code and asn_code in ASN_TO_PROVIDER and ASN_TO_PROVIDER[asn_code]:
        raw_isp = ASN_TO_PROVIDER[asn_code]
    net_type = classify_asn(asn_code, raw_isp)
    cc = str(c_entry.get("country") or "").strip().upper()
    cf_location = COUNTRY_NAME_MAP.get(cc, cc) if cc else ""
    formatted_asn = format_asn_isp(asn_code or raw_asn, raw_isp)
    return asn_code, raw_isp, formatted_asn, cf_location, net_type


def _record_unrecorded_asn(
    unrecorded_asns_map: dict[str, dict],
    asn_code: str,
    raw_isp: str,
    ip_val: str,
    net_type: str,
) -> None:
    """记录尚未收录于 ASN_TO_PROVIDER 的候选 ASN 统计条目。"""
    if not asn_code:
        return
    if asn_code not in unrecorded_asns_map and not is_asn_recorded(asn_code, raw_isp):
        unrecorded_asns_map[asn_code] = {
            "asn": asn_code,
            "org": raw_isp,
            "isp": raw_isp,
            "ip": ip_val,
            "net_type": net_type,
            "count": 1,
            "already_enriched": False,
        }
    elif asn_code in unrecorded_asns_map and not unrecorded_asns_map[asn_code].get("already_enriched"):
        unrecorded_asns_map[asn_code]["count"] += 1


def _cleanup_admitted_domain_keys(expanded_domains: set[str], *pools: dict, pool_label: str) -> int:
    """仅对已有端点准入的域名，清理指定池中遗留的未展开裸域名条目。"""
    if not expanded_domains:
        return 0
    removed_stale = 0
    for pool in pools:
        for k in list(pool.keys()):
            host_part = k.rsplit(":", 1)[0].strip().strip("[]").rstrip(".").lower()
            if host_part in expanded_domains:
                pool.pop(k, None)
                removed_stale += 1
    if removed_stale > 0:
        log.info("已清理已展开 %s 域名的历史未展开裸域名条目: %d 条", pool_label, removed_stale)
    return removed_stale


def fetch_domain_proxyips(
    domain_specs: list[str] | None,
    proxy: str,
    tombstone: dict[str, int],
    scraped_proxyips: dict[str, dict],
    ip_cache: dict[str, dict] | None = None,
    timeout: float = 5.0,
    expanded_domains_out: set[str] | None = None,
) -> tuple[int, list[dict]]:
    """
    解析 ProxyIP 动态域名（默认读取 data/proxyip/domains.txt，查询 DoH A 与 TXT 记录；
    TXT 仅接受显式 公网IP:端口，不把裸 IP 或孤立端口与 A 记录交叉组合）。
    展开为公网 IP:Port 候选并排除机房 ASN 后增量写入 scraped_proxyips。
    仅当某域名至少有 1 个端点准入 scraped_proxyips 后，才记入 expanded_domains_out。
    返回: (有效新增 ProxyIP 条数, 未收录 ASN 列表)
    """
    specs = load_domain_manifest(PROXYIP_DOMAINS_FILE) if domain_specs is None else domain_specs
    parsed_specs = _parse_domain_manifest_specs(specs)
    if not parsed_specs:
        return 0, []

    log.info("-" * 50)
    log.info(
        "开始解析 ProxyIP 动态域名 (DoH A + 显式 IP:Port TXT 展开, 共 %d 个): %s",
        len(parsed_specs),
        ", ".join(d for d, _ in parsed_specs),
    )

    domain_endpoints = _resolve_domain_endpoints_doh(
        parsed_specs, include_txt=True, timeout=timeout, proxy=proxy, pool_label="ProxyIP"
    )
    if not domain_endpoints:
        return 0, []

    active_endpoints, local_cache, unrecorded_asns_map, tomb_filtered = _prepare_domain_candidates(
        domain_endpoints, tombstone, ip_cache, proxy, pool_label="ProxyIP"
    )
    if not active_endpoints:
        log.info("ProxyIP 动态域名解析完成: 共 %d 个端点全部命中墓地黑名单跳过", tomb_filtered)
        return 0, []

    now_bjt = datetime.now(TZ_BJT).strftime("%Y-%m-%d %H:%M:%S")
    total_added = 0
    dc_filtered = 0

    for dom, ip_val, port_val in active_endpoints:
        asn_code, raw_isp, formatted_asn, cf_location, net_type = _enrich_domain_endpoint_meta(ip_val, local_cache)
        if net_type == "datacenter" or is_cloudflare_ingress(ip_val, asn_code, raw_isp, ip_cache=local_cache):
            dc_filtered += 1
            continue

        key = f"{ip_val}:{port_val}"
        proxyip_item = {
            "ip": ip_val,
            "port": str(port_val),
            "tls": "false" if port_val in _PLAIN_HTTP_PORTS else "true",
            "delay_ms": 0,
            "speed_kbs": 0,
            "colo": "",
            "cf_location": cf_location,
            "isp": raw_isp,
            "asn": formatted_asn,
            "raw_asn": asn_code,
            "exit_ip": "",
            "exit_ipv6": "",
            "exit_asn": "",
            "exit_isp": "",
            "first_seen": now_bjt,
            "channel": f"@{dom}",
            "fail_count": 0,
            "net_type": net_type,
        }

        if key not in scraped_proxyips:
            scraped_proxyips[key] = proxyip_item
            total_added += 1
            if expanded_domains_out is not None:
                expanded_domains_out.add(dom)
            _record_unrecorded_asn(unrecorded_asns_map, asn_code, raw_isp, ip_val, net_type)
        elif isinstance(scraped_proxyips[key], dict):
            if expanded_domains_out is not None:
                expanded_domains_out.add(dom)
            for mk in ("cf_location", "isp", "asn", "net_type", "raw_asn", "channel"):
                if proxyip_item.get(mk) and not scraped_proxyips[key].get(mk):
                    scraped_proxyips[key][mk] = proxyip_item[mk]

    log.info(
        "ProxyIP 动态域名提取完成: 新增候选 %d 个 (墓地过滤 %d 个, 机房过滤 %d 个, 未收录 ASN %d 个)",
        total_added,
        tomb_filtered,
        dc_filtered,
        len(unrecorded_asns_map),
    )
    return total_added, list(unrecorded_asns_map.values())


def fetch_domain_cf_ips(
    domain_specs: list[str] | None,
    proxy: str,
    tombstone: dict[str, int],
    scraped_cf_ips: dict[str, dict],
    ip_cache: dict[str, dict] | None = None,
    timeout: float = 5.0,
    expanded_domains_out: set[str] | None = None,
) -> tuple[int, list[dict]]:
    """
    解析优选 IP 动态域名（默认读取 data/cf_ips/domains.txt，仅通过 DoH 查询 A 记录并与配置端口组合；
    不将 TXT 记录默认解析为端口端点，允许非 Cloudflare 的合法机房 / 运营商 ASN，但坚决拦截 Cloudflare 入口节点）。
    返回: (有效新增优选 IP 条数, 未收录 ASN 列表)
    """
    specs = load_domain_manifest(CF_IP_DOMAINS_FILE) if domain_specs is None else domain_specs
    parsed_specs = _parse_domain_manifest_specs(specs)
    if not parsed_specs:
        return 0, []

    log.info("-" * 50)
    log.info(
        "开始解析优选 IP 动态域名 (DoH A 记录展开, 共 %d 个): %s",
        len(parsed_specs),
        ", ".join(d for d, _ in parsed_specs),
    )

    domain_endpoints = _resolve_domain_endpoints_doh(
        parsed_specs, include_txt=False, timeout=timeout, proxy=proxy, pool_label="优选 IP"
    )
    if not domain_endpoints:
        return 0, []

    active_endpoints, local_cache, unrecorded_asns_map, tomb_filtered = _prepare_domain_candidates(
        domain_endpoints, tombstone, ip_cache, proxy, pool_label="优选 IP"
    )
    if not active_endpoints:
        log.info("优选 IP 动态域名解析完成: 共 %d 个端点全部命中墓地黑名单跳过", tomb_filtered)
        return 0, []

    now_bjt = datetime.now(TZ_BJT).strftime("%Y-%m-%d %H:%M:%S")
    total_added = 0
    cf_filtered = 0

    for dom, ip_val, port_val in active_endpoints:
        asn_code, raw_isp, formatted_asn, cf_location, net_type = _enrich_domain_endpoint_meta(ip_val, local_cache)
        if is_cloudflare_ingress(ip_val, asn_code, raw_isp, ip_cache=local_cache):
            cf_filtered += 1
            continue
        key = f"{ip_val}:{port_val}"
        cf_item = {
            "ip": ip_val,
            "port": str(port_val),
            "tls": "true" if port_val in CF_TLS_PORTS else "false",
            "delay_ms": "",
            "speed_kbs": "",
            "colo": "",
            "cf_location": cf_location,
            "asn": formatted_asn,
            "raw_asn": asn_code,
            "isp": raw_isp,
            "fail_count": 0,
            "first_seen": now_bjt,
            "channel": f"@{dom}",
        }

        if key not in scraped_cf_ips:
            scraped_cf_ips[key] = cf_item
            total_added += 1
            if expanded_domains_out is not None:
                expanded_domains_out.add(dom)
            _record_unrecorded_asn(unrecorded_asns_map, asn_code, raw_isp, ip_val, net_type)
        elif isinstance(scraped_cf_ips[key], dict):
            if expanded_domains_out is not None:
                expanded_domains_out.add(dom)
            for mk in ("cf_location", "isp", "asn", "raw_asn", "channel"):
                if cf_item.get(mk) and not scraped_cf_ips[key].get(mk):
                    scraped_cf_ips[key][mk] = cf_item[mk]

    log.info(
        "优选 IP 动态域名提取完成: 新增候选 %d 个 (墓地过滤 %d 个, Cloudflare 拦截 %d 个, 未收录 ASN %d 个)",
        total_added,
        tomb_filtered,
        cf_filtered,
        len(unrecorded_asns_map),
    )
    return total_added, list(unrecorded_asns_map.values())


def collect_external_proxyips(
    proxy: str,
    tombstone: dict[str, int],
    existing_proxyips: dict,
    scraped_proxyips: dict,
    existing_scan_ips: dict,
    scraped_scan_ips: dict,
    ip_cache: dict[str, dict] | None = None,
) -> list[dict]:
    """
    统一执行外部 ProxyIP 聚合源拉取与清单域名 (data/proxyip/domains.txt) DoH 展开，
    并清理已成功展开域名的历史未展开域名残留行。
    返回本阶段发现的未收录候选 ASN 列表。
    """
    unrec_all: list[dict] = []
    _, zip_unrec = fetch_zip_proxyips(
        PROXYIP_ZIP_URLS,
        proxy,
        tombstone,
        scraped_proxyips,
        ip_cache=ip_cache,
        existing_proxyips=existing_proxyips,
        existing_scan_ips=existing_scan_ips,
    )
    unrec_all.extend(zip_unrec)

    _, _, text_unrec = fetch_text_proxyips(
        PROXYIP_TEXT_URLS,
        proxy,
        tombstone,
        scraped_proxyips,
        scraped_scan_ips,
        existing_proxyips=existing_proxyips,
        existing_scan_ips=existing_scan_ips,
        ip_cache=ip_cache,
    )
    unrec_all.extend(text_unrec)

    expanded_domains: set[str] = set()
    domain_specs = load_domain_manifest(PROXYIP_DOMAINS_FILE)
    _, dom_unrec = fetch_domain_proxyips(
        domain_specs,
        proxy,
        tombstone,
        scraped_proxyips,
        ip_cache=ip_cache,
        expanded_domains_out=expanded_domains,
    )
    unrec_all.extend(dom_unrec)

    _cleanup_admitted_domain_keys(
        expanded_domains,
        existing_proxyips,
        scraped_proxyips,
        existing_scan_ips,
        scraped_scan_ips,
        pool_label="ProxyIP",
    )

    return unrec_all


def collect_domain_cf_ips(
    proxy: str,
    tombstone: dict[str, int],
    existing_cf_ips: dict,
    scraped_cf_ips: dict,
    ip_cache: dict[str, dict] | None = None,
) -> list[dict]:
    """
    读取优选 IP 域名清单 (data/cf_ips/domains.txt) 并通过 DoH 展开增量写入 scraped_cf_ips，
    同时清理已成功展开域名的历史未展开裸域名条目。
    """
    domain_specs = load_domain_manifest(CF_IP_DOMAINS_FILE)
    if not domain_specs:
        return []

    expanded_domains: set[str] = set()
    _, dom_unrec = fetch_domain_cf_ips(
        domain_specs,
        proxy,
        tombstone,
        scraped_cf_ips,
        ip_cache=ip_cache,
        expanded_domains_out=expanded_domains,
    )
    _cleanup_admitted_domain_keys(
        expanded_domains,
        existing_cf_ips,
        scraped_cf_ips,
        pool_label="优选 IP",
    )
    return dom_unrec


def _merge_scraped_card_ips(
    scraped_card_ips: dict[str, dict],
    existing_proxyips: dict,
    existing_scan_ips: dict,
    scraped_proxyips: dict,
    scraped_scan_ips: dict,
    tombstone: dict[str, int],
    ip_cache: dict[str, dict] | None = None,
) -> int:
    """
    在所有频道附件与外部 ProxyIP 源收集完毕后，将频道轮换卡片解析出的纯新增候选合入 scraped_scan_ips，
    交由 merge_and_save() 统一执行 P1 真实 BGP 反查、未收录 ASN 自动入库与双池分流（非机房 -> proxyip.csv，机房 -> scan_ips.csv）。
    严格跳过已有存量与同批更优来源已收录的节点，杜绝覆盖历史元数据或因频道字母序挤占高完整度附件记录。
    """
    added = 0
    skipped_existing = 0
    skipped_tomb = 0
    skipped_cf = 0
    for key, item in scraped_card_ips.items():
        if (
            key in existing_proxyips
            or key in existing_scan_ips
            or key in scraped_proxyips
            or key in scraped_scan_ips
        ):
            skipped_existing += 1
            continue
        if is_tombstoned(key, tombstone):
            skipped_tomb += 1
            continue
        if is_cloudflare_node(item, ip_cache, trusts_asn_label=False):
            skipped_cf += 1
            continue
        scraped_scan_ips[key] = item
        added += 1

    if scraped_card_ips:
        log.info(
            "频道卡片候选 IP 延后合并完成: 纯新增 %d 条待 BGP 反查分流 (已有/更优源跳过 %d, 墓地跳过 %d, CF 拦截 %d)",
            added,
            skipped_existing,
            skipped_tomb,
            skipped_cf,
        )
    return added


def scrape_channel_web(
    channel: str,
    cutoff: datetime,
    proxy: str = "",
    ip_cache: dict[str, dict] | None = None,
    card_ips_out: list[dict] | None = None,
) -> tuple[list[tuple[str, str]], list[dict]]:
    clean_channel = channel.lstrip("@")
    base_url = f"https://t.me/s/{clean_channel}"
    
    proxies_found = []
    cf_ips_found = []
    dead_card_keys: set[str] = set()
    seen_card_keys: set[str] = set()
    
    url = base_url
    page_num = 1
    max_pages = safe_int(os.getenv("FETCH_MAX_PAGES"), 35)

    while url and page_num <= max_pages:
        log.info("频道 %s 正在抓取第 %d 页: %s", channel, page_num, url)
        try:
            html_content = fetch_web_page(url, proxy=proxy)
        except Exception as e:
            log.warning("频道 %s 第 %d 页抓取网络错误: %s", channel, page_num, e)
            break

        if not html_content or "tgme_widget_message_wrap" not in html_content:
            if page_num == 1:
                log.info("频道 %s 首次拉取未获取到公开消息卡片，等待 1.5 秒后重试 1 次...", channel)
                time.sleep(1.5)
                try:
                    html_content = fetch_web_page(url, proxy=proxy)
                except Exception as e:
                    log.debug("频道 %s 重试异常: %s", channel, e)
                    html_content = ""
            if not html_content or "tgme_widget_message_wrap" not in html_content:
                log.warning("频道/群组 %s 未获取到公开消息卡片（Telegram 群组不支持 Web 预览，需配置 TG_SESSION_STR 官方 API 模式抓取）", channel)
                break

        chunks = re.split(r'<div class="tgme_widget_message_wrap[^"]*"', html_content)[1:]
        if not chunks:
            break

        earliest_id = None
        reached_cutoff = False

        for chunk in reversed(chunks):
            p_m = re.search(r'data-post="([^"]+)"', chunk)
            if p_m:
                try:
                    m_id = int(p_m.group(1).split("/")[1])
                    if earliest_id is None or m_id < earliest_id:
                        earliest_id = m_id
                except (ValueError, TypeError, IndexError):
                    pass

            t_m = re.search(r'<time[^>]*datetime="([^"]+)"', chunk)
            dt = None
            if t_m:
                try:
                    dt = datetime.fromisoformat(t_m.group(1).replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    else:
                        dt = dt.astimezone(timezone.utc)
                    if dt < cutoff:
                        # Telegram Web 页面 HTML 中 chunks[0] 为最旧消息，chunks[-1] 为最新消息。
                        # reversed(chunks) 从最新遍历到最旧。遇到早于 cutoff 的消息时标记 reached_cutoff，
                        # 使用 continue 跳过当前旧消息，确保整页消息（及 earliest_id）遍历完整，并在外层停止翻页。
                        reached_cutoff = True
                        continue
                except (ValueError, TypeError):
                    pass

            txt_m = re.search(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', chunk, re.DOTALL)
            if not txt_m:
                continue

            raw_text = txt_m.group(1)
            cleaned_text = re.sub(r'<br\s*/?>', '\n', raw_text)
            cleaned_text = re.sub(r'<[^>]+>', '', cleaned_text)
            cleaned_text = html.unescape(cleaned_text).strip()

            for p_url, key in extract_proxies(cleaned_text):
                if is_cloudflare_ingress(extract_node_host(p_url), ip_cache=ip_cache, trusts_asn_label=False):
                    continue
                proxies_found.append((p_url, key))

            cf_data = parse_cf_ip(cleaned_text, default_channel=channel, ip_cache=ip_cache)
            if cf_data and not is_cloudflare_node(cf_data, ip_cache, trusts_asn_label=False):
                if not cf_data.get("first_seen") and dt:
                    cf_data["first_seen"] = dt.astimezone(TZ_BJT).strftime("%Y-%m-%d %H:%M:%S")
                cf_ips_found.append(cf_data)
            elif not cf_data and card_ips_out is not None:
                for card_item in parse_cf_channel_cards(
                    cleaned_text,
                    default_channel=channel,
                    ip_cache=ip_cache,
                    dead_keys_out=dead_card_keys,
                ):
                    card_key = f"{card_item['ip']}:{card_item['port']}"
                    if (
                        card_key in dead_card_keys
                        or card_key in seen_card_keys
                        or is_cloudflare_node(card_item, ip_cache, trusts_asn_label=False)
                    ):
                        continue
                    if not card_item.get("first_seen") and dt:
                        card_item["first_seen"] = dt.astimezone(TZ_BJT).strftime("%Y-%m-%d %H:%M:%S")
                    seen_card_keys.add(card_key)
                    card_ips_out.append(card_item)

        if reached_cutoff or not earliest_id:
            log.info("频道 %s 已到达时间截止点 (%s)，停止向后翻页", channel, cutoff.strftime("%Y-%m-%d %H:%M:%S UTC"))
            break

        page_num += 1
        url = f"{base_url}?before={earliest_id}"

    return proxies_found, cf_ips_found


def save_and_notify(
    final_proxies: dict,
    final_cf_ips: dict,
    final_scan_ips: dict | None = None,
    final_proxyips: dict | None = None,
    new_proxies_count: int = 0,
    updated_proxies_count: int = 0,
    new_cf_count: int = 0,
    updated_cf_count: int = 0,
    new_scan_count: int = 0,
    updated_scan_count: int = 0,
    new_proxyips_count: int = 0,
    updated_proxyips_count: int = 0,
    unrecorded_asns: list | None = None,
):
    # 1. 保存通用代理总表（proxies.txt）并按协议独立拆分（原子写入）
    os.makedirs(DATA_DIR, exist_ok=True)
    for p in final_proxies.values():
        if isinstance(p, dict):
            p_code = _extract_asn_code(p.get("asn"), p.get("isp"))
            if p_code:
                p["net_type"] = classify_asn(p_code, p.get("isp", "")) or p.get("net_type", "")
    formatted_proxies = format_proxies_txt(list(final_proxies.values()))
    atomic_write_text(OUTPUT_PROXY_FILE, formatted_proxies)
    log.info("已按协议分段保存通用代理总文件: %s (%d 个全量累积节点)", OUTPUT_PROXY_FILE, len(final_proxies))

    proto_counts = save_proxies_by_protocol(list(final_proxies.values()), OUTPUT_PROXIES_DIR)
    log.info("已在 %s/ 目录下生成 %d 个独立协议文件: %s", OUTPUT_PROXIES_DIR, len(proto_counts), proto_counts)

    save_proxies_csv(list(final_proxies.values()), OUTPUT_PROXIES_CSV)

    # 2. 保存单条优选 IP（原子写入）
    local_ip_cache = (
        load_ip_cache(filepath=_ip_cache_path())
        if (final_cf_ips or final_scan_ips or final_proxyips)
        else {}
    )
    sorted_cf_ips = sorted(
        final_cf_ips.values(),
        key=lambda item: item.get("first_seen", ""),
        reverse=True,
    )
    with atomic_writer(OUTPUT_CF_FILE, encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CF_CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for row in sorted_cf_ips:
            row.setdefault("fail_count", 0)
            apply_authoritative_ip_cache(
                row,
                row.get("ip", ""),
                local_ip_cache,
                update_raw_asn=("raw_asn" in row),
            )
            writer.writerow(row)
    log.info("已保存单条优选IP文件: %s (%d 条全量累积记录)", OUTPUT_CF_FILE, len(sorted_cf_ips))

    with atomic_writer(OUTPUT_CF_TXT, encoding="utf-8") as f:
        for row in sorted_cf_ips:
            ip = str(row.get("ip") or "").strip()
            port = safe_int(row.get("port"), 0)
            if ip and 1 <= port <= 65535:
                f.write(f"{ip}:{port}\n")
    log.info("已保存单条优选IP纯文本: %s (%d 行 IP:Port)", OUTPUT_CF_TXT, len(sorted_cf_ips))

    # 3. 保存文件/扫描优选 IP（按 ASN 智能去重、分组归类与独立拆分；原子写入）
    scan_ips_total = 0
    asn_groups_total = 0
    asn_groups = {}
    if final_scan_ips is not None and (final_scan_ips or os.path.exists(OUTPUT_SCAN_FILE)):
        os.makedirs(OUTPUT_SCAN_DIR, exist_ok=True)

        asn_groups = defaultdict(list)
        for row in final_scan_ips.values():
            cur_ip = row.get("ip") or ""

            # 1. 优先查本地 IP 缓存获取入口 IP 的真实 BGP 归属 (含非 Cloudflare 错标纠偏与大小写域名回退)
            apply_authoritative_ip_cache(row, cur_ip, local_ip_cache, update_raw_asn=True)
            c_asn = clean_asn(row.get("asn"), row.get("isp"))

            # 2. 仅在未命中本地缓存且自身 ASN 缺失时，才以实测出口 exit_asn 兜底
            if not c_asn or c_asn.upper() in ("AS0", "AS_UNKNOWN", "UNKNOWN", "AS"):
                ex_code = clean_asn(row.get("exit_asn"), row.get("exit_isp"))
                if ex_code and ex_code.upper() not in ("AS0", "AS_UNKNOWN", "UNKNOWN", "AS"):
                    ex_isp = row.get("exit_isp") or ASN_TO_PROVIDER.get(ex_code, "")
                    row["raw_asn"] = ex_code
                    row["asn"] = format_asn_isp(ex_code, ex_isp)
                    if not row.get("isp") and ex_isp:
                        row["isp"] = ex_isp
                    c_asn = ex_code

            # 3. 规范化 ISP 机构标准名称，杜绝残缺缩写（如 SA、Beafort）
            if c_asn in ASN_TO_PROVIDER:
                std_isp = ASN_TO_PROVIDER[c_asn]
                if not row.get("isp") or len(str(row.get("isp")).strip()) <= 2 or re.search(r'(?i)^(?:sa|beafort|ht|dc|unknown|none|null|n/a)$', str(row.get("isp")).strip()):
                    row["isp"] = std_isp

            row["asn"] = format_asn_isp(c_asn, row.get("isp"))
            asn_groups[c_asn].append(row)

        asn_groups_total = len(asn_groups)

        all_sorted_scan_rows = []
        for asn_name in sorted(asn_groups.keys()):
            group_rows = sorted(asn_groups[asn_name], key=lambda x: x.get("first_seen", ""), reverse=True)
            all_sorted_scan_rows.extend(group_rows)

        with atomic_writer(OUTPUT_SCAN_FILE, encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=SCAN_CSV_FIELDS, extrasaction="ignore")
            writer.writeheader()
            for row in all_sorted_scan_rows:
                row.setdefault("fail_count", 0)
                writer.writerow(row)
        log.info("已保存扫描优选IP表格: %s (%d 条全量累积记录)", OUTPUT_SCAN_FILE, len(all_sorted_scan_rows))

        atomic_write_text(OUTPUT_SCAN_TXT, format_scan_ips_txt(all_sorted_scan_rows))
        log.info("已按质检缓冲状态分层保存扫描优选IP汇总文本: %s (%d 行/条记录)", OUTPUT_SCAN_TXT, len(all_sorted_scan_rows))

        save_scan_ips_by_asn(asn_groups, OUTPUT_SCAN_DIR)
        scan_ips_total = len(all_sorted_scan_rows)

    # 4. 保存反代 ProxyIP 独立池（原子写入）
    proxyip_total = 0
    if final_proxyips is not None and (final_proxyips or os.path.exists(OUTPUT_PROXYIP_FILE)):
        def _proxyip_sort_key(x):
            d = safe_int(x.get("delay_ms"), 0)
            delay = d if d > 0 else 99999
            return (x.get("first_seen", ""), -delay)

        sorted_proxyips = sorted(
            final_proxyips.values(),
            key=_proxyip_sort_key,
            reverse=True,
        )
        with atomic_writer(OUTPUT_PROXYIP_FILE, encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=PROXYIP_CSV_FIELDS, extrasaction="ignore")
            writer.writeheader()
            for row in sorted_proxyips:
                row.setdefault("fail_count", 0)
                cand_exits = extract_ips([row.get("exit_ip"), row.get("exit_ipv6")])
                v4_exits = [cip for cip in cand_exits if is_valid_ipv4(cip)]
                v6_exits = [cip for cip in cand_exits if is_valid_ipv6(cip)]
                row["exit_ip"] = v4_exits[0] if v4_exits else (v6_exits[0] if v6_exits else "")
                row["exit_ipv6"] = v6_exits[0] if v6_exits else ""

                apply_authoritative_ip_cache(
                    row,
                    row.get("ip", ""),
                    local_ip_cache,
                    update_raw_asn=("raw_asn" in row),
                )
                _, resolved_nt, exit_code, exit_isp = resolve_node_exit_and_net_type(row, local_ip_cache)
                ing_code = _extract_asn_code(row.get("asn"), row.get("isp"))
                ing_isp = str(row.get("isp") or "").strip()

                if ing_code:
                    row["asn"] = format_asn_isp(ing_code, ing_isp)
                    row["isp"] = ing_isp
                elif exit_code and not is_cloudflare_asn_or_isp(exit_code, exit_isp):
                    row["asn"] = format_asn_isp(exit_code, exit_isp)
                    row["isp"] = exit_isp
                else:
                    row["asn"] = format_asn_isp(row.get("asn", ""), ing_isp)

                if exit_code:
                    row["exit_asn"] = format_asn_isp(exit_code, exit_isp)
                    row["exit_isp"] = exit_isp
                else:
                    row["exit_asn"] = ""
                    row["exit_isp"] = ""

                row["net_type"] = resolved_nt
                writer.writerow(row)
        log.info("已保存反代 ProxyIP 表格: %s (%d 条全量累积记录)", OUTPUT_PROXYIP_FILE, len(sorted_proxyips))

        atomic_write_text(OUTPUT_PROXYIP_TXT, format_proxyip_txt(sorted_proxyips))
        log.info("已保存反代 ProxyIP 纯文本: %s (%d 行/条记录，按质检状态分层)", OUTPUT_PROXYIP_TXT, len(sorted_proxyips))

        save_proxyip_json(sorted_proxyips, OUTPUT_PROXYIP_JSON)

        proxyip_split_cnt = save_proxyip_by_country(sorted_proxyips, OUTPUT_PROXYIP_DIR)
        log.info("已在 %s/ 目录下生成 %d 个独立国家/地区分流文件 (.txt/.json)", OUTPUT_PROXYIP_DIR, proxyip_split_cnt)

        proxyip_total = len(sorted_proxyips)

    top_providers = []
    if asn_groups:
        sorted_groups = sorted(asn_groups.items(), key=lambda item: len(item[1]), reverse=True)
        seen_names = set()
        for asn_name, group in sorted_groups:
            isp_name = ASN_TO_PROVIDER.get(asn_name, "")
            if not isp_name:
                isp_name = next((r.get("isp") for r in group if r.get("isp")), "")
            raw_name = isp_name if isp_name else asn_name
            # 剥离可能携带的别名括号 (如 GTHost) 及公司形式后缀，确保卡片展示纯粹核心品牌
            clean_name = re.sub(r'\(.*?\)', '', raw_name)
            clean_name = re.sub(r'\b(LLC|Inc|Limited|Ltd|OU|GmbH|Co)\b\.?', '', clean_name, flags=re.IGNORECASE).strip()
            name = clean_name if clean_name else raw_name
            if name and name not in seen_names:
                seen_names.add(name)
                top_providers.append(name)

    elapsed_sec = time.time() - START_TIME

    send_tg_notification(
        len(final_proxies),
        len(sorted_cf_ips),
        scan_ips_count=scan_ips_total,
        asn_count=asn_groups_total,
        proxyips_count=proxyip_total,
        new_proxies=new_proxies_count,
        updated_proxies=updated_proxies_count,
        new_cf=new_cf_count,
        updated_cf=updated_cf_count,
        new_scan=new_scan_count,
        updated_scan=updated_scan_count,
        new_proxyips=new_proxyips_count,
        updated_proxyips=updated_proxyips_count,
        top_providers=top_providers,
        elapsed_seconds=elapsed_sec,
        unrecorded_asns=unrecorded_asns,
    )

    log.info("=" * 50)
    log.info("抓取、增量合并、保存与通知任务全部顺利完成！")


def _summarize_pool_counts(
    final_pool: dict,
    own_existing: dict,
    own_scraped: dict,
    peer_existing: dict | None = None,
    peer_scraped: dict | None = None,
    peer_final: dict | None = None,
) -> dict[str, int]:
    """统计落盘前最终节点池的保留、新增、更新与跨池流转数，保证 kept + new + updated + moved_in == total。"""
    peer_existing = peer_existing or {}
    peer_scraped = peer_scraped or {}
    peer_final = peer_final or {}
    kept = 0
    new = 0
    updated = 0
    moved_in = 0
    for k in final_pool:
        if k in own_existing:
            if k in own_scraped or k in peer_scraped:
                updated += 1
            else:
                kept += 1
        elif k in peer_existing:
            moved_in += 1
        else:
            new += 1
    moved_out = sum(1 for k in own_existing if k not in final_pool and k in peer_final)
    return {
        "kept": kept,
        "new": new,
        "updated": updated,
        "moved_in": moved_in,
        "moved_out": moved_out,
        "total": len(final_pool),
    }


def _format_merge_summary(label: str, unit: str, stats: dict[str, int]) -> str:
    """格式化增量合并日志，显式体现跨池转入与转出以保证加和与全量总计一致。"""
    parts = [
        f"历史保留 {stats['kept']} {unit}",
        f"本次新增 {stats['new']} {unit}",
        f"本次更新 {stats['updated']} {unit}",
    ]
    if stats["moved_in"] > 0:
        parts.append(f"跨池转入 {stats['moved_in']} {unit}")
    msg = f"{label}增量合并: " + ", ".join(parts)
    if stats["moved_out"] > 0:
        msg += f" (另跨池转出 {stats['moved_out']} {unit})"
    return f"{msg} -> 全量总计 {stats['total']} {unit}"


def merge_and_save(
    existing_proxies: dict,
    scraped_proxies: dict,
    existing_cf_ips: dict,
    scraped_cf_ips: dict,
    existing_scan_ips: dict | None = None,
    scraped_scan_ips: dict | None = None,
    existing_proxyips: dict | None = None,
    scraped_proxyips: dict | None = None,
    edt_unrecorded_asns: list[dict] | None = None,
    proxy: str = "",
    ip_cache: dict[str, dict] | None = None,
):
    """
    智能增量合并：历史保留，重复更新，新增追加，并持久化落盘与发送通知。
    供 Web 免登录抓取模式与 Telethon API 抓取模式统一复用。
    """
    existing_scan_ips = existing_scan_ips or {}
    scraped_scan_ips = scraped_scan_ips or {}
    existing_proxyips = existing_proxyips or {}
    scraped_proxyips = scraped_proxyips or {}

    cache_path = _ip_cache_path()
    tombstone = load_tombstone()
    if ip_cache is None:
        ip_cache = load_ip_cache(filepath=cache_path)

    def _filter_pools(
        pools: dict[str, dict],
        drop_predicate,
    ) -> tuple[dict[str, dict], dict[str, int]]:
        filtered: dict[str, dict] = {}
        dropped_counts: dict[str, int] = {}
        for pool_name, pool in pools.items():
            kept = {k: v for k, v in pool.items() if not drop_predicate(k, v)}
            dropped = len(pool) - len(kept)
            if dropped > 0:
                dropped_counts[pool_name] = dropped
            filtered[pool_name] = kept
        return filtered, dropped_counts

    # 1. 过滤掉命中墓地的节点 (双重防御，杜绝死节点进入待存集合)
    filtered_tomb, tomb_dropped_counts = _filter_pools(
        {
            "scraped_proxies": scraped_proxies,
            "scraped_cf_ips": scraped_cf_ips,
            "scraped_scan_ips": scraped_scan_ips,
            "scraped_proxyips": scraped_proxyips,
            "existing_proxies": existing_proxies,
            "existing_cf_ips": existing_cf_ips,
            "existing_scan_ips": existing_scan_ips,
            "existing_proxyips": existing_proxyips,
        },
        lambda k, _v: is_tombstoned(k, tombstone),
    )
    scraped_proxies = filtered_tomb["scraped_proxies"]
    scraped_cf_ips = filtered_tomb["scraped_cf_ips"]
    scraped_scan_ips = filtered_tomb["scraped_scan_ips"]
    scraped_proxyips = filtered_tomb["scraped_proxyips"]
    existing_proxies = filtered_tomb["existing_proxies"]
    existing_cf_ips = filtered_tomb["existing_cf_ips"]
    existing_scan_ips = filtered_tomb["existing_scan_ips"]
    existing_proxyips = filtered_tomb["existing_proxyips"]
    if tomb_dropped_counts:
        log.info("【墓地黑名单拦截】合并前过滤冷却期内死节点: %s", tomb_dropped_counts)

    # 1.1 纠正上游将第三方 VPS+WARP 出站误标为 Cloudflare (AS13335/Cloudflare London LLC) 的入口归属，随后全量拒收真实 Cloudflare 入口节点
    suspect_rows = [
        v
        for d in (
            scraped_proxies,
            scraped_scan_ips,
            scraped_cf_ips,
            scraped_proxyips,
            existing_proxies,
            existing_scan_ips,
            existing_cf_ips,
            existing_proxyips,
        )
        for v in d.values()
        if isinstance(v, dict)
    ]
    ip_cache, _ = rescue_mislabeled_cloudflare_rows(
        suspect_rows,
        ip_cache=ip_cache,
        persist=True,
        cache_path=cache_path,
    )

    filtered_cf, cf_dropped_counts = _filter_pools(
        {
            "scraped_proxies": scraped_proxies,
            "scraped_cf_ips": scraped_cf_ips,
            "scraped_scan_ips": scraped_scan_ips,
            "scraped_proxyips": scraped_proxyips,
            "existing_proxies": existing_proxies,
            "existing_cf_ips": existing_cf_ips,
            "existing_scan_ips": existing_scan_ips,
            "existing_proxyips": existing_proxyips,
        },
        lambda _k, v: is_cloudflare_node(v, ip_cache),
    )
    scraped_proxies = filtered_cf["scraped_proxies"]
    scraped_cf_ips = filtered_cf["scraped_cf_ips"]
    scraped_scan_ips = filtered_cf["scraped_scan_ips"]
    scraped_proxyips = filtered_cf["scraped_proxyips"]
    existing_proxies = filtered_cf["existing_proxies"]
    existing_cf_ips = filtered_cf["existing_cf_ips"]
    existing_scan_ips = filtered_cf["existing_scan_ips"]
    existing_proxyips = filtered_cf["existing_proxyips"]
    if cf_dropped_counts:
        log.info("【CF 入口永久拒收】合并前拦截剔除 Cloudflare 入口节点: %s", cf_dropped_counts)

    # 1.2 统一靶向在线反查：覆盖正文单条、附件缺失、OTC/DanFeng 未缓存节点及历史哨兵回收
    newly_probe_rows = [
        v
        for d in (scraped_cf_ips, scraped_scan_ips, scraped_proxyips)
        for v in d.values()
        if isinstance(v, dict)
    ]
    hist_probe_rows = [
        v
        for d in (existing_cf_ips, existing_scan_ips, existing_proxyips)
        for v in d.values()
        if isinstance(v, dict)
    ]
    _, probed_asn_map = _targeted_asn_probe(
        newly_probe_rows,
        ip_cache,
        existing_rows=hist_probe_rows,
        cache_path=cache_path,
        persist=False,
        apply_hints=True,
    )

    # 1.5 前置巡检并入库本次新增的未收录 ASN (必须在 classify_node_proxyip_or_scan 分流前完成，确保新 ASN 定性及时生效)
    from collections import Counter
    unrecorded_counts = Counter()
    unrecorded_orgs = {}
    unrecorded_ips = {}
    unrecorded_net_types = {}

    def _collect_unrecorded(c_code: str, org_raw: str, ip_addr: str, nt_val: str):
        if c_code and not is_asn_recorded(c_code):
            unrecorded_counts[c_code] += 1
            if c_code not in unrecorded_orgs:
                clean_o = re.sub(r"^AS\d+\s*", "", str(org_raw or ""), flags=re.IGNORECASE).strip()
                unrecorded_orgs[c_code] = clean_o
            if c_code not in unrecorded_ips and ip_addr:
                unrecorded_ips[c_code] = ip_addr
            if c_code not in unrecorded_net_types and nt_val:
                unrecorded_net_types[c_code] = nt_val

    for k, v in scraped_scan_ips.items():
        ip_part = v.get("ip") or (k.split(":")[0] if ":" in k else "")
        _collect_unrecorded(_extract_asn_code(v.get("asn"), v.get("isp")), v.get("isp") or v.get("asn") or "", ip_part, v.get("net_type") or "")
        if v.get("exit_asn"):
            _collect_unrecorded(_extract_asn_code(v.get("exit_asn"), v.get("exit_isp")), v.get("exit_isp") or "", v.get("exit_ip") or ip_part, "")

    for k, v in scraped_cf_ips.items():
        ip_part = v.get("ip") or (k.split(":")[0] if ":" in k else "")
        _collect_unrecorded(_extract_asn_code(v.get("asn"), v.get("isp")), v.get("isp") or v.get("asn") or "", ip_part, v.get("net_type") or "")

    for k, v in scraped_proxyips.items():
        ip_part = v.get("ip") or (k.split(":")[0] if ":" in k else "")
        _collect_unrecorded(_extract_asn_code(v.get("asn"), v.get("isp")), v.get("isp") or v.get("asn") or "", ip_part, v.get("net_type") or "")
        if v.get("exit_asn"):
            _collect_unrecorded(_extract_asn_code(v.get("exit_asn"), v.get("exit_isp")), v.get("exit_isp") or "", v.get("exit_ip") or ip_part, "")

    for k, v in scraped_proxies.items():
        if isinstance(v, dict):
            ip_part = v.get("host") or v.get("egress_ip") or (k.split(":")[0] if ":" in k else "")
            _collect_unrecorded(_extract_asn_code(v.get("asn"), v.get("isp")), v.get("isp") or v.get("asn") or "", ip_part, v.get("net_type") or "")

    scraped_unrecorded_codes = set(unrecorded_counts.keys())
    for p_ip, (p_asn, p_isp) in probed_asn_map.items():
        c_code = _extract_asn_code(p_asn, p_isp)
        if c_code and c_code not in scraped_unrecorded_codes:
            _collect_unrecorded(c_code, p_isp or p_asn, p_ip, "")

    unrecorded_asns = []
    for c, cnt in unrecorded_counts.most_common():
        unrecorded_asns.append({
            "asn": c,
            "org": unrecorded_orgs.get(c, ""),
            "count": cnt,
            "ip": unrecorded_ips.get(c, ""),
            "net_type": unrecorded_net_types.get(c, ""),
        })

    # 统一汇流所有自带 ASN 来源（扫描附件、反代池附件、EDT 外部多镜像源等）检测到的新未收录条目
    new_asn_records = list(unrecorded_asns)
    pre_enriched_count = 0
    if edt_unrecorded_asns:
        seen_codes = {x.get("asn") for x in new_asn_records if x.get("asn")}
        for item in edt_unrecorded_asns:
            # 严格防穿透：绝不接纳 count <= 0 的幽灵条目，仅收录具有真实候选节点的有效 ASN
            if item.get("count", 0) <= 0:
                continue
            c = _extract_asn_code(item.get("asn"), item.get("isp") or item.get("org"))
            if c and c not in seen_codes:
                new_asn_records.append(item)
                seen_codes.add(c)
                if item.get("already_enriched"):
                    pre_enriched_count += 1
            elif c and c in seen_codes:
                for ex in new_asn_records:
                    if ex.get("asn") == c:
                        ex["count"] = max(safe_int(ex.get("count"), 0), safe_int(item.get("count"), 0))
                        if item.get("already_enriched") and not ex.get("already_enriched"):
                            ex["already_enriched"] = True
                            pre_enriched_count += 1
                        break

    pending_to_enrich = [item for item in new_asn_records if not item.get("already_enriched") and not is_asn_recorded(item.get("asn", ""))]
    enriched_now = 0
    if pending_to_enrich:
        log.info("本次抓取全源汇总检测到 %d 个待入库未收录 ASN，执行统一单次批量原子持久化入库...", len(pending_to_enrich))
        enriched_now = auto_enrich_and_save_asns(pending_to_enrich, proxy=proxy)

    # 合并本进程内所有实际写入 asn_database.json 的新增 ASN（确保与数据库落盘 100% 对齐，且同步权威标准 ISP 名称）
    session_enriched = get_session_enriched_asns()
    if session_enriched:
        by_asn = {_extract_asn_code(x.get("asn"), x.get("isp") or x.get("org")): x for x in new_asn_records if x.get("asn")}
        for s_item in session_enriched:
            sc = s_item.get("asn", "")
            if not sc:
                continue
            if sc not in by_asn:
                s_copy = dict(s_item)
                s_copy["already_enriched"] = True
                new_asn_records.append(s_copy)
                by_asn[sc] = s_copy
            else:
                by_asn[sc]["already_enriched"] = True
                by_asn[sc]["count"] = max(safe_int(by_asn[sc].get("count"), 0), safe_int(s_item.get("count"), 1))

    for item in new_asn_records:
        c_code = _extract_asn_code(item.get("asn"), item.get("isp") or item.get("org"))
        if c_code and c_code in ASN_TO_PROVIDER and ASN_TO_PROVIDER[c_code]:
            item["org"] = ASN_TO_PROVIDER[c_code]
            item["isp"] = ASN_TO_PROVIDER[c_code]

    total_enriched_count = len(session_enriched) if session_enriched else (pre_enriched_count + enriched_now)
    if total_enriched_count > 0:
        log.info("【批量自动持久化新 ASN】全流程批量入库完成: 本次共新收录 %d 个全新自治系统到权威库！", total_enriched_count)
    elif new_asn_records:
        log.debug("【批量自动持久化新 ASN】本次全源无新 ASN 需入库（全部已在库或已去重跳过）")

    # 全量抓取与画像闭环：跨池出口画像继承与分流重校准（无论是否有新入库 ASN，均确保抓取数据与权威属性对齐）
    for k in list(scraped_scan_ips.keys()):
        v = scraped_scan_ips[k]
        if k in existing_proxyips:
            for mk in ("exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "colo", "cf_location"):
                if not v.get(mk) and existing_proxyips[k].get(mk):
                    v[mk] = existing_proxyips[k][mk]
        elif k in existing_scan_ips:
            for mk in ("exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "colo", "cf_location"):
                if not v.get(mk) and existing_scan_ips[k].get(mk):
                    v[mk] = existing_scan_ips[k][mk]
        is_p, nt = classify_node_proxyip_or_scan(v, ip_cache)
        v["net_type"] = nt
        if is_p:
            scraped_scan_ips.pop(k, None)
            if k not in scraped_proxyips:
                scraped_proxyips[k] = v

    for k in list(scraped_proxyips.keys()):
        v = scraped_proxyips[k]
        if k in existing_proxyips:
            for mk in ("exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "colo", "cf_location"):
                if not v.get(mk) and existing_proxyips[k].get(mk):
                    v[mk] = existing_proxyips[k][mk]
        elif k in existing_scan_ips:
            for mk in ("exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "colo", "cf_location"):
                if not v.get(mk) and existing_scan_ips[k].get(mk):
                    v[mk] = existing_scan_ips[k][mk]
        is_p, nt = classify_node_proxyip_or_scan(v, ip_cache)
        v["net_type"] = nt
        if not is_p:
            scraped_proxyips.pop(k, None)
            if k not in scraped_scan_ips:
                scraped_scan_ips[k] = v

    # 仅当本次实际入库了新 ASN，且节点计数 > 0，才在通知卡片中展示新收录清单；无新增或 0 条则 0 视觉噪音
    session_codes = {x.get("asn") for x in session_enriched if x.get("asn")}
    card_unrecorded = [
        item for item in new_asn_records
        if item.get("count", 0) > 0 and (
            _extract_asn_code(item.get("asn"), item.get("isp") or item.get("org")) in session_codes
            if session_codes
            else is_asn_recorded(_extract_asn_code(item.get("asn"), item.get("isp") or item.get("org")))
        )
    ] if total_enriched_count > 0 else []

    # 2. 合并：严格保护历史 fail_count 与元数据，防止被新抓取结果抹除为 0
    final_proxies = {}
    now_bjt = datetime.now(TZ_BJT).strftime("%Y-%m-%d %H:%M:%S")
    for k, v in existing_proxies.items():
        if isinstance(v, dict):
            final_proxies[k] = dict(v)
        else:
            final_proxies[k] = {"url": v, "first_seen": LEGACY_DEFAULT_FIRST_SEEN, "fail_count": 0, "source": ""}
    for k, v in scraped_proxies.items():
        url = v.get("url") if isinstance(v, dict) else v
        src = v.get("source") if isinstance(v, dict) else ""
        if k in final_proxies:
            # 已经存在：严格保留原有 first_seen 及历史质检状态与失败计数，仅刷新 url
            final_proxies[k]["url"] = url
            if isinstance(v, dict):
                for meta_key in ("country", "egress_ip", "asn", "isp", "net_type", "colo", "source"):
                    if v.get(meta_key) and not final_proxies[k].get(meta_key):
                        final_proxies[k][meta_key] = v[meta_key]
        else:
            # 首次抓取收录：记录此时此刻为 first_seen，其余指标待质检
            item = {
                "url": url,
                "first_seen": now_bjt,
                "fail_count": 0,
                "delay_ms": 0,
                "status": "pending",
                "colo": "",
                "source": src,
            }
            if isinstance(v, dict):
                for meta_key in ("country", "egress_ip", "asn", "isp", "net_type", "colo", "source"):
                    if v.get(meta_key):
                        item[meta_key] = v[meta_key]
            final_proxies[k] = item

    def _has_positive_metric(val) -> bool:
        try:
            return float(str(val).strip()) > 0
        except (ValueError, TypeError):
            return False

    final_cf_ips = dict(existing_cf_ips)
    for k, v in scraped_cf_ips.items():
        if k in final_cf_ips:
            # 关键修复：保留已有质检 fail_count、首次收录时间与已测速/地区画像字段，不被增量重抓抹除
            ex_cf = final_cf_ips[k]
            v["fail_count"] = ex_cf.get("fail_count", 0)
            if ex_cf.get("first_seen") or ex_cf.get("tested_at"):
                v["first_seen"] = ex_cf.get("first_seen") or ex_cf.get("tested_at", "")
            elif not v.get("first_seen"):
                v["first_seen"] = ""
            if not _has_positive_metric(v.get("delay_ms")) and _has_positive_metric(ex_cf.get("delay_ms")):
                v["delay_ms"] = ex_cf["delay_ms"]
            if not _has_positive_metric(v.get("speed_kbs")) and _has_positive_metric(ex_cf.get("speed_kbs")):
                v["speed_kbs"] = ex_cf["speed_kbs"]
            for keep_k in ("channel", "colo", "cf_location"):
                if ex_cf.get(keep_k):
                    v[keep_k] = ex_cf[keep_k]
            if ex_cf.get("tls") and ex_cf.get("tls") != "unknown":
                v["tls"] = ex_cf["tls"]
            for fill_k in ("asn", "raw_asn", "isp"):
                if not v.get(fill_k) and ex_cf.get(fill_k):
                    v[fill_k] = ex_cf[fill_k]
            ex_cf.update(v)
        else:
            final_cf_ips[k] = v

    def _preserve_existing_ip_metrics(
        v: dict,
        ex: dict,
        keep_keys: tuple[str, ...],
        *,
        prefer_existing_first_seen: bool = False,
    ) -> None:
        v["fail_count"] = ex.get("fail_count", 0)
        ex_first = ex.get("first_seen") or ex.get("tested_at", "")
        if prefer_existing_first_seen and ex_first:
            v["first_seen"] = ex_first
        elif not v.get("first_seen"):
            v["first_seen"] = ex_first
        if not _has_positive_metric(v.get("delay_ms")) and _has_positive_metric(ex.get("delay_ms")):
            v["delay_ms"] = ex["delay_ms"]
        if not _has_positive_metric(v.get("speed_kbs")) and _has_positive_metric(ex.get("speed_kbs")):
            v["speed_kbs"] = ex["speed_kbs"]
        if ex.get("channel"):
            v["channel"] = ex["channel"]
        if ex.get("tls") and ex.get("tls") != "unknown":
            v["tls"] = ex["tls"]
        for keep_k in keep_keys:
            if not v.get(keep_k) and ex.get(keep_k):
                v[keep_k] = ex[keep_k]

    final_scan_ips = dict(existing_scan_ips)
    for k, v in scraped_scan_ips.items():
        if k in final_scan_ips:
            # 关键修复：保留已有扫描 IP 失败计数、延迟/速率/频道/TLS与已补全的非空出口画像字段
            ex_scan = final_scan_ips[k]
            _preserve_existing_ip_metrics(
                v,
                ex_scan,
                ("exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "exit_location", "colo", "cf_location"),
            )
            ex_scan.update(v)
        elif k in existing_proxyips:
            ex_p = existing_proxyips[k]
            _preserve_existing_ip_metrics(
                v,
                ex_p,
                ("exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "colo", "cf_location"),
            )
            final_scan_ips[k] = v
        else:
            final_scan_ips[k] = v

    final_proxyips = dict(existing_proxyips)
    for k, v in scraped_proxyips.items():
        if k in final_proxyips:
            # 关键修复：保留已有 ProxyIP 首次收录时间、延迟/速率/失败计数与已补全的非空画像字段
            ex_proxy = final_proxyips[k]
            _preserve_existing_ip_metrics(
                v,
                ex_proxy,
                ("exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "colo", "cf_location"),
                prefer_existing_first_seen=True,
            )
            ex_proxy.update(v)
        elif k in existing_scan_ips:
            ex_s = existing_scan_ips[k]
            _preserve_existing_ip_metrics(
                v,
                ex_s,
                ("exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "exit_location", "colo", "cf_location"),
            )
            final_proxyips[k] = v
        else:
            final_proxyips[k] = v

    # 3. 架构准则全局保底分流：
    # - 核心准则：出口即正义。目标网站只认出口 IP。
    #   1. 若自带/已探测真实出口 exit_ip:
    #      - exit_net_type != 'datacenter' (原生宽带/商业专线/教育/政务) 绝对归入 final_proxyips (无论入口如何)
    #      - exit_net_type == 'datacenter' 绝对归入 final_scan_ips (即使入口非机房，出口也是机房，绝无免风控价值)
    #   2. 若未探测出口 (exit_ip 为空或未决):
    #      - 按直连反代假定，由入口 IP 属性兜底
    cleaned_scan_ips = {}
    scan_to_proxy = {}
    for k, v in final_scan_ips.items():
        is_p, nt = classify_node_proxyip_or_scan(v, ip_cache)
        v["net_type"] = nt
        if is_p:
            scan_to_proxy[k] = v
        else:
            cleaned_scan_ips[k] = v

    cleaned_proxyips = {}
    proxy_to_scan = {}
    for k, v in final_proxyips.items():
        is_p, nt = classify_node_proxyip_or_scan(v, ip_cache)
        v["net_type"] = nt
        if not is_p:
            proxy_to_scan[k] = v
        else:
            cleaned_proxyips[k] = v

    for k, v in scan_to_proxy.items():
        if v.get("exit_location"):
            ex_cc = get_country_code(extract_country(v.get("exit_location"), ""))
            cf_cc = get_country_code(extract_country(v.get("cf_location"), ""))
            if not v.get("cf_location") or (ex_cc and cf_cc != ex_cc):
                v["cf_location"] = v["exit_location"]
        if k not in cleaned_proxyips:
            cleaned_proxyips[k] = v
        else:
            for mk in ("colo", "cf_location", "isp", "asn", "net_type", "exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "raw_asn"):
                if v.get(mk) and not cleaned_proxyips[k].get(mk):
                    cleaned_proxyips[k][mk] = v[mk]
        cleaned_scan_ips.pop(k, None)

    for k, v in proxy_to_scan.items():
        if k not in cleaned_scan_ips:
            cleaned_scan_ips[k] = v
        else:
            for mk in ("colo", "cf_location", "isp", "asn", "net_type", "exit_ip", "exit_ipv6", "exit_asn", "exit_isp", "raw_asn"):
                if v.get(mk) and not cleaned_scan_ips[k].get(mk):
                    cleaned_scan_ips[k][mk] = v[mk]
        cleaned_proxyips.pop(k, None)

    for k in list(cleaned_proxyips.keys()):
        cleaned_scan_ips.pop(k, None)

    disk_final = load_ip_cache(filepath=cache_path)
    final_ip_cache = {k: dict(v) for k, v in (disk_final or {}).items() if isinstance(v, dict)}
    for _k, _v in ip_cache.items():
        if not isinstance(_v, dict):
            continue
        tgt = final_ip_cache.setdefault(_k, {})
        for _fk, _fv in _v.items():
            if _fv not in ("", None):
                tgt[_fk] = _fv
        if _extract_asn_code(tgt.get("asn"), tgt.get("isp")):
            tgt.pop("probe_failed_at", None)
    if final_ip_cache != (disk_final or {}):
        save_ip_cache(final_ip_cache, filepath=cache_path)
    final_proxies = {k: v for k, v in final_proxies.items() if not is_cloudflare_node(v, final_ip_cache)}
    final_cf_ips = {k: v for k, v in final_cf_ips.items() if not is_cloudflare_node(v, final_ip_cache)}
    final_scan_ips = {k: v for k, v in cleaned_scan_ips.items() if not is_cloudflare_node(v, final_ip_cache)}
    final_proxyips = {k: v for k, v in cleaned_proxyips.items() if not is_cloudflare_node(v, final_ip_cache)}

    proxy_stats = _summarize_pool_counts(final_proxies, existing_proxies, scraped_proxies)
    cf_stats = _summarize_pool_counts(final_cf_ips, existing_cf_ips, scraped_cf_ips)
    scan_stats = _summarize_pool_counts(
        final_scan_ips,
        existing_scan_ips,
        scraped_scan_ips,
        peer_existing=existing_proxyips,
        peer_scraped=scraped_proxyips,
        peer_final=final_proxyips,
    )
    proxyip_stats = _summarize_pool_counts(
        final_proxyips,
        existing_proxyips,
        scraped_proxyips,
        peer_existing=existing_scan_ips,
        peer_scraped=scraped_scan_ips,
        peer_final=final_scan_ips,
    )

    log.info("=" * 50)
    log.info(_format_merge_summary("代理节点", "个", proxy_stats))
    log.info(_format_merge_summary("单条优选 IP ", "条", cf_stats))
    if final_scan_ips or scan_stats["moved_out"] > 0:
        log.info(_format_merge_summary("扫描优选 IP ", "条", scan_stats))
    if final_proxyips or proxyip_stats["moved_out"] > 0:
        log.info(_format_merge_summary("反代 ProxyIP ", "条", proxyip_stats))

    save_and_notify(
        final_proxies,
        final_cf_ips,
        final_scan_ips=final_scan_ips,
        final_proxyips=final_proxyips,
        new_proxies_count=proxy_stats["new"],
        updated_proxies_count=proxy_stats["updated"],
        new_cf_count=cf_stats["new"],
        updated_cf_count=cf_stats["updated"],
        new_scan_count=scan_stats["new"],
        updated_scan_count=scan_stats["updated"],
        new_proxyips_count=proxyip_stats["new"],
        updated_proxyips_count=proxyip_stats["updated"],
        unrecorded_asns=card_unrecorded,
    )


def run_web_scraper():
    _reset_asn_probe_budget()
    log.info("=" * 50)
    log.info("模式: 【免登录 Web 抓取模式】（公开 Web 频道预览，无需 API ID / 会话密钥）")
    log.info("本次增量回溯: 最近 %d 天", FETCH_DAYS)
    log.info("代理抓取频道: %s", ", ".join(PROXY_CHANNELS))
    log.info("优选 IP 抓取频道: %s", ", ".join(CF_IP_CHANNELS))
    
    proxy = PROXY or get_system_proxy()
    if proxy:
        log.info("网络连接: 本地代理 (%s)", proxy)
    else:
        log.info("网络连接: 直连 (Direct)")

    # 1. 预先加载本地已保存的历史节点（永久保留，单条、扫描与反代独立存放）
    existing_proxies = load_existing_proxies(OUTPUT_PROXY_FILE)
    existing_cf_ips = load_existing_cf_ips(OUTPUT_CF_FILE, label="单条优选 IP")
    existing_scan_ips = load_existing_cf_ips(OUTPUT_SCAN_FILE, label="扫描优选 IP")
    existing_proxyips = load_existing_cf_ips(OUTPUT_PROXYIP_FILE, label="反代 ProxyIP")

    tombstone = load_tombstone()
    log.info("已加载墓地黑名单: %d 个冷却中死节点（7天内淘汰）", len(tombstone))
    ip_cache = load_ip_cache(filepath=_ip_cache_path())

    cutoff = datetime.now(timezone.utc) - timedelta(days=FETCH_DAYS)
    all_channels = sorted(set(PROXY_CHANNELS + CF_IP_CHANNELS))

    scraped_proxies = {}
    scraped_cf_ips = {}
    scraped_card_ips = {}

    for channel in all_channels:
        is_proxy_target = channel in PROXY_CHANNELS
        is_cf_target = channel in CF_IP_CHANNELS

        log.info("-" * 50)
        log.info("开始处理频道: %s (代理: %s, 优选IP: %s)", channel, is_proxy_target, is_cf_target)

        raw_card_ips: list[dict] = []
        raw_proxies, raw_cf_ips = scrape_channel_web(
            channel,
            cutoff,
            proxy=proxy,
            ip_cache=ip_cache,
            card_ips_out=raw_card_ips if is_cf_target else None,
        )

        if is_proxy_target:
            p_cnt = 0
            for url, key in raw_proxies:
                if is_tombstoned(key, tombstone):
                    continue
                if key not in scraped_proxies:
                    scraped_proxies[key] = {"url": url, "source": channel}
                    p_cnt += 1
            log.info("频道 %s 提取去重代理节点: %d 个", channel, p_cnt)

        if is_cf_target:
            cf_cnt = 0
            for item in raw_cf_ips:
                key = f"{item['ip']}:{item['port']}"
                if is_tombstoned(key, tombstone):
                    continue
                if key not in scraped_cf_ips:
                    scraped_cf_ips[key] = item
                    cf_cnt += 1
            log.info("频道 %s 提取单条优选 IP: %d 条", channel, cf_cnt)

            card_cnt = 0
            for item in raw_card_ips:
                key = f"{item['ip']}:{item['port']}"
                if is_tombstoned(key, tombstone):
                    continue
                if key not in scraped_card_ips:
                    scraped_card_ips[key] = item
                    card_cnt += 1
            if card_cnt > 0:
                log.info("频道 %s 提取轮换卡片候选 IP: %d 条", channel, card_cnt)

    # 1.5 外部通用订阅源抓取 (如 VPNGate SSTP 订阅等)
    fetch_external_subscriptions(SUB_URLS, proxy, tombstone, scraped_proxies)

    # 1.6 外部 EDT-Pages 多协议代理源抓取 (HTTPS / HTTP / SOCKS5 多镜像容灾、非机房高价值过滤、元数据丰富)
    edt_unrec_all = []
    for proto_name, urls in [("https", EDT_HTTPS_URLS), ("http", EDT_HTTP_URLS), ("socks5", EDT_SOCKS5_URLS)]:
        _, unrec = fetch_edt_proxies(proto_name, urls, proxy, tombstone, scraped_proxies, ip_cache=ip_cache)
        edt_unrec_all.extend(unrec)

    # 1.6.5 外部 Proxifly / ProxyGenerator / CB-X2-Jun 开源 HTTPS 代理源抓取 (新源严格仅补漏、不覆写存量)
    fetch_proxifly_https_proxies(PROXIFLY_HTTPS_URLS, proxy, tombstone, scraped_proxies, ip_cache=ip_cache)
    fetch_proxygenerator_https_proxies(
        PROXYGENERATOR_HTTPS_URLS,
        proxy,
        tombstone,
        scraped_proxies,
        existing_proxies=existing_proxies,
        ip_cache=ip_cache,
    )
    fetch_cbx2jun_https_proxies(
        CBX2JUN_HTTPS_URLS,
        proxy,
        tombstone,
        scraped_proxies,
        existing_proxies=existing_proxies,
        ip_cache=ip_cache,
    )

    # 1.6.6 外部 Monosans / Maximilianfeix 非机房 SOCKS5 代理源抓取 (严格仅补漏、不覆盖存量)
    _, ms_unrec = fetch_monosans_socks5_proxies(
        MONOSANS_SOCKS5_URLS,
        proxy,
        tombstone,
        scraped_proxies,
        existing_proxies=existing_proxies,
        ip_cache=ip_cache,
    )
    edt_unrec_all.extend(ms_unrec)
    _, mx_unrec = fetch_maximilianfeix_socks5_proxies(
        MAXIMILIANFEIX_SOCKS5_URLS,
        proxy,
        tombstone,
        scraped_proxies,
        existing_proxies=existing_proxies,
        ip_cache=ip_cache,
    )
    edt_unrec_all.extend(mx_unrec)

    # Web 预览模式仅提取正文单条代理与优选 IP，扫描附件需 API 模式自动获取
    scraped_scan_ips = {}

    # 1.7 外部 ProxyIP 聚合源与动态域名 DoH 展开抓取 (仅收录非机房原生宽带、教育、专线等高价值反代节点)
    scraped_proxyips = {}
    edt_unrec_all.extend(
        collect_external_proxyips(
            proxy,
            tombstone,
            existing_proxyips,
            scraped_proxyips,
            existing_scan_ips,
            scraped_scan_ips,
            ip_cache=ip_cache,
        )
    )
    # 1.8 优选 IP 动态域名清单 (data/cf_ips/domains.txt) DoH 展开抓取
    edt_unrec_all.extend(
        collect_domain_cf_ips(
            proxy,
            tombstone,
            existing_cf_ips,
            scraped_cf_ips,
            ip_cache=ip_cache,
        )
    )

    # 1.9 频道轮换卡片候选延后合并（低优先级补漏：仅收录存量与更优来源均未命中的纯新增节点）
    _merge_scraped_card_ips(
        scraped_card_ips,
        existing_proxyips,
        existing_scan_ips,
        scraped_proxyips,
        scraped_scan_ips,
        tombstone,
        ip_cache=ip_cache,
    )

    # 2. 智能增量合并并落盘保存 (统一单次原子持久化写盘)
    merge_and_save(
        existing_proxies=existing_proxies,
        scraped_proxies=scraped_proxies,
        existing_cf_ips=existing_cf_ips,
        scraped_cf_ips=scraped_cf_ips,
        existing_scan_ips=existing_scan_ips,
        scraped_scan_ips=scraped_scan_ips,
        existing_proxyips=existing_proxyips,
        scraped_proxyips=scraped_proxyips,
        edt_unrecorded_asns=edt_unrec_all,
        proxy=proxy,
        ip_cache=ip_cache,
    )

def is_warp_scan_attachment(filename: str) -> bool:
    """判定附件文件名是否为非反代的 WARP 端点扫描结果（如 OTC_SCAN_WARP_*.txt）"""
    base = os.path.basename((filename or "").replace("\\", "/")).lower()
    return bool(base and re.search(r"(?:^|[^a-z0-9])warp(?:[^a-z0-9]|$)", base))


def is_scan_or_proxyip_attachment(filename: str) -> bool:
    """判定频道附件文件名是否属于可解析的优选扫描或反代 ProxyIP 附件（排除 WARP 扫描文件）"""
    base = os.path.basename((filename or "").replace("\\", "/")).lower()
    if not base or is_warp_scan_attachment(base):
        return False
    return base.endswith(".csv") or (
        base.endswith(".txt")
        and any(k in base for k in ("otc_scan", "proxyip", "proxy_ip", "反代", "anti-cf", "anticf", "anti_cf"))
    )


async def run_telethon():
    _reset_asn_probe_budget()
    from telethon import TelegramClient
    from telethon.sessions import StringSession
    from telethon.errors import FloodWaitError

    log.info("=" * 50)
    log.info("模式: 【Telegram 官方 API 模式】（Telethon MTProto）")
    log.info("本次增量回溯: 最近 %d 天", FETCH_DAYS)
    log.info("代理抓取频道: %s", ", ".join(PROXY_CHANNELS))
    log.info("优选 IP 抓取频道: %s", ", ".join(CF_IP_CHANNELS))

    # 1. 预先加载本地已保存的历史节点（永久保留，单条、扫描与反代独立存放）
    existing_proxies = load_existing_proxies(OUTPUT_PROXY_FILE)
    existing_cf_ips = load_existing_cf_ips(OUTPUT_CF_FILE, label="单条优选 IP")
    existing_scan_ips = load_existing_cf_ips(OUTPUT_SCAN_FILE, label="扫描优选 IP")
    existing_proxyips = load_existing_cf_ips(OUTPUT_PROXYIP_FILE, label="反代 ProxyIP")

    tombstone = load_tombstone()
    log.info("已加载墓地黑名单: %d 个冷却中死节点（7天内淘汰）", len(tombstone))
    ip_cache = load_ip_cache(filepath=_ip_cache_path())
    ip_cache_dirty = False

    client = TelegramClient(
        StringSession(TG_SESSION_STR), int(TG_API_ID), TG_API_HASH
    )

    all_channels = sorted(set(PROXY_CHANNELS + CF_IP_CHANNELS))
    scraped_proxies = {}
    scraped_cf_ips = {}
    scraped_scan_ips = {}
    scraped_proxyips = {}
    scraped_card_ips = {}

    try:
        await client.connect()
        if not await client.is_user_authorized():
            log.error("TG 会话已失效，请更新 TG_SESSION_STR")
            sys.exit(1)

        cutoff = datetime.now(timezone.utc) - timedelta(days=FETCH_DAYS)

        for channel_name in all_channels:
            is_proxy_target = channel_name in PROXY_CHANNELS
            is_cf_target = channel_name in CF_IP_CHANNELS

            log.info("-" * 50)
            log.info("开始处理频道: %s (代理: %s, 优选IP: %s)", channel_name, is_proxy_target, is_cf_target)

            try:
                entity = await client.get_entity(channel_name)
                channel_title = getattr(entity, "title", channel_name)
                log.info("已成功连接频道: %s (%s)", channel_title, channel_name)
            except Exception as e:
                log.warning("无法获取频道 %s 的实体信息: %s，跳过该频道", channel_name, e)
                continue

            msg_count = 0
            proxy_count = 0
            cf_count = 0
            card_count = 0
            scan_count = 0
            proxyip_count = 0
            dead_card_keys: set[str] = set()

            try:
                async for msg in client.iter_messages(entity):
                    msg_count += 1
                    if msg.date and msg.date < cutoff:
                        log.info("已到达时间截止点 (%s)，终止该频道扫描", cutoff.strftime("%Y-%m-%d %H:%M:%S UTC"))
                        break

                    # 提取代理（包含 socks5, http, https, turn, 通报格式, 以及 tg://socks 直连链接）
                    if is_proxy_target:
                        if msg.text:
                            for url, key in extract_proxies(msg.text):
                                if is_tombstoned(key, tombstone) or is_cloudflare_ingress(extract_node_host(url), ip_cache=ip_cache, trusts_asn_label=False):
                                    continue
                                if key not in scraped_proxies:
                                    scraped_proxies[key] = {"url": url, "source": channel_name}
                                    proxy_count += 1

                        # 支持自动下载并解析代理文件附件 (如 http_proxies.txt, https_proxies.txt, turn_proxies.txt 等)
                        if msg.file and msg.file.name and msg.file.name.lower().endswith(".txt"):
                            fname_lower = msg.file.name.lower()
                            if (
                                not is_warp_scan_attachment(msg.file.name)
                                and not fname_lower.startswith("otc_scan")
                                and "proxyip" not in fname_lower
                                and "反代" not in fname_lower
                                and any(k in fname_lower for k in ("proxy", "proxies", "http", "turn", "socks"))
                            ):
                                try:
                                    doc_bytes = await client.download_media(msg, file=bytes)
                                    if doc_bytes:
                                        doc_text = doc_bytes.decode("utf-8", errors="ignore")
                                        doc_proxies = parse_proxy_attachment_content(doc_text)
                                        doc_added = 0
                                        for url, key in doc_proxies:
                                            if is_tombstoned(key, tombstone) or is_cloudflare_ingress(extract_node_host(url), ip_cache=ip_cache, trusts_asn_label=False):
                                                continue
                                            if key not in scraped_proxies:
                                                scraped_proxies[key] = {"url": url, "source": channel_name}
                                                proxy_count += 1
                                                doc_added += 1
                                        log.info("从频道 %s 附件 %s 中提取 %d 个代理节点", channel_name, msg.file.name, doc_added)
                                except Exception as e:
                                    log.warning("下载/解析频道 %s 代理附件 %s 失败: %s", channel_name, msg.file.name, e)

                    if is_cf_target:
                        msg_plain = getattr(msg, "raw_text", None) or msg.text or ""
                        if msg.text or msg_plain:
                            cf_data = parse_cf_ip(msg.text, default_channel=channel_name, ip_cache=ip_cache) if msg.text else None
                            if cf_data and not is_cloudflare_node(cf_data, ip_cache, trusts_asn_label=False):
                                cf_key = f"{cf_data['ip']}:{cf_data['port']}"
                                if not is_tombstoned(cf_key, tombstone):
                                    if cf_key not in scraped_cf_ips:
                                        if not cf_data.get("first_seen") and msg.date:
                                            cf_data["first_seen"] = msg.date.astimezone(TZ_BJT).strftime("%Y-%m-%d %H:%M:%S")
                                        scraped_cf_ips[cf_key] = cf_data
                                        cf_count += 1
                            elif not cf_data and msg_plain:
                                for card_item in parse_cf_channel_cards(
                                    msg_plain,
                                    default_channel=channel_name,
                                    ip_cache=ip_cache,
                                    dead_keys_out=dead_card_keys,
                                ):
                                    card_key = f"{card_item['ip']}:{card_item['port']}"
                                    if (
                                        card_key in dead_card_keys
                                        or is_tombstoned(card_key, tombstone)
                                        or is_cloudflare_node(card_item, ip_cache, trusts_asn_label=False)
                                    ):
                                        continue
                                    if card_key not in scraped_card_ips:
                                        if not card_item.get("first_seen") and msg.date:
                                            card_item["first_seen"] = msg.date.astimezone(TZ_BJT).strftime("%Y-%m-%d %H:%M:%S")
                                        scraped_card_ips[card_key] = card_item
                                        card_count += 1

                        # 支持自动下载并解析优选扫描附件与反代 ProxyIP 附件 (独立归入各自集合)
                        if msg.file and msg.file.name:
                            fname_lower = msg.file.name.lower()
                            if is_warp_scan_attachment(msg.file.name) and fname_lower.endswith((".csv", ".txt")):
                                log.info("跳过非反代 WARP 扫描附件: 频道 %s 附件 %s", channel_name, msg.file.name)
                            elif is_scan_or_proxyip_attachment(msg.file.name):
                                # 1. 自动识别并下载优选测速/反代附件 (CSV/TXT，含 DanFeng、OTC_SCAN、Anti-CF、ProxyIP 等)
                                try:
                                    doc_bytes = await client.download_media(msg, file=bytes)
                                    if doc_bytes:
                                        doc_text = doc_bytes.decode("utf-8", errors="ignore")
                                        doc_date_str = msg.date.astimezone(TZ_BJT).strftime("%Y-%m-%d %H:%M:%S") if msg.date else ""
                                        base_fname_lower = os.path.basename(msg.file.name.replace("\\", "/")).lower()
                                        if base_fname_lower.startswith("otc_scan"):
                                            doc_items = parse_otc_scan_content(
                                                doc_text, default_channel=channel_name, filename=msg.file.name, dt_str=doc_date_str, ip_cache=ip_cache
                                            )
                                            if not doc_items:
                                                doc_items = parse_cf_csv_content(
                                                    doc_text, default_channel=channel_name, filename=msg.file.name, dt_str=doc_date_str, ip_cache=ip_cache
                                                )
                                        else:
                                            # 优先 CSV 解析，若失败则尝试 OTC SCAN TXT 解析
                                            doc_items = parse_cf_csv_content(
                                                doc_text, default_channel=channel_name, filename=msg.file.name, dt_str=doc_date_str, ip_cache=ip_cache
                                            )
                                            if not doc_items:
                                                doc_items = parse_otc_scan_content(
                                                    doc_text, default_channel=channel_name, filename=msg.file.name, dt_str=doc_date_str, ip_cache=ip_cache
                                                )

                                        active_doc_items: list[tuple[str, dict]] = []
                                        for cf_item in doc_items:
                                            cf_ip = cf_item.get("ip", "")
                                            # 跳过明确属于 Cloudflare 网段或 ip_cache 已证实接入为 Cloudflare 的节点；
                                            # 未缓存的非网段 AS13335 仍放行至 merge_and_save() 抢救潜在 VPS+WARP 误标节点
                                            if is_cloudflare_ingress(cf_ip, ip_cache=ip_cache, trusts_asn_label=False):
                                                continue
                                            cf_key = f"{cf_ip}:{cf_item['port']}"
                                            if not is_tombstoned(cf_key, tombstone):
                                                active_doc_items.append((cf_key, cf_item))

                                        # 若缺少有效 ASN 且配置了在线探针端点，在工作线程池中并发补全（避免阻塞 Telethon 事件循环）并回写出口缓存
                                        if CHECK_PROXYIP_URL and active_doc_items:
                                            missing_asn_items = [
                                                item
                                                for _, item in active_doc_items
                                                if not item.get("raw_asn") or item.get("raw_asn") in ("AS0", "0", "AS_UNKNOWN", "UNKNOWN")
                                            ]
                                            if missing_asn_items:
                                                def _batch_probe_proxyip(batch: list[dict]) -> dict[tuple[str, int], dict]:
                                                    targets = {(it["ip"], int(it["port"])) for it in batch}
                                                    res_map: dict[tuple[str, int], dict] = {}
                                                    with ThreadPoolExecutor(
                                                        max_workers=min(16, max(1, len(targets))),
                                                        thread_name_prefix="fetch-proxyip-probe",
                                                    ) as pool:
                                                        fmap = {
                                                            pool.submit(probe_check_proxyip_api, tip, tport): (tip, tport)
                                                            for (tip, tport) in targets
                                                        }
                                                        for fut in as_completed(fmap):
                                                            tk = fmap[fut]
                                                            try:
                                                                res_map[tk] = fut.result() or {}
                                                            except Exception as pe:
                                                                log.debug("CHECK_PROXYIP_URL 探测 %s:%s 异常: %s", tk[0], tk[1], pe)
                                                                res_map[tk] = {}
                                                    return res_map

                                                probe_map = await asyncio.to_thread(_batch_probe_proxyip, missing_asn_items)
                                                for cf_item in missing_asn_items:
                                                    probe_res = probe_map.get((cf_item["ip"], int(cf_item["port"]))) or {}
                                                    if not probe_res.get("success"):
                                                        continue
                                                    p_exit_ip = probe_res.get("exit_ip") or ""
                                                    if not cf_item.get("exit_ip") and p_exit_ip:
                                                        cf_item["exit_ip"] = p_exit_ip
                                                    if not cf_item.get("exit_ipv6") and probe_res.get("exit_ipv6"):
                                                        cf_item["exit_ipv6"] = probe_res["exit_ipv6"]
                                                    if not cf_item.get("colo") and probe_res.get("colo"):
                                                        cf_item["colo"] = probe_res["colo"]
                                                    p_exit_asn = probe_res.get("exit_asn") or ""
                                                    p_exit_isp = probe_res.get("exit_isp") or ""
                                                    exit_is_cf = is_cloudflare_asn_or_isp(p_exit_asn, p_exit_isp)
                                                    same_ingress_exit = (not p_exit_ip) or (p_exit_ip == cf_item.get("ip"))
                                                    p_city = str(probe_res.get("city") or "").strip()
                                                    p_country = get_country_code(probe_res.get("country") or "") or str(probe_res.get("country") or "").strip()
                                                    loc_parts = [p for p in (p_city, p_country) if p]
                                                    if loc_parts:
                                                        if not cf_item.get("exit_location"):
                                                            cf_item["exit_location"] = " · ".join(loc_parts)
                                                        if same_ingress_exit and not cf_item.get("cf_location"):
                                                            cf_item["cf_location"] = " · ".join(loc_parts)
                                                    if probe_res.get("net_type") and not cf_item.get("net_type"):
                                                        cf_item["net_type"] = probe_res["net_type"]
                                                    if p_exit_asn:
                                                        cf_item["exit_asn"] = format_asn_isp(p_exit_asn, p_exit_isp)
                                                        if same_ingress_exit and (not exit_is_cf) and (
                                                            not cf_item.get("raw_asn")
                                                            or cf_item["raw_asn"] in ("AS0", "0", "AS_UNKNOWN", "UNKNOWN")
                                                        ):
                                                            cf_item["raw_asn"] = p_exit_asn
                                                            cf_item["asn"] = cf_item["exit_asn"]
                                                    if p_exit_isp:
                                                        cf_item["exit_isp"] = p_exit_isp
                                                        if same_ingress_exit and (not exit_is_cf) and (not cf_item.get("isp")):
                                                            cf_item["isp"] = p_exit_isp
                                                    if p_exit_ip and p_exit_asn and (is_valid_ipv4(p_exit_ip) or is_valid_ipv6(p_exit_ip)):
                                                        new_cache_entry = {
                                                            "asn": p_exit_asn,
                                                            "isp": p_exit_isp or ASN_TO_PROVIDER.get(p_exit_asn, ""),
                                                            "net_type": probe_res.get("net_type") or classify_asn(p_exit_asn, p_exit_isp),
                                                            "country": p_country,
                                                            "resolved_ip": p_exit_ip,
                                                        }
                                                        if p_city:
                                                            new_cache_entry["city"] = p_city
                                                        ip_cache[p_exit_ip] = new_cache_entry
                                                        ip_cache_dirty = True

                                        # 增量靶向补全解耦后仍缺失独立 ASN 的入口/出口公网 IP（仅 P1 新抓缺失项，P2 白名单复核延后至 merge_and_save 均衡执行）
                                        if active_doc_items:
                                            doc_cache_path = _ip_cache_path()
                                            probe_dirty, _ = await asyncio.to_thread(
                                                _targeted_asn_probe,
                                                [it for _, it in active_doc_items],
                                                ip_cache,
                                                cache_path=doc_cache_path,
                                                persist=False,
                                                apply_hints=True,
                                                include_whitelist=False,
                                            )
                                            if probe_dirty:
                                                ip_cache_dirty = True

                                        doc_proxy_added = 0
                                        doc_scan_added = 0
                                        for cf_key, cf_item in active_doc_items:
                                            # 终极分流：出口即正义（目标网站只认真实出口 IP）
                                            is_proxyip, effective_nt = classify_node_proxyip_or_scan(cf_item, ip_cache)
                                            cf_item["net_type"] = effective_nt

                                            if is_proxyip:
                                                if cf_key not in scraped_proxyips:
                                                    scraped_proxyips[cf_key] = cf_item
                                                    proxyip_count += 1
                                                    doc_proxy_added += 1
                                            else:
                                                if cf_key not in scraped_scan_ips:
                                                    scraped_scan_ips[cf_key] = cf_item
                                                    scan_count += 1
                                                    doc_scan_added += 1

                                        log.info(
                                            "从频道 %s 附件 %s 中提取并按属性分流: 非机房ProxyIP %d 条, 机房扫描优选 %d 条",
                                            channel_name, msg.file.name, doc_proxy_added, doc_scan_added
                                        )
                                except Exception as e:
                                    log.warning("下载/解析频道 %s 附件 %s 失败: %s", channel_name, msg.file.name, e)
            except FloodWaitError as e:
                log.warning("频道 %s 扫描时触发 Telegram 频控限制 (等待 %d 秒): %s", channel_name, e.seconds, e)

            log.info("频道 %s 扫描完毕: 消息 %d 条, 新增代理 %d 个, 单条优选IP %d 个, 卡片候选 %d 个, 扫描优选IP %d 个, 反代ProxyIP %d 个", 
                     channel_name, msg_count, proxy_count, cf_count, card_count, scan_count, proxyip_count)

        # 1.5 外部通用订阅源抓取 (如 VPNGate SSTP 订阅等)
        web_proxy = PROXY or get_system_proxy()
        fetch_external_subscriptions(SUB_URLS, web_proxy, tombstone, scraped_proxies)

        if ip_cache_dirty:
            save_ip_cache(ip_cache, filepath=_ip_cache_path())

        # 1.6 外部 EDT-Pages 多协议代理源抓取 (HTTPS / HTTP / SOCKS5 多镜像容灾、非机房高价值过滤、元数据丰富)
        edt_unrec_all = []
        for proto_name, urls in [("https", EDT_HTTPS_URLS), ("http", EDT_HTTP_URLS), ("socks5", EDT_SOCKS5_URLS)]:
            _, unrec = fetch_edt_proxies(proto_name, urls, web_proxy, tombstone, scraped_proxies, ip_cache=ip_cache)
            edt_unrec_all.extend(unrec)

        # 1.6.5 外部 Proxifly / ProxyGenerator / CB-X2-Jun 开源 HTTPS 代理源抓取 (新源严格仅补漏、不覆写存量)
        fetch_proxifly_https_proxies(PROXIFLY_HTTPS_URLS, web_proxy, tombstone, scraped_proxies, ip_cache=ip_cache)
        fetch_proxygenerator_https_proxies(
            PROXYGENERATOR_HTTPS_URLS,
            web_proxy,
            tombstone,
            scraped_proxies,
            existing_proxies=existing_proxies,
            ip_cache=ip_cache,
        )
        fetch_cbx2jun_https_proxies(
            CBX2JUN_HTTPS_URLS,
            web_proxy,
            tombstone,
            scraped_proxies,
            existing_proxies=existing_proxies,
            ip_cache=ip_cache,
        )

        # 1.6.6 外部 Monosans / Maximilianfeix 非机房 SOCKS5 代理源抓取 (严格仅补漏、不覆盖存量)
        _, ms_unrec = fetch_monosans_socks5_proxies(
            MONOSANS_SOCKS5_URLS,
            web_proxy,
            tombstone,
            scraped_proxies,
            existing_proxies=existing_proxies,
            ip_cache=ip_cache,
        )
        edt_unrec_all.extend(ms_unrec)
        _, mx_unrec = fetch_maximilianfeix_socks5_proxies(
            MAXIMILIANFEIX_SOCKS5_URLS,
            web_proxy,
            tombstone,
            scraped_proxies,
            existing_proxies=existing_proxies,
            ip_cache=ip_cache,
        )
        edt_unrec_all.extend(mx_unrec)

        # 1.7 外部 ProxyIP 聚合源与动态域名 DoH 展开抓取 (与频道附件中提取到的 ProxyIP 增量合并，仅收录非机房)
        edt_unrec_all.extend(
            collect_external_proxyips(
                web_proxy,
                tombstone,
                existing_proxyips,
                scraped_proxyips,
                existing_scan_ips,
                scraped_scan_ips,
                ip_cache=ip_cache,
            )
        )
        # 1.8 优选 IP 动态域名清单 (data/cf_ips/domains.txt) DoH 展开抓取
        edt_unrec_all.extend(
            collect_domain_cf_ips(
                web_proxy,
                tombstone,
                existing_cf_ips,
                scraped_cf_ips,
                ip_cache=ip_cache,
            )
        )

        # 1.9 频道轮换卡片候选延后合并（低优先级补漏：仅收录存量与更优来源均未命中的纯新增节点）
        _merge_scraped_card_ips(
            scraped_card_ips,
            existing_proxyips,
            existing_scan_ips,
            scraped_proxyips,
            scraped_scan_ips,
            tombstone,
            ip_cache=ip_cache,
        )

        # 2. 智能增量合并并落盘保存 (统一单次原子持久化写盘)
        merge_and_save(
            existing_proxies=existing_proxies,
            scraped_proxies=scraped_proxies,
            existing_cf_ips=existing_cf_ips,
            scraped_cf_ips=scraped_cf_ips,
            existing_scan_ips=existing_scan_ips,
            scraped_scan_ips=scraped_scan_ips,
            existing_proxyips=existing_proxyips,
            scraped_proxyips=scraped_proxyips,
            edt_unrecorded_asns=edt_unrec_all,
            proxy=web_proxy,
            ip_cache=ip_cache,
        )

    finally:
        await client.disconnect()

def main():
    # 每次运行前主动清理历史可能残留的中间统计文件，杜绝历史状态回流污染
    if os.path.isfile(FETCH_STATS_FILE):
        try:
            os.remove(FETCH_STATS_FILE)
            log.debug("已清理历史遗留统计缓存: %s", FETCH_STATS_FILE)
        except OSError:
            pass

    # 主动修剪磁盘上超过 7 天的过期墓碑条目并原子持久化 (函数内已记录日志)
    prune_tombstone()
    prune_ip_cache(filepath=_ip_cache_path())

    if TG_API_ID and TG_API_HASH and TG_SESSION_STR:
        import importlib.util
        if importlib.util.find_spec("telethon") is not None:
            asyncio.run(run_telethon())
            return
        log.warning("检测到已配置 TG_API 凭据，但当前 Python 环境未安装 telethon，自动降级为【免登录 Web 模式】")

    run_web_scraper()


if __name__ == "__main__":
    main()
