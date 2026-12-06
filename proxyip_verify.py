#!/usr/bin/env python3
"""
Cloudflare 反代 ProxyIP 穿透质检与淘汰引擎 (proxyip_verify.py)

专门针对反代 ProxyIP（proxyip.csv / proxyip.txt）执行深层应用层协议穿透探测：
  1. TCP 三次握手 + TLS ClientHello（SNI: speed.cloudflare.com，跳过反代非官方证书校验，超时 4.0s）
  2. HTTP/1.1 GET /cdn-cgi/trace 探针请求（浏览器伪装 UA, Connection: close，读取超时 3.5s）
  3. 严格三维校验：统一 deadline 循环读取（上限 4096B），Header 与 Body 物理隔离，Header 严格校验 HTTP 200 + Server: cloudflare，Body 正则提取有效 colo 机房代号
  4. 优雅关闭连接（writer.close + wait_closed），释放套接字资源

淘汰、属性打标与分层导出机制：
  - 存活节点：fail_count 重置为 0，回填实时 delay_ms、colo 机房码
  - 失败节点：fail_count 递增 +1
  - 物理淘汰：连续失败达到阈值（默认 3 次）的死节点从 proxyip.csv 与 proxyip.txt 中永久物理删除，并登入墓地（data/tombstone.json）防止回流
  - 网络属性打标：落盘前调用 classify_asn 计算 net_type（严格对齐 ipinfo.io 标准：isp/business/education/government/datacenter）
  - 分类分国导出：自动输出分国家独立纯文本文件及【ISP_运营商原生宽带】、【BIZ_商业企业专线】等 4 类特殊资产纯净列表
  - 排序落盘：存活优先（fail_count 升序），低延迟优先（delay_ms 升序），最新测试时间降序
  - 结果聚合：支持将质检统计回写至 .fetch_stats.json，由流水线终点 cf_verify 聚合发送四维合一总览卡片
"""

from __future__ import annotations

import argparse
import asyncio
from collections import defaultdict
import concurrent.futures
import contextlib
import csv
import json
import logging
import os
import random
import re
import ssl
import sys
import time
from datetime import datetime, timezone, timedelta
import urllib.error
import urllib.request

from providers import (
    load_dotenv,
    safe_int,
    send_tg_message,
    get_keyed_lock,
    TG_BOT_TOKEN,
    TG_CHAT_ID,
    PROXYIP_CSV_FIELDS,
    format_proxyip_txt,
    save_proxyip_by_country,
    save_proxyip_json,
    ASN_TO_PROVIDER,
    classify_asn,
    _extract_asn_code,
    resolve_node_exit_and_net_type,
    resolve_authoritative_cache_asn,
    apply_authoritative_ip_cache,
    merge_demoted_into_scan_ips,
    load_ip_cache,
    save_ip_cache,
    is_cloudflare_asn_or_isp,
    is_cloudflare_node,
    rescue_mislabeled_cloudflare_rows,
    normalize_timestamp,
    record_tombstone,
    load_tombstone,
    is_tombstoned,
    canonical_key,
    read_full_response,
    safe_close_writer,
    split_header_body,
    format_buffer_badge,
    RE_SERVER_CF,
    RE_CF_RAY,
    RE_CF_1034,
    RE_NON_CF_FASTLY,
    RE_NON_CF_AKAMAI,
    format_asn_isp,
    atomic_writer,
    atomic_write_text,
    atomic_write_json,
    probe_check_proxyip_api,
    is_asn_recorded,
    auto_enrich_and_save_asns,
    extract_ips,
    is_valid_ipv4,
    is_valid_ipv6,
    inspect_csv_state,
    get_country_code,
    extract_country,
)

# 确保本地 .env 加载
load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("proxyip-verify")

# Windows 异步事件循环策略与 UTF-8 输出
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

DATA_DIR = "data"
PROXYIP_CSV = os.path.join(DATA_DIR, "proxyip.csv")
PROXYIP_TXT = os.path.join(DATA_DIR, "proxyip.txt")
PROXYIP_JSON = os.path.join(DATA_DIR, "proxyip.json")
PROXYIP_DIR = os.path.join(DATA_DIR, "proxyip")
SCAN_CSV = os.path.join(DATA_DIR, "scan_ips.csv")
SCAN_TXT = os.path.join(DATA_DIR, "scan_ips.txt")
SCAN_DIR = os.path.join(DATA_DIR, "scan_ips")


def _ip_cache_path() -> str:
    """动态解析当前 DATA_DIR 下的持久化 IP 缓存路径（便于测试隔离 DATA_DIR）"""
    return os.path.join(DATA_DIR, "ip_cache.json")

PROBE_HOST = "speed.cloudflare.com"
PROBE_PATH = "/cdn-cgi/trace"

# 质检调优核心参数（兼顾跨洲网络高延迟与抗误杀设计）
TIMEOUT = 4.0        # TCP 建立连接与 TLS 握手超时（实测 4.0s 显著降低跨洲远距离/家庭宽带假死误杀率）
HTTP_TIMEOUT = 3.5   # HTTP /cdn-cgi/trace 读取统一 deadline 超时
CONCURRENCY = 250    # 异步探测协程池并发上限（平滑并发，兼顾速度与对端防刷限流）
MAX_FAILS = 3        # 连续失败物理淘汰阈值（第 1~2 次缓冲容错，连续 3 次全网不可达永久淘汰）

# 混合分流架构准则（对标 proxies_verify 的成熟模型）：
# 1. 默认读取环境变量 CHECK_PROXYIP_URL；
# 2. 已知画像且非机房的老节点走本地极速原生探测（零外部消耗、250 高并发）；
# 3. 仅对缺少 exit_ip、未定性或 ASN 未知的新节点，通过专用线程池非阻塞调用外部端点补全画像。
CHECK_ENDPOINT = os.getenv("CHECK_PROXYIP_URL", "").strip()
CHECK_TOKEN = (
    os.getenv("CHECK_PROXYIP_TOKEN", "").strip()
    or os.getenv("CF_CHECK_TOKEN", "").strip()
    or os.getenv("AUTH_TOKEN", "").strip()
)
CHECK_CONCURRENCY = safe_int(os.getenv("CHECK_CONCURRENCY"), 32)
_CHECK_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None


def get_check_executor(max_workers: int | None = None) -> concurrent.futures.ThreadPoolExecutor:
    """获取或惰性初始化 ProxyIP 外部质检专用高并发线程池"""
    global _CHECK_EXECUTOR
    if _CHECK_EXECUTOR is None:
        workers = max_workers if max_workers is not None else CHECK_CONCURRENCY
        _CHECK_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, workers),
            thread_name_prefix="proxyip_worker",
        )
    return _CHECK_EXECUTOR


def shutdown_check_executor(wait: bool = False, cancel_futures: bool = True) -> None:
    """关闭外部质检线程池，释放线程资源"""
    global _CHECK_EXECUTOR
    if _CHECK_EXECUTOR is not None:
        with contextlib.suppress(Exception):
            _CHECK_EXECUTOR.shutdown(wait=wait, cancel_futures=cancel_futures)
        _CHECK_EXECUTOR = None


def check_proxyip_endpoint_health(endpoint: str, timeout: float = 6.0, token: str = "") -> bool:
    """
    质检开始前，对 Check ProxyIP 外部检测端点进行全局健康探针校验。
    确认端点在线可用、域名正确且未欠费或被封禁。
    优先请求轻量级 /check 接口（约 120 字节 JSON 响应），避免拉取整页 HTML。
    """
    if not endpoint:
        return False
    clean_ep = endpoint.strip().rstrip("/")
    if "?" in clean_ep or clean_ep.endswith("/check"):
        probe_urls = [clean_ep]
    else:
        probe_urls = [f"{clean_ep}/check", clean_ep]
    auth_token = token.strip() if token else CHECK_TOKEN
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)",
        "Accept": "application/json",
    }
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"
    for target in probe_urls:
        try:
            req = urllib.request.Request(target, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status in (200, 204):
                    return True
        except urllib.error.HTTPError as he:
            if he.code in (200, 400, 404):
                return True
        except Exception as e:
            log.debug("Check ProxyIP 端点健康探针 [%s] 异常: %s", target, e)
    return False


def _sync_check_proxyip_endpoint(
    endpoint: str,
    ip: str,
    port: int,
    timeout: float = 7.0,
    token: str = "",
) -> tuple[bool, int, str, str, bool, dict]:
    """
    同步调用 Check ProxyIP 外部检测接口（在独立线程池中并发执行，不阻塞事件循环）。
    返回 (is_alive, latency_ms, colo, reason, network_error, profile_dict)
    """
    t0 = time.monotonic()
    auth_token = token.strip() if token else CHECK_TOKEN
    res = probe_check_proxyip_api(ip, port, endpoint=endpoint, timeout=timeout, token=auth_token)
    outer_ms = max(1, int((time.monotonic() - t0) * 1000))
    if res.get("success"):
        worker_delay = safe_int(res.get("delay_ms"), 0)
        latency_ms = worker_delay if worker_delay > 0 else outer_ms
        colo = res.get("colo", "")
        profile = {
            "exit_ip": res.get("exit_ip", ""),
            "exit_ipv6": res.get("exit_ipv6", ""),
            "exit_asn": res.get("exit_asn", ""),
            "exit_isp": res.get("exit_isp", ""),
            "country": res.get("country", ""),
            "city": res.get("city", ""),
        }
        return True, latency_ms, colo, "ok", False, profile
    else:
        reason = res.get("reason") or (f"status_{res.get('status')}" if res.get("status") else "probe_failed")
        is_net_err = bool(res.get("network_error", False))
        return False, 0, "", reason, is_net_err, {}


def _has_complete_profile(row: dict, ip_cache: dict | None = None) -> bool:
    """
    判断节点是否已具备完整可信的真实出口画像（决定是否免调外部 Worker，直接走本地高并发探针）：
    1. 具备合法的 IPv4 或 IPv6 出口地址（过滤 '0' 等无效残留）；
    2. 具备已收录于权威库的真实出口 ASN（由 exit_asn、单跳 asn 或旧版 15 列迁移提供）；
    3. 出入口异址时，不得仅靠入口 ASN 占位跳过核验（须在 ip_cache 或显式 exit_asn 中有记录）。
    """
    cand_exits = extract_ips([row.get("exit_ip"), row.get("exit_ipv6")])
    has_valid_exit = any(is_valid_ipv4(cip) or is_valid_ipv6(cip) for cip in cand_exits)
    if not has_valid_exit:
        return False
    row_ip = str(row.get("ip") or "").strip()
    has_separate_exit = any(cip != row_ip for cip in cand_exits if cip)
    if has_separate_exit:
        cached_ex_code, _ = resolve_authoritative_cache_asn(ip_cache, *cand_exits)
        explicit_ex_code = _extract_asn_code(row.get("exit_asn"), row.get("exit_isp"))
        if not cached_ex_code and not explicit_ex_code:
            return False
    _, _, exit_code, _ = resolve_node_exit_and_net_type(row, ip_cache)
    if not exit_code:
        return False
    return is_asn_recorded(exit_code)


def _needs_external_exit_verification(row: dict, ip_cache: dict | None = None) -> bool:
    """
    判断节点是否需要走 Check ProxyIP 外部端点探测（混合分流判定）：
    - 缺失完整可信出口画像，或尚未完成过本轮实测（delay_ms <= 0）的纯新增候选节点，均需外部端点复核真出口；
    - 已实测存活且画像完整的老节点直接走本地高并发 TLS 探测。
    """
    return (not _has_complete_profile(row, ip_cache)) or safe_int(row.get("delay_ms"), 0) <= 0


# ProxyIP 纯净数据表字段定义 (17 字段：解耦入口 asn/isp 与真实出口 exit_asn/exit_isp)
CSV_FIELDS = PROXYIP_CSV_FIELDS

# 反代穿透上下文：跳过非官方证书校验（安全审计说明：有意设计，反代节点由第三方部署且证书各异，需直接与节点建立 TLS 隧道嗅探 CDN /cdn-cgi/trace 边缘机房特征）
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE
with contextlib.suppress(Exception):
    SSL_CTX.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
with contextlib.suppress(Exception):
    SSL_CTX.set_ciphers("DEFAULT:@SECLEVEL=0")


# 确定性致命硬故障状态集：协议错配、非反代服务、SNI 域名拒绝或鉴真伪装
# 注：tls_error / tls_eof / conn_reset / net_error_* 排除在外，保留 3 次缓冲容错；
# 且对历史已实测存活的节点 (delay_ms > 0)，非 invalid_row 致命状态同样走 3 次缓冲，防止多租户或边缘瞬态抖动误杀。
FATAL_FAIL_STATUSES = {
    "no_cf_header",    # 响应头无 Server: cloudflare（假节点、Captive Portal 登录弹窗或运营商劫持）
    "status_404",      # /cdn-cgi/trace 404（普通 Web 网站，未配置反代转发规则）
    "status_421",      # 421 Misdirected Request（SNI/Host 域名被反代明确拒绝）
    "status_400",      # 400 Bad Request（协议畸形或私有协议误录入）
    "non_cf_cdn",      # 异构 CDN 伪节点 (Fastly/Akamai 等，报文特征明确排他)
    "empty_response",  # 建立连接后发送请求立即断开（死连接/假服务）
    "invalid_row",     # 数据行字段损坏或端口非法
}


# 预编译正则，高并发下零重复编译开销
RE_HTTP_STATUS = re.compile(rb"^HTTP/\d\.\d\s+(\d{3})\b")
RE_HTTP_200 = re.compile(rb"^HTTP/\d\.\d\s+200\b")
RE_COLO = re.compile(rb"colo=([A-Za-z0-9]+)", re.IGNORECASE)


# ---------- 核心探测函数 ----------
async def probe_proxyip(
    ip: str,
    port: int,
    connect_timeout: float = TIMEOUT,
    http_timeout: float = HTTP_TIMEOUT,
) -> tuple[bool, int, str, str]:
    """
    对单个 ProxyIP 节点执行 TLS 穿透 + /cdn-cgi/trace 鉴真。

    返回 (is_alive, latency_ms, colo, reason):
        is_alive=True  -> 探测成功，latency_ms 为握手延迟，colo 为解析到的机房代号，reason 为 "ok"
        is_alive=False -> 探测失败，reason 记录具体失败原因 (如 connect_timeout, tls_error, http_timeout, status_502, no_cf_header, no_colo 等)
    """
    t0 = time.monotonic()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=SSL_CTX, server_hostname=PROBE_HOST),
            timeout=connect_timeout,
        )
        t1 = time.monotonic()
        latency_ms = max(1, int((t1 - t0) * 1000))
    except asyncio.TimeoutError:
        return False, 0, "", "connect_timeout"
    except ssl.SSLEOFError:
        return False, 0, "", "tls_eof"
    except (ssl.SSLError, ssl.CertificateError):
        return False, 0, "", "tls_error"
    except ConnectionRefusedError:
        return False, 0, "", "conn_error"
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return False, 0, "", "conn_reset"
    except OSError as e:
        return False, 0, "", f"net_error_{type(e).__name__}"
    except Exception as e:
        return False, 0, "", f"connect_failed_{type(e).__name__}"

    try:
        http_deadline = time.monotonic() + http_timeout
        req = (
            f"GET {PROBE_PATH} HTTP/1.1\r\n"
            f"Host: {PROBE_HOST}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("latin1")
        writer.write(req)
        drain_timeout = max(0.001, http_deadline - time.monotonic())
        await asyncio.wait_for(writer.drain(), timeout=drain_timeout)

        read_timeout = max(0.001, http_deadline - time.monotonic())
        resp_bytes = await read_full_response(reader, read_timeout, need_body=True)
        if not resp_bytes:
            return False, latency_ms, "", "empty_response"

        header_part, body_part = split_header_body(resp_bytes)
        status_match = RE_HTTP_STATUS.match(header_part)
        status_code = status_match.group(1).decode("latin1") if status_match else ""

        is_200 = bool(RE_HTTP_200.match(header_part))
        is_cf = bool(RE_SERVER_CF.search(header_part))

        # colo 字段在响应 Body 里（/cdn-cgi/trace 返回纯文本键值对），不在 Header
        colo_match = RE_COLO.search(body_part)
        colo = colo_match.group(1).decode().upper() if colo_match else ""

        if is_200 and is_cf and bool(colo):
            return True, latency_ms, colo, "ok"

        # 报文级鉴真：识别 Cloudflare 官方 1034 边缘受限真节点 (403 + Server: cloudflare + CF-RAY + error code: 1034)
        is_cf_1034 = (
            status_code == "403"
            and is_cf
            and bool(RE_CF_RAY.search(header_part))
            and bool(RE_CF_1034.search(body_part))
        )
        if is_cf_1034:
            m_ray = RE_CF_RAY.search(header_part)
            ray_colo = m_ray.group(1).split(b"-")[-1].decode().upper() if m_ray else "CF"
            return True, latency_ms, ray_colo, "ok"

        # 报文级排他：精准识别混入的异构 CDN 伪节点 (Fastly 421 SAN 拒绝 / Akamai 400 Bad Request)
        is_fastly = bool(RE_NON_CF_FASTLY.search(body_part)) or (status_code == "421" and not is_cf)
        is_akamai = bool(RE_NON_CF_AKAMAI.search(header_part))
        if is_fastly or is_akamai:
            return False, latency_ms, "", "non_cf_cdn"

        if not is_200:
            return False, latency_ms, colo, f"status_{status_code}" if status_code else "invalid_http_status"
        elif not is_cf:
            return False, latency_ms, colo, "no_cf_header"
        else:
            return False, latency_ms, "", "no_colo"
    except asyncio.TimeoutError:
        return False, latency_ms, "", "http_timeout"
    except Exception as e:
        return False, latency_ms, "", f"http_error_{type(e).__name__}"
    finally:
        if writer is not None:
            await safe_close_writer(writer)


# ---------- 数据加载与保存 ----------
def load_proxyip_csv(path: str) -> list:
    """读取 proxyip.csv，自动处理 utf-8-sig BOM、过滤墓地黑名单及非法端口，并平滑兼容旧版 15 列格式"""
    if not os.path.exists(path):
        return []
    tombstone = load_tombstone()
    rows = []
    with open(path, "r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = list(reader.fieldnames or [])
        if not fields or "ip" not in fields or "port" not in fields:
            raise ValueError(f"{path} 表头无效或文件为空（缺失必需列 ip/port: {fields}）")
        has_exit_asn_col = "exit_asn" in fields
        for r in reader:
            ip = str(r.get("ip") or "").strip()
            port = safe_int(r.get("port"), 0)
            if not ip or port <= 0 or port > 65535:
                continue
            key = canonical_key(ip, port)
            if is_tombstoned(key, tombstone):
                continue
            r["ip"] = ip
            r["port"] = str(port)
            r["fail_count"] = safe_int(r.get("fail_count"), 0)
            r["first_seen"] = normalize_timestamp(str(r.get("first_seen") or r.get("tested_at") or ""))

            cand_exits = extract_ips([r.get("exit_ip"), r.get("exit_ipv6")])
            v4_exits = [cip for cip in cand_exits if is_valid_ipv4(cip)]
            v6_exits = [cip for cip in cand_exits if is_valid_ipv6(cip)]
            r["exit_ip"] = v4_exits[0] if v4_exits else (v6_exits[0] if v6_exits else "")
            r["exit_ipv6"] = v6_exits[0] if v6_exits else ""

            if not has_exit_asn_col and (r["exit_ip"] or r["exit_ipv6"]):
                ing_code = _extract_asn_code(r.get("asn"), r.get("isp"))
                ing_isp = str(r.get("isp") or "").strip()
                is_single_hop = (not r["exit_ip"] or r["exit_ip"] == ip) and (not r["exit_ipv6"] or r["exit_ipv6"] == ip)
                if ing_code and is_single_hop:
                    r["exit_asn"] = format_asn_isp(ing_code, ing_isp)
                    r["exit_isp"] = ing_isp
            rows.append(r)
    return rows


def _get_fc(r: dict) -> int:
    return safe_int(r.get("fail_count"), 0)


def save_proxyip(
    rows: list,
    csv_path: str = PROXYIP_CSV,
    txt_path: str = PROXYIP_TXT,
    dir_path: str = PROXYIP_DIR,
    json_path: str = PROXYIP_JSON,
):
    """
    覆写保存 proxyip.csv (17 列), proxyip.txt 与 proxyip.json。
    同时将全量反代按国家/地区拆分至 data/proxyip/ 独立目录 (.txt 与 .json)。
    自动按质量排序：存活节点优先（fail_count 升序），低延迟优先（delay_ms 升序）。
    """
    # 稳定双重排序：先按 first_seen 降序（最新优先），再按 (fail_count, delay_ms) 升序
    rows.sort(key=lambda r: r.get("first_seen", ""), reverse=True)

    def _sort_key(r):
        fc = _get_fc(r)
        d = safe_int(r.get("delay_ms"), 0)
        delay = d if d > 0 else 99999
        return (fc, delay)

    rows.sort(key=_sort_key)

    local_ip_cache = load_ip_cache(filepath=_ip_cache_path())
    for row in rows:
        cand_exits = extract_ips([row.get("exit_ip"), row.get("exit_ipv6")])
        v4_exits = [cip for cip in cand_exits if is_valid_ipv4(cip)]
        v6_exits = [cip for cip in cand_exits if is_valid_ipv6(cip)]
        row["exit_ip"] = v4_exits[0] if v4_exits else (v6_exits[0] if v6_exits else "")
        row["exit_ipv6"] = v6_exits[0] if v6_exits else ""

        apply_authoritative_ip_cache(row, row.get("ip", ""), local_ip_cache)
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

    with atomic_writer(csv_path, encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    log.info("已覆写保存 %s: %d 条记录 (17 列标准结构)", csv_path, len(rows))

    if txt_path:
        atomic_write_text(txt_path, format_proxyip_txt(rows), encoding="utf-8")
        log.info("已按质检状态分层保存 %s: %d 条记录", txt_path, len(rows))

    if json_path:
        save_proxyip_json(rows, json_path=json_path, ip_cache=local_ip_cache)

    if dir_path:
        split_cnt = save_proxyip_by_country(rows, dir_path, ip_cache=local_ip_cache)
        log.info("已在 %s/ 目录下生成 %d 个独立国家/地区分流文件 (.txt/.json)", dir_path, split_cnt)


# ---------- 批量质检调度器 ----------
async def verify_proxyips(
    rows: list,
    concurrency: int = CONCURRENCY,
    timeout: float = TIMEOUT,
    http_timeout: float = HTTP_TIMEOUT,
    max_fails: int = MAX_FAILS,
    check_endpoint: str = "",
    check_executor: concurrent.futures.ThreadPoolExecutor | None = None,
    ip_cache: dict | None = None,
    worker_degraded: bool = False,
    check_token: str = "",
    check_concurrency: int = CHECK_CONCURRENCY,
) -> list:
    """
    并发调度对所有 ProxyIP 进行穿透鉴真：
    - 已知完整出口画像的老节点直接走本地轻量高并发 TLS 穿透 + /cdn-cgi/trace 探针；
    - 缺失出口画像或未收录 ASN 的节点走外部端点（Check ProxyIP）提取真实出口、真实延迟与出口 ASN；
    - 若外部端点自身发生网络异常/限流/5xx (network_error=True)，单节点自动无损回退本地探针，杜绝误计失败。
    返回 rows。
    """
    total = len(rows)
    if total == 0:
        return rows

    if ip_cache is None:
        ip_cache = load_ip_cache(filepath=_ip_cache_path())
    if check_endpoint and check_executor is None:
        check_executor = get_check_executor(max_workers=check_concurrency)

    sem = asyncio.Semaphore(concurrency)
    check_sem = asyncio.Semaphore(max(1, check_concurrency)) if (check_endpoint and check_executor) else None
    pass_count = 0
    fail_count_total = 0
    completed = 0
    local_checked_cnt = 0
    worker_checked_cnt = 0
    worker_fallback_cnt = 0
    reasons_counter: dict[str, int] = defaultdict(int)

    # 全局显式初始化 _old_fc，确保异常提前返回或空跑时不遗留未定义状态
    for r in rows:
        r.setdefault("_old_fc", _get_fc(r))

    # 创建乱序执行队列，保护同 IP 多端口节点
    indices = list(range(total))
    random.shuffle(indices)

    async def _check(idx: int):
        nonlocal pass_count, fail_count_total, completed, local_checked_cnt, worker_checked_cnt, worker_fallback_cnt
        row = rows[idx]
        fc = _get_fc(row)
        row["_old_fc"] = fc

        port = safe_int(row.get("port"), 0)

        ip = (row.get("ip") or "").strip()
        if not ip or port <= 0 or port > 65535:
            completed += 1
            row["fail_count"] = max_fails
            fail_count_total += 1
            reasons_counter["invalid_row"] += 1
            return

        lock_key = f"{ip}:{port}"
        was_verified = safe_int(row.get("delay_ms"), 0) > 0
        fell_back_from_worker = False
        needs_worker = _needs_external_exit_verification(row, ip_cache)

        if needs_worker and check_endpoint and check_executor and check_sem is not None:
            worker_checked_cnt += 1
            loop = asyncio.get_running_loop()
            async with check_sem:
                async with get_keyed_lock(lock_key):
                    alive, latency, colo, reason, is_net_err, profile = await loop.run_in_executor(
                        check_executor,
                        _sync_check_proxyip_endpoint,
                        check_endpoint,
                        ip,
                        port,
                        timeout,
                        check_token,
                    )
            if is_net_err:
                # 外部 Worker 自身网络/限流异常，释放 Worker 槽位与桶锁后再按 sem -> keyed_lock 顺序回退本地探针
                fell_back_from_worker = True
                worker_fallback_cnt += 1
                local_checked_cnt += 1
                async with sem:
                    async with get_keyed_lock(lock_key):
                        alive, latency, colo, reason = await probe_proxyip(
                            ip, port, connect_timeout=timeout, http_timeout=http_timeout
                        )
            elif alive:
                exit_ip = str(profile.get("exit_ip") or "").strip()
                exit_ipv6 = str(profile.get("exit_ipv6") or "").strip()
                exit_asn = str(profile.get("exit_asn") or "").strip()
                exit_isp = str(profile.get("exit_isp") or "").strip()
                old_exits = (
                    str(row.get("exit_ip") or "").strip(),
                    str(row.get("exit_ipv6") or "").strip(),
                )
                if exit_ip or exit_ipv6:
                    row["exit_ip"] = exit_ip or exit_ipv6
                    row["exit_ipv6"] = exit_ipv6
                    if (row["exit_ip"], row["exit_ipv6"]) != old_exits and not exit_asn:
                        row["exit_asn"] = ""
                        row["exit_isp"] = ""
                p_city = str(profile.get("city") or "").strip()
                raw_p_country = str(profile.get("country") or "").strip()
                p_cc = get_country_code(raw_p_country) or raw_p_country
                loc_parts = [p for p in (p_city, p_cc) if p]
                if loc_parts:
                    cur_cf_loc = str(row.get("cf_location") or "").strip()
                    cur_cc = get_country_code(extract_country(cur_cf_loc, "")) if cur_cf_loc else ""
                    if (not cur_cf_loc) or (p_cc and len(p_cc) == 2 and cur_cc != p_cc):
                        row["cf_location"] = " · ".join(loc_parts)
                if exit_asn:
                    row["exit_asn"] = format_asn_isp(exit_asn, exit_isp)
                    row["exit_isp"] = exit_isp
                    if not _extract_asn_code(row.get("asn"), row.get("isp")):
                        row["asn"] = row["exit_asn"]
                        row["isp"] = exit_isp
                    row["net_type"] = classify_asn(exit_asn, exit_isp)
                    if not is_asn_recorded(exit_asn):
                        row["_pending_exit_asn"] = (exit_asn, exit_isp, exit_ip or exit_ipv6 or ip)
                    if exit_ip or exit_ipv6:
                        row["_worker_exit_cache"] = (exit_ip or exit_ipv6, exit_asn, exit_isp, p_cc, p_city)
        else:
            if worker_degraded and needs_worker:
                fell_back_from_worker = True
            local_checked_cnt += 1
            async with sem:
                async with get_keyed_lock(lock_key):
                    # 本地直接 TLS 穿透 + /cdn-cgi/trace 鉴真
                    alive, latency, colo, reason = await probe_proxyip(
                        ip, port, connect_timeout=timeout, http_timeout=http_timeout
                    )

        completed += 1
        reasons_counter[reason] += 1
        row["_reason"] = reason
        fc = _get_fc(row)
        if alive:
            row["fail_count"] = 0
            # 当启用了外部 Worker 但本轮因降级/限流回退到本地探针，且节点此前尚未完成过首次实测时，
            # 保持 delay_ms=0，确保下一轮仍触发 Worker 真实出口复核，而不被误标为已完成出口验证。
            if not (fell_back_from_worker and not was_verified):
                row["delay_ms"] = latency
            if colo:
                row["colo"] = colo
            pass_count += 1
        else:
            if reason == "invalid_row" or (reason in FATAL_FAIL_STATUSES and not was_verified):
                row["fail_count"] = max_fails
            else:
                row["fail_count"] = fc + 1
            fail_count_total += 1

        if completed % 1000 == 0 or completed == total:
            log.info(
                "[ProxyIP 质检进度] %d/%d (%.1f%%) - 存活: %d, 标记: %d",
                completed, total, completed / total * 100, pass_count, fail_count_total,
            )

    tasks = [_check(i) for i in indices]
    await asyncio.gather(*tasks)

    # 二阶段批量定性入库：针对外部端点发现的未收录出口 ASN，在协程池收尾后统一单次入库并刷新 net_type
    pending_asn_rows = [r for r in rows if r.get("_pending_exit_asn")]
    if pending_asn_rows:
        unrec_map: dict[str, dict] = {}
        for r in pending_asn_rows:
            e_asn, e_isp, e_ip = r.get("_pending_exit_asn")
            if e_asn and not is_asn_recorded(e_asn):
                if e_asn not in unrec_map:
                    unrec_map[e_asn] = {"asn": e_asn, "isp": e_isp, "ip": e_ip, "count": 0}
                unrec_map[e_asn]["count"] = unrec_map[e_asn].get("count", 0) + 1
        if unrec_map:
            auto_enrich_and_save_asns(list(unrec_map.values()))
        for r in pending_asn_rows:
            e_asn, e_isp, _ = r.pop("_pending_exit_asn")
            r["net_type"] = classify_asn(e_asn, e_isp)

    # 仅在 ip_cache 尚无权威 BGP 记录时补全 Worker 实测出口画像（严禁覆盖 ip-api 对 Cogent/过境 AS174 的机房纠偏）
    for r in rows:
        w_meta = r.pop("_worker_exit_cache", None)
        if not w_meta:
            continue
        w_ip, w_asn, w_isp, w_cc, w_city = w_meta
        if not (is_valid_ipv4(w_ip) or is_valid_ipv6(w_ip)):
            continue
        if resolve_authoritative_cache_asn(ip_cache, w_ip)[0]:
            continue
        w_code = _extract_asn_code(w_asn, w_isp)
        if not w_code:
            continue
        std_isp = ASN_TO_PROVIDER.get(w_code) or w_isp
        norm_cc = str(w_cc or "").strip().upper()
        w_entry = {
            "asn": w_code,
            "isp": std_isp,
            "net_type": classify_asn(w_code, std_isp),
            "country": norm_cc if (len(norm_cc) == 2 and norm_cc.isalpha() and norm_cc != "UN") else "",
        }
        if w_city:
            w_entry["city"] = w_city
        ip_cache[w_ip] = w_entry

    sorted_reasons = sorted(reasons_counter.items(), key=lambda x: x[1], reverse=True)
    reason_summary = ", ".join(f"{k}: {v}" for k, v in sorted_reasons)
    log.info(
        "[ProxyIP 质检] 校验完成: 共 %d 条 | 存活通过 %d 条 (%.1f%%), 失败标记 %d 条 (本地探测: %d 条, 外部 Worker: %d 条, 异常回退本地: %d 条)",
        total,
        pass_count,
        (pass_count / total * 100) if total else 0,
        fail_count_total,
        local_checked_cnt,
        worker_checked_cnt,
        worker_fallback_cnt,
    )
    log.info("[ProxyIP 质检] 探测原因汇总: %s", reason_summary)
    return rows


# ---------- Telegram 质检通知 ----------


def send_proxyip_notification(
    total: int,
    pass_count: int,
    fail_count: int,
    eliminated: int,
    survivors: int,
    concurrency: int,
    max_fails: int,
    elapsed: float,
    fail_1: int = 0,
    fail_2: int = 0,
    buf_new: int = 0,
    buf_rec: int = 0,
    avg_delay: int = 0,
):
    """推送独立的 ProxyIP 穿透质检统计 TG 卡片"""
    token = TG_BOT_TOKEN
    chat_id = TG_CHAT_ID

    if not token or not chat_id:
        log.info("未配置 TG_BOT_TOKEN / TG_CHAT_ID，跳过 Telegram 质检通知推送")
        return

    tz_bj = timezone(timedelta(hours=8))
    now = datetime.now(tz_bj)
    date_str = now.strftime("%Y-%m-%d %H:%M")
    div = "━━━━━━━━━━━━━━━━━━━━"

    elim_str = (
        f"<code>{eliminated}</code> 条 (连续失败 ≥ {max_fails} 次)"
        if eliminated > 0
        else "无 (全部在存活阈值内)"
    )

    header = (
        f"🔀 <b>ProxyIP 穿透质检完成</b> (🗑️ 剔除 <b>{eliminated}</b> 死节点)"
        if eliminated > 0
        else f"🔀 <b>ProxyIP 穿透质检完成</b> (✅ 存活 <b>{pass_count}</b> 条)"
    )

    buffer_badge = format_buffer_badge(fail_count, buf_new=buf_new, buf_rec=buf_rec, f1=fail_1, f2=fail_2, bold=True)
    status_line = f"✅ <b>{pass_count}</b> 存活{buffer_badge}"

    github_server = os.getenv("GITHUB_SERVER_URL", "https://github.com")
    github_repo = os.getenv("GITHUB_REPOSITORY")
    github_run_id = os.getenv("GITHUB_RUN_ID")
    github_run_number = os.getenv("GITHUB_RUN_NUMBER")

    footer_parts = [f"⚡ <b>耗时</b>: {elapsed:.1f}s"]
    if github_repo:
        repo_url = f"{github_server}/{github_repo}"
        if github_run_id:
            run_label = f"Action #{github_run_number}" if github_run_number else "Action 日志"
            footer_parts.append(f'🔗 <a href="{repo_url}/actions/runs/{github_run_id}">{run_label}</a>')
        footer_parts.append(f'📦 <a href="{repo_url}">产物仓库</a>')

    footer_line = f"\n{div}\n" + " · ".join(footer_parts)

    delay_str = f"\n⚡ <b>存活均延</b>：<code>{avg_delay}ms</code>" if avg_delay > 0 else ""

    message = (
        f"{header}\n"
        f"{div}\n"
        f"📅 <b>时间</b>：{date_str} (北京时间)\n"
        f"🛡️ <b>池内节点</b>：<code>{survivors}</code> 条 ({status_line})"
        f"{delay_str}\n"
        f"🗑️ <b>淘汰死节点</b>：{elim_str}\n"
        f"⚙️ <b>质检规格</b>：/cdn-cgi/trace 穿透鉴真 · {concurrency} 并发\n"
        f"{footer_line}"
    )

    try:
        send_tg_message(message, token=token, chat_id=chat_id, tag="proxyip-verify")
    except Exception as e:
        log.warning("发送 Telegram 消息时出现异常: %s", e)


# ---------- 主流程入口 ----------
async def async_main(args):
    t_start = time.time()

    if not os.path.isfile(PROXYIP_CSV):
        log.info(">>> 未找到 %s 文件，跳过 ProxyIP 质检", PROXYIP_CSV)
        return

    rows = load_proxyip_csv(PROXYIP_CSV)
    total = len(rows)
    if total == 0:
        _, raw_count = inspect_csv_state(PROXYIP_CSV, ("ip", "port"))
        if raw_count > 0:
            log.warning(
                ">>> %s 含 %d 条原始记录但过滤后可用节点为 0（墓地拦截或非法行），保留现有文件并跳过 ProxyIP 质检",
                PROXYIP_CSV,
                raw_count,
            )
            return
        if not getattr(args, "dry_run", False):
            save_proxyip([], csv_path=PROXYIP_CSV, txt_path=PROXYIP_TXT, dir_path=PROXYIP_DIR, json_path=PROXYIP_JSON)
        log.info(">>> %s 无数据记录，已同步清理衍生输出并跳过 ProxyIP 质检", PROXYIP_CSV)
        return
    log.info(">>> 开始执行 ProxyIP 穿透质检 (%s): 共 %d 条记录...", PROXYIP_CSV, total)

    cache_path = _ip_cache_path()
    ip_cache = load_ip_cache(filepath=cache_path)
    is_dry_run = getattr(args, "dry_run", False)
    ip_cache, _ = rescue_mislabeled_cloudflare_rows(
        rows,
        ip_cache=ip_cache,
        persist=not is_dry_run,
        cache_path=cache_path,
    )
    clean_init_rows = [r for r in rows if not is_cloudflare_node(r, ip_cache)]
    cf_init_dropped = len(rows) - len(clean_init_rows)
    if cf_init_dropped > 0:
        log.info(">>> 已前置拒收 %d 条 Cloudflare 入口 ProxyIP 节点", cf_init_dropped)
        rows = clean_init_rows
        total = len(rows)
        if total == 0:
            if not is_dry_run:
                save_proxyip([], csv_path=PROXYIP_CSV, txt_path=PROXYIP_TXT, dir_path=PROXYIP_DIR, json_path=PROXYIP_JSON)
            log.info(">>> 过滤 Cloudflare 入口后剩余 0 条 ProxyIP，已同步清理衍生输出并跳过质检")
            return
    endpoint = getattr(args, "check_endpoint", "").strip() or CHECK_ENDPOINT
    check_token = getattr(args, "check_token", "").strip() or CHECK_TOKEN
    check_concurrency = getattr(args, "check_concurrency", CHECK_CONCURRENCY)
    check_executor = None

    need_worker_cnt = sum(1 for r in rows if _needs_external_exit_verification(r, ip_cache))
    worker_degraded = False
    if endpoint and need_worker_cnt == 0:
        log.info(
            "所有 %d 条存量节点均已具备完整出口画像，跳过外部端点健康探针，100%% 采用本地原生 TLS 穿透质检（0 消耗 Worker 额度）",
            total,
        )
        endpoint = ""
    elif endpoint:
        # 仅在确有缺失画像的节点时，对 Check ProxyIP 端点执行单次健康探针校验
        is_endpoint_ok = await asyncio.to_thread(check_proxyip_endpoint_health, endpoint, 6.0, check_token)
        if is_endpoint_ok:
            check_executor = get_check_executor(max_workers=check_concurrency)
            log.info(
                "🚀 启用 Check ProxyIP 外部穿透鉴真端点 (混合分流: 已知画像 %d 条走本地, 待补全 %d 条走端点): %s (专用并发线程: %d)",
                total - need_worker_cnt,
                need_worker_cnt,
                endpoint,
                check_concurrency,
            )
        else:
            log.warning(
                "⚠️ Check ProxyIP 端点 [%s] 健康校验失败 (不可达/响应异常)，本轮将全局熔断降级为本地直接探测",
                endpoint,
            )
            endpoint = ""
            worker_degraded = True
    else:
        log.info("未配置外部检测端点，采用本地原生 TLS 穿透质检（零外部依赖，并发: %d）", args.concurrency)

    had_auth_asn_before = {
        k: bool(resolve_authoritative_cache_asn(ip_cache, k)[0])
        for k, v in ip_cache.items()
        if isinstance(v, dict)
    }

    try:
        rows = await verify_proxyips(
            rows,
            concurrency=args.concurrency,
            timeout=args.timeout,
            http_timeout=args.http_timeout,
            max_fails=args.max_fails,
            check_endpoint=endpoint,
            check_executor=check_executor,
            ip_cache=ip_cache,
            worker_degraded=worker_degraded,
            check_token=check_token,
            check_concurrency=check_concurrency,
        )
    finally:
        if check_executor:
            shutdown_check_executor()

    # 物理淘汰连续失败达到阈值的死节点
    survivors_all = [r for r in rows if _get_fc(r) < args.max_fails]
    eliminated = total - len(survivors_all)

    # 机房归池闭环：仅落盘 fill-missing-only 新增出口缓存；非 dry-run 与磁盘合并，dry-run 保留内存快照
    newly_filled_cache = {
        k: v
        for k, v in ip_cache.items()
        if isinstance(v, dict)
        and not had_auth_asn_before.get(k, False)
        and resolve_authoritative_cache_asn(ip_cache, k)[0]
    }
    if not is_dry_run:
        disk_cache = load_ip_cache(filepath=cache_path)
        cache_dirty = False
        for k, v in newly_filled_cache.items():
            if not resolve_authoritative_cache_asn(disk_cache, k)[0]:
                disk_cache[k] = v
                cache_dirty = True
        if cache_dirty:
            save_ip_cache(disk_cache, filepath=cache_path)
        ip_cache = disk_cache
    survivors: list[dict] = []
    demoted_dc_rows: list[dict] = []
    for r in survivors_all:
        if is_cloudflare_node(r, ip_cache):
            continue
        is_p, eff_nt, exit_code, exit_isp = resolve_node_exit_and_net_type(r, ip_cache)
        r["net_type"] = eff_nt
        if exit_code and not _extract_asn_code(r.get("exit_asn"), r.get("exit_isp")):
            r["exit_asn"] = format_asn_isp(exit_code, exit_isp)
            r["exit_isp"] = exit_isp
        if not is_p or eff_nt == "datacenter":
            demoted_dc_rows.append(r)
        else:
            survivors.append(r)

    survivors_len = len(survivors)
    pass_count = sum(1 for r in survivors if _get_fc(r) == 0)
    fail_count = (survivors_len - pass_count) + eliminated
    proxyip_f1 = sum(1 for r in survivors if _get_fc(r) == 1)
    proxyip_f2 = sum(1 for r in survivors if _get_fc(r) == 2)
    proxyip_buf_new = sum(
        1 for r in survivors
        if _get_fc(r) > 0 and safe_int(r.get("_old_fc"), 0) == 0
    )
    proxyip_buf_rec = sum(
        1 for r in survivors
        if _get_fc(r) == 0 and safe_int(r.get("_old_fc"), 0) > 0
    )

    # 仅统计本次实测存活的非机房 ProxyIP 网络延迟（排除缓冲期节点的旧延迟）
    alive_delays = [
        int(r.get("delay_ms", 0))
        for r in survivors
        if _get_fc(r) == 0 and safe_int(r.get("delay_ms"), 0) > 0
    ]
    avg_delay = int(sum(alive_delays) / len(alive_delays)) if alive_delays else 0

    elapsed = time.time() - t_start
    log.info(
        "ProxyIP 穿透质检流程执行完毕，总耗时 %.2f 秒 (✅ 存活: %d | 均延: %dms | ⚠️ 缓冲: %d [新增: %d, 取消恢复: %d] | 🏢 归入扫描池: %d)",
        elapsed, pass_count, avg_delay, (survivors_len - pass_count), proxyip_buf_new, proxyip_buf_rec, len(demoted_dc_rows),
    )

    # 导出逐节点诊断结果 (仅在指定参数时生成，无论是否 dry_run)
    if getattr(args, "diag_output", ""):
        diag_data = {
            "timestamp": int(time.time()),
            "concurrency": args.concurrency,
            "timeout": args.timeout,
            "http_timeout": args.http_timeout,
            "proxyip": {
                canonical_key(r.get("ip", ""), r.get("port", 0)): {
                    "reason": r.get("_reason", "unknown"),
                    "alive": _get_fc(r) == 0,
                    "latency": safe_int(r.get("delay_ms"), 0),
                    "colo": r.get("colo", ""),
                    "net_type": r.get("net_type", ""),
                }
                for r in rows
                if r.get("ip") and safe_int(r.get("port"), 0) > 0
            },
        }
        try:
            with open(args.diag_output, "w", encoding="utf-8") as f:
                json.dump(diag_data, f, ensure_ascii=False, indent=2)
            log.info("已成功导出 ProxyIP 逐节点诊断结果至 %s", args.diag_output)
        except Exception as e:
            log.warning("导出 ProxyIP 诊断结果失败: %s", e)

    # 诊断演练模式：跳过写入、墓地与通知
    if getattr(args, "dry_run", False):
        log.info("[ProxyIP (Dry-Run)] 演练诊断模式：仅统计探测原因，跳过磁盘文件覆写与墓地登记")
        return

    # 保存优先于墓地登记的时序
    save_proxyip(
        survivors,
        csv_path=PROXYIP_CSV,
        txt_path=PROXYIP_TXT,
        dir_path=PROXYIP_DIR,
        json_path=PROXYIP_JSON,
    )

    if demoted_dc_rows:
        merge_demoted_into_scan_ips(
            demoted_dc_rows,
            scan_csv_path=SCAN_CSV,
            scan_txt_path=SCAN_TXT,
            scan_dir_path=SCAN_DIR,
            ip_cache_path=_ip_cache_path(),
        )

    if eliminated > 0:
        log.info("[ProxyIP 淘汰] 剔除 %d 条连续失败 >= %d 次的死节点", eliminated, args.max_fails)
        dead_nodes = [r for r in rows if _get_fc(r) >= args.max_fails]
        dead_keys = [
            canonical_key(r.get("ip", ""), r.get("port", 0))
            for r in dead_nodes
            if r.get("ip") and safe_int(r.get("port"), 0) > 0
        ]
        newly_tombstoned = record_tombstone(dead_keys)
        log.info("[ProxyIP 墓地] 已登记 %d 个淘汰死节点至墓地冷却库 (新增: %d 个, 隔离期 7 天)", len(dead_keys), newly_tombstoned)
    else:
        log.info("[ProxyIP 淘汰] 本次无节点达到连续失败 %d 次的淘汰阈值", args.max_fails)

    # 若存在 tg_fetch 暂存的抓取统计，将 ProxyIP 质检结果并入其中，由后续统一卡片推送
    fetch_stats_file = os.path.join(DATA_DIR, ".fetch_stats.json")
    has_fetch_stats = os.path.isfile(fetch_stats_file)
    stats_updated = False
    if has_fetch_stats:
        try:
            with open(fetch_stats_file, "r", encoding="utf-8") as f:
                stats = json.load(f)
            stats["proxyip_verified"] = True
            stats["proxyip_total"] = total
            stats["proxyip_pass"] = pass_count
            stats["proxyip_fail"] = fail_count
            stats["proxyip_fail_1"] = proxyip_f1
            stats["proxyip_fail_2"] = proxyip_f2
            stats["proxyip_buf_new"] = proxyip_buf_new
            stats["proxyip_buf_rec"] = proxyip_buf_rec
            stats["proxyip_eliminated"] = eliminated
            stats["proxyip_survivors"] = survivors_len
            stats["proxyip_elapsed"] = elapsed
            stats["proxyip_max_fails"] = args.max_fails
            stats["proxyip_avg_delay_ms"] = avg_delay
            atomic_write_json(fetch_stats_file, stats)
            stats_updated = True
            log.info("已将 ProxyIP 质检统计写入 %s (并入统一卡片)", fetch_stats_file)
        except Exception as e:
            log.warning("写入 %s 失败: %s", fetch_stats_file, e)

    # 仅在非流水线或写入统计失败时，由独立卡片兜底推送
    if not args.no_notify and not stats_updated and not getattr(args, "dry_run", False):
        send_proxyip_notification(
            total=total,
            pass_count=pass_count,
            fail_count=fail_count,
            eliminated=eliminated,
            survivors=survivors_len,
            concurrency=args.concurrency,
            max_fails=args.max_fails,
            elapsed=elapsed,
            fail_1=proxyip_f1,
            fail_2=proxyip_f2,
            buf_new=proxyip_buf_new,
            buf_rec=proxyip_buf_rec,
            avg_delay=avg_delay,
        )
    else:
        log.info("已并入流水线、指定了 --no-notify 或处于 --dry-run，跳过独立卡片推送")


def main():
    parser = argparse.ArgumentParser(description="Cloudflare 反代 ProxyIP 穿透质检与淘汰引擎")
    parser.add_argument("--concurrency", type=int, default=CONCURRENCY, help=f"并发探测协程数 (默认 {CONCURRENCY})")
    parser.add_argument("--max-fails", type=int, default=MAX_FAILS, help=f"连续失败淘汰阈值 (默认 {MAX_FAILS})")
    parser.add_argument("--timeout", type=float, default=TIMEOUT, help=f"单节点连接与 TLS 握手超时秒数 (默认 {TIMEOUT})")
    parser.add_argument("--http-timeout", type=float, default=HTTP_TIMEOUT, help=f"单节点 HTTP 校验超时秒数 (默认 {HTTP_TIMEOUT})")
    parser.add_argument("--check-endpoint", type=str, default=CHECK_ENDPOINT, help="Check ProxyIP 外部检测端点 URL (默认读取环境变量 CHECK_PROXYIP_URL，留空使用本地直接探测)")
    parser.add_argument("--check-token", type=str, default=CHECK_TOKEN, help="Check ProxyIP 外部检测端点鉴权 Token (Bearer，默认读取 CHECK_PROXYIP_TOKEN / AUTH_TOKEN)")
    parser.add_argument("--check-concurrency", type=int, default=CHECK_CONCURRENCY, help=f"外部检测端点并发线程数 (默认 {CHECK_CONCURRENCY})")
    parser.add_argument("--no-notify", action="store_true", help="静默模式，不单独发送 Telegram 质检通知（供流水线协同使用）")
    parser.add_argument("--dry-run", action="store_true", help="演练诊断模式，仅探测统计原因，不覆写数据文件也不登记墓地")
    parser.add_argument("--diag-output", type=str, default="", help="诊断结果输出 JSON 路径，记录每个节点的探测原因明细")
    args = parser.parse_args()

    asyncio.run(async_main(args))


if __name__ == "__main__":
    main()
