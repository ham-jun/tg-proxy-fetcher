#!/usr/bin/env python3
"""
多协议通用代理连通性质检与淘汰引擎 (proxies_verify.py)

针对 proxies.txt（涵盖 SOCKS5, HTTP, HTTPS, TURN, SSTP 协议代理）进行应用层真实穿透校验：
  1. SOCKS5: RFC 1928 / RFC 1929 全链路状态机 (无密码/有密码) -> CONNECT speed.cloudflare.com:443 -> CF_SSL_CTX 证书校验 -> HTTPS GET /cdn-cgi/trace 校验 200、colo、h= 与公网 egress_ip
  2. HTTP (明文): RFC 7230 正向代理绝对路径穿透 (单 RTT 直通 speed.cloudflare.com:80，强制校验 200 + colo 机房码，单次判死杜绝二次回退叠加)
  3. HTTPS (加密): TLS 握手 (支持老旧版本与 SECLEVEL=0) -> RFC 7230 绝对 URI GET 深度穿透校验 colo (回退至 CONNECT 443 隧道)
  4. TURN: STUN Binding Request over TCP (RFC 5389)，校验 20 字节头部 Magic Cookie (0x2112A442) 及 Transaction ID
  5. SSTP: MS-SSTP 标准双工信道 (TLS 握手 + SSTP_DUPLEX_POST)，校验 200 OK 确认服务就绪

淘汰与状态聚合机制：
  - 极致纯净模式 (--strict 或 --max-fails 1): 仅保留 100% 测试通过的存活节点，一次失败即彻底剔除
  - 缓冲容错模式 (--max-fails 3，默认): 允许节点偶发失败 1~2 次作为缓冲，连续失败达到阈值时物理淘汰
  - 存活节点: fail_count 立即重置为 0，回填实时 delay_ms 与 colo 机房码
  - 排序落盘: 存活优先 (fail_count 升序)，低延迟优先 (delay_ms 升序)
  - 结果聚合: 支持将质检结果回写至 .fetch_stats.json，由流水线终点 cf_verify 聚合发送四维合一总览卡片
"""

from __future__ import annotations

import argparse
import asyncio
import atexit
import base64
from collections import defaultdict
import concurrent.futures
import csv
import functools
import http.client
import ipaddress
import json
import logging
import os
import random
import re
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timezone, timedelta

from providers import (
    load_dotenv,
    safe_int,
    send_tg_message,
    get_keyed_lock,
    TG_BOT_TOKEN,
    TG_CHAT_ID,
    record_tombstone,
    load_tombstone,
    is_tombstoned,
    canonical_key,
    format_proxies_txt,
    save_proxies_by_protocol,
    save_proxies_csv,
    format_buffer_badge,
    read_full_response,
    safe_close_writer,
    PROXY_CSV_FIELDS,
    LEGACY_DEFAULT_FIRST_SEEN,
    resolve_asn_batch_online_async,
    select_quality_proxies_from_rows,
    load_ip_cache,
    is_cloudflare_asn_or_isp,
    is_cloudflare_ip,
    is_cloudflare_node,
    rescue_mislabeled_cloudflare_rows,
    save_ip_cache,
    prune_ip_cache,
    classify_asn,
    _extract_asn_code,
    format_asn_isp,
    ASN_TO_PROVIDER,
    ASN_DATABASE_ASN_TO_ISP,
    is_valid_public_ip,
    resolve_domain_to_ip,
    atomic_write_text,
    atomic_write_json,
    auto_enrich_and_save_asns,
    is_asn_recorded,
    is_channel_or_user_source,
    get_country_code,
)

# 确保本地 .env 加载
load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("proxies-verify")

# Windows 异步事件循环策略与 UTF-8 输出
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

DATA_DIR = "data"
PROXIES_TXT = os.path.join(DATA_DIR, "proxies.txt")
PROXIES_CSV = os.path.join(DATA_DIR, "proxies.csv")
PROXIES_DIR = os.path.join(DATA_DIR, "proxies")


def _ip_cache_path() -> str:
    """动态解析当前 DATA_DIR 下的持久化 IP 缓存路径（便于测试隔离 DATA_DIR）"""
    return os.path.join(DATA_DIR, "ip_cache.json")

PROBE_HOST = "speed.cloudflare.com"
PROBE_PATH = "/cdn-cgi/trace"
PROBE_PORT = 80
PROBE_TLS_PORT = 443

TIMEOUT = 3.0
SOCKS5_CONNECT_TIMEOUT = 5.0
HTTP_TIMEOUT = 2.5
HTTP_PROBE_TIMEOUT = 2.5
HTTP_MAX_LATENCY_MS = 3500
SSTP_TIMEOUT = 8.0
SSTP_READ_TIMEOUT = 4.0
CONCURRENCY = 300
MAX_FAILS = 3
HTTP_MAX_FAILS = 1

# 致命硬故障状态集：对端端口关闭 (Connection Refused)、协议错配或鉴权永久失败
# 遇此错误直接判死淘汰（fail_count 达到淘汰阈值并登记至墓地冷却库），不进入缓冲期
FATAL_FAIL_STATUSES = {
    "conn_err",               # 端口明确关闭 (ConnectionRefusedError)
    "bad_handshake",          # 协议头不匹配 (非目标代理协议)
    "no_acceptable_auth",     # 认证方式协商失败 (0xFF)
    "auth_required_missing",  # 代理需要账密认证但未提供
    "auth_fail",              # 代理账密认证错误
    "unsupported_method",     # 不支持的认证方式
    "connect_fail",           # 代理端明确拒绝中继 (CONNECT 响应 REP != 0)
    "http_connect_fail",      # HTTP 代理端明确拒绝 CONNECT 隧道 (400/403/405/502 等)
    "tls_err",                # TLS 握手异常 (非 SSL/TLS 服务或伪造 CA MITM 证书)
    "stun_fail",              # STUN/TURN Magic Cookie 校验失败 (非 STUN 服务)
    "stun_not_turn",          # 响应非 TURN Allocate 报文 (纯 STUN 服务，无中继能力)
    "http_connect_no_colo",   # HTTPS 代理 CONNECT 隧道建立后无法读取有效 trace/colo 报文 (假 200 代理)
    "fake_trace",             # 伪造 /cdn-cgi/trace 蜜罐响应 (非公网 egress_ip 如 127.0.0.1 或伪造 h= 域名)
    "sstp_fail",              # SSTP 隧道请求返回非 200 (非 SSTP 服务)
    "unknown_proto",          # 未知协议
}

CSV_FIELDS = PROXY_CSV_FIELDS

# 复用全局宽容 SSL 证书上下文，避免高并发下每次探测重复加载系统 CA 证书与解析 cipher 导致事件循环冻结
INSECURE_SSL_CTX = ssl.create_default_context()
INSECURE_SSL_CTX.check_hostname = False
INSECURE_SSL_CTX.verify_mode = ssl.CERT_NONE
try:
    INSECURE_SSL_CTX.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
except Exception:
    pass
try:
    INSECURE_SSL_CTX.set_ciphers("DEFAULT:@SECLEVEL=0")
except Exception:
    pass

# 用于与 Cloudflare 边缘服务器建立内层端到端 TLS 隧道的正规现代 SSL 上下文 (避免 SECLEVEL=0 触发 TLSV1_ALERT_INTERNAL_ERROR)
CF_SSL_CTX = ssl.create_default_context()

# 预编译高频响应解析正则，避免协程密集调用中的重复正则解析与查表开销
RE_COLO = re.compile(r"\bcolo=([A-Za-z0-9]+)\b")
RE_LOC = re.compile(r"\bloc=([A-Za-z]{2})\b")
RE_IP = re.compile(r"\bip=([0-9a-fA-F.:]+)\b")
RE_TRACE_HOST = re.compile(r"(?m)^h=([^\r\n]+)\r?$")
RE_HTTP_200 = re.compile(r"\b200\b")
RE_HTTP_407 = re.compile(r"\b407\b")

CF_CHECK_ENDPOINT = os.getenv("CF_CHECK_ENDPOINT", "").strip()
CF_CHECK_TOKEN = (
    os.getenv("CF_CHECK_TOKEN", "").strip()
    or os.getenv("AUTH_TOKEN", "").strip()
)
CF_CONCURRENCY = safe_int(os.getenv("CF_CONCURRENCY"), 32)
DNS_CONCURRENCY = safe_int(os.getenv("DNS_CONCURRENCY"), 32)
_CF_CHECK_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None
_DNS_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None
_CF_TLS_LOCAL = threading.local()
_CF_KEEPALIVE_LOCK = threading.Lock()
_CF_KEEPALIVE_CONNS: set[http.client.HTTPConnection] = set()
_CF_PROXY_ENV_KEYS = ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "PROXY")
_CF_KEEPALIVE_RETRY_EXCS = (
    http.client.RemoteDisconnected,
    http.client.CannotSendRequest,
    http.client.ResponseNotReady,
    ConnectionResetError,
    BrokenPipeError,
    ssl.SSLEOFError,
)


def get_cf_check_executor(max_workers: int | None = None) -> concurrent.futures.ThreadPoolExecutor:
    """获取或惰性初始化 Cloudflare Worker SSTP 质检专用高并发线程池"""
    global _CF_CHECK_EXECUTOR
    if _CF_CHECK_EXECUTOR is None:
        workers = max_workers if max_workers is not None else CF_CONCURRENCY
        _CF_CHECK_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, workers),
            thread_name_prefix="cf_worker",
        )
    return _CF_CHECK_EXECUTOR


def get_dns_executor(max_workers: int | None = None) -> concurrent.futures.ThreadPoolExecutor:
    """获取或惰性初始化域名 DNS/DoH 解析专用高并发线程池（隔离默认小线程池拥堵）"""
    global _DNS_EXECUTOR
    if _DNS_EXECUTOR is None:
        workers = max_workers if max_workers is not None else DNS_CONCURRENCY
        _DNS_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(4, workers),
            thread_name_prefix="dns_resolve",
        )
    return _DNS_EXECUTOR


def close_cf_keepalive_conns() -> None:
    """安全关闭并清理所有线程本地保留的 Worker HTTP keep-alive 连接。"""
    with _CF_KEEPALIVE_LOCK:
        conns = list(_CF_KEEPALIVE_CONNS)
        _CF_KEEPALIVE_CONNS.clear()
    for conn in conns:
        try:
            conn.close()
        except Exception:
            pass


def shutdown_dns_executor(wait: bool = False, cancel_futures: bool = True) -> None:
    """关闭域名解析专用线程池并释放线程资源（幂等）"""
    global _DNS_EXECUTOR
    if _DNS_EXECUTOR is not None:
        try:
            _DNS_EXECUTOR.shutdown(wait=wait, cancel_futures=cancel_futures)
        except TypeError:
            _DNS_EXECUTOR.shutdown(wait=wait)
        _DNS_EXECUTOR = None


def shutdown_cf_check_executor(wait: bool = False, cancel_futures: bool = True) -> None:
    """
    关闭 Cloudflare Worker 质检线程池，释放线程资源。

    【幂等设计与先后互斥说明】：
    1. 正常执行退出时，main() 的 finally 块率先触发，传入 wait=True 优雅等待未决任务收尾，
       并将全局 _CF_CHECK_EXECUTOR 置为 None；
    2. 进程最终终止时触发 atexit 回调，后触发者检测到已为 None 则直接跳过，保证绝不重复关闭；
    3. 若遇异常崩溃或 SIGINT 中断，finally 未能执行，则由 atexit 传入 wait=False 兜底强制丢弃未决任务，
       确保 CI 环境不会因卡在远程 HTTP 超时而导致进程退出挂起。
    """
    global _CF_CHECK_EXECUTOR
    if _CF_CHECK_EXECUTOR is not None:
        try:
            _CF_CHECK_EXECUTOR.shutdown(wait=wait, cancel_futures=cancel_futures)
        except TypeError:
            _CF_CHECK_EXECUTOR.shutdown(wait=wait)
        _CF_CHECK_EXECUTOR = None
    close_cf_keepalive_conns()


# 注册退出回调，异常或中断时非阻塞强行释放（后触发者检测到 None 则跳过）
atexit.register(shutdown_cf_check_executor, wait=False, cancel_futures=True)
atexit.register(shutdown_dns_executor, wait=False, cancel_futures=True)


def normalize_endpoint(endpoint: str | None) -> str:
    """规整端点 URL，支持协议前缀补全，支持留空或 off/none 显式禁用"""
    if not endpoint:
        return ""
    ep = endpoint.strip()
    if not ep or ep.lower() in ("off", "none", "false", "0", "disabled"):
        return ""
    if not ep.startswith(("http://", "https://")):
        ep = "https://" + ep
    return ep.rstrip("/")


_CF_OPENER: urllib.request.OpenerDirector | None = None


def get_cf_opener() -> urllib.request.OpenerDirector:
    """获取或初始化 Cloudflare Worker 专用 HTTP 请求 Opener (自动继承环境/系统代理)"""
    global _CF_OPENER
    if _CF_OPENER is None:
        sys_p = (
            os.getenv("HTTPS_PROXY")
            or os.getenv("https_proxy")
            or os.getenv("ALL_PROXY")
            or os.getenv("all_proxy")
            or os.getenv("PROXY")
            or ""
        ).strip()
        handlers: list[urllib.request.BaseHandler] = []
        if sys_p:
            handlers.append(urllib.request.ProxyHandler({"http": sys_p, "https": sys_p}))
        _CF_OPENER = urllib.request.build_opener(*handlers)
    return _CF_OPENER


_DEFAULT_GET_CF_OPENER = get_cf_opener


def build_proxy_url_for_cf(proto: str, host: str, port: int, user: str | None = None, pwd: str | None = None) -> str:
    """构建用于 Cloudflare Worker 代理检测的完整 URL (包含可选认证信息与 IPv6 括弧)"""
    auth_part = ""
    if user and pwd:
        auth_part = f"{urllib.parse.quote(str(user), safe='')}:{urllib.parse.quote(str(pwd), safe='')}@"
    h = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    return f"{proto}://{auth_part}{h}:{port}"


def build_sstp_url(host: str, port: int, user: str | None = None, pwd: str | None = None) -> str:
    """构建标准 SSTP 代理 URL (VPNGate 默认缺省账密为 vpn / vpn)"""
    return build_proxy_url_for_cf("sstp", host, port, user or "vpn", pwd or "vpn")


def check_cf_worker_health(endpoint: str, timeout: float = 6.0, token: str = "") -> bool:
    """
    质检开始前，对 Cloudflare Worker 外部检测端点进行全局健康探针校验。
    优先探测零外部子请求开销的 /ip.json（回退至 /locations 与 / 根路径，支持 Token 鉴权），
    确认 Worker 端点在线可用、域名正确且未欠费或被封禁（注：验证 Worker 自身存活，不代表上游 iplocate.io 连通性）。
    若探测失败，则安全熔断并全局降级为本地轻量握手探测，避免单节点频繁失败或卡顿。
    """
    clean_ep = normalize_endpoint(endpoint)
    if not clean_ep:
        return False
    auth_token = token.strip() if token else CF_CHECK_TOKEN
    probe_urls = [f"{clean_ep}/check", f"{clean_ep}/ip.json", f"{clean_ep}/locations", f"{clean_ep}/"]
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    }
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"
    opener = get_cf_opener()
    for target in probe_urls:
        try:
            req = urllib.request.Request(target, headers=headers)
            with opener.open(req, timeout=timeout) as resp:
                if resp.status in (200, 204):
                    return True
        except urllib.error.HTTPError as he:
            # 端点返回 400（如 /check 缺少参数）说明服务在线且鉴权通过
            if he.code in (200, 204, 400):
                return True
            log.debug("Cloudflare Worker 端点健康探针 [%s] HTTP 异常: %s", target, he.code)
        except Exception as e:
            log.debug("Cloudflare Worker 端点健康探针 [%s] 异常: %s", target, e)
    return False


def _parse_cf_http_response(
    status_code: int,
    reason: str,
    body_bytes: bytes,
    proxy_url: str,
    rpc_ms: int,
) -> dict:
    """统一解析 Cloudflare Worker /check 的 2xx/4xx/5xx HTTP 响应体，识别边缘 Error 码并附加单次 RPC 耗时。"""
    body = body_bytes.decode("utf-8", errors="ignore") if body_bytes else ""
    if 200 <= status_code < 300:
        try:
            data = json.loads(body)
        except Exception as e:
            log.debug("Cloudflare Worker 代理质检未决异常 [%s]: %s", proxy_url, e)
            return {"success": False, "error": str(e), "network_error": True, "_rpc_ms": rpc_ms}
        if isinstance(data, dict):
            err_str = str(data.get("error") or "")
            if not data.get("success") and err_str.startswith("Target /api/lookup"):
                data["network_error"] = True
            data["_rpc_ms"] = rpc_ms
            return data
        return {"success": False, "error": "invalid_worker_json", "network_error": True, "_rpc_ms": rpc_ms}

    try:
        data = json.loads(body)
        if isinstance(data, dict):
            data["http_code"] = status_code
            data["network_error"] = True
            data["_rpc_ms"] = rpc_ms
            return data
    except Exception:
        pass
    cf_err = ""
    if body:
        cf_match = re.search(r"\bError\s+(1015|1027|1101|1102|52\d)\b", body, re.IGNORECASE)
        if cf_match:
            cf_err = cf_match.group(1)
    err_msg = f"HTTP {status_code}: {reason}" + (f" (CF Error {cf_err})" if cf_err else "")
    log.debug("Cloudflare Worker 代理质检 HTTP 异常 [%s]: %s", proxy_url, err_msg)
    res = {"success": False, "error": err_msg, "http_code": status_code, "network_error": True, "_rpc_ms": rpc_ms}
    if cf_err:
        res["cf_error"] = cf_err
    return res


def _discard_cf_conn(
    conns: dict[tuple[str, str], http.client.HTTPConnection],
    conn_key: tuple[str, str],
    conn: http.client.HTTPConnection | None,
) -> None:
    conns.pop(conn_key, None)
    if conn is not None:
        with _CF_KEEPALIVE_LOCK:
            _CF_KEEPALIVE_CONNS.discard(conn)
        try:
            conn.close()
        except Exception:
            pass


def _cf_http_get_keepalive(
    endpoint: str,
    proxy_url: str,
    headers: dict[str, str],
    timeout: float,
) -> tuple[int, str, bytes]:
    """在当前 Worker 线程上复用 HTTP/1.1 Keep-Alive TLS 连接，消除重复 TCP+TLS 握手开销。"""
    parsed = urllib.parse.urlparse(endpoint)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc
    base_path = parsed.path.rstrip("/")
    req_path = f"{base_path}/check?proxy={urllib.parse.quote(proxy_url)}"
    conn_key = (scheme, netloc)

    conns = getattr(_CF_TLS_LOCAL, "conns", None)
    if conns is None:
        conns = {}
        _CF_TLS_LOCAL.conns = conns

    req_headers = dict(headers)
    req_headers.setdefault("Connection", "keep-alive")
    conn = conns.get(conn_key)

    for attempt in range(2):
        reused = conn is not None
        if conn is None:
            if scheme == "https":
                conn = http.client.HTTPSConnection(netloc, timeout=timeout, context=CF_SSL_CTX)
            else:
                conn = http.client.HTTPConnection(netloc, timeout=timeout)
            conns[conn_key] = conn
            with _CF_KEEPALIVE_LOCK:
                _CF_KEEPALIVE_CONNS.add(conn)
        else:
            conn.timeout = timeout
            if getattr(conn, "sock", None) is not None:
                try:
                    conn.sock.settimeout(timeout)
                except Exception:
                    pass

        try:
            conn.request("GET", req_path, headers=req_headers)
            resp = conn.getresponse()
            body = resp.read()
            status = resp.status
            reason = resp.reason or ""
            if getattr(resp, "will_close", False):
                _discard_cf_conn(conns, conn_key, conn)
            return status, reason, body
        except Exception as exc:
            _discard_cf_conn(conns, conn_key, conn)
            conn = None
            if attempt == 0 and reused and isinstance(exc, _CF_KEEPALIVE_RETRY_EXCS):
                continue
            raise

    raise RuntimeError("unreachable keepalive retry exhaustion")


def _sync_cf_check(endpoint: str, proxy_url: str, timeout: float = 18.0, token: str = "") -> dict:
    """
    同步调用 Cloudflare Worker 代理检测接口。
    Worker 内部超时通常为 12s，将 Python 端超时放宽至 18s 以便完整接收 Worker 的超时返回。
    直连模式下优先复用线程本地 HTTP/1.1 Keep-Alive 连接消除冷握手；配置系统代理或测试注入 Opener 时自动回退 urllib。
    """
    auth_token = token.strip() if token else CF_CHECK_TOKEN
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    }
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    use_keepalive = (
        get_cf_opener is _DEFAULT_GET_CF_OPENER
        and not any((os.getenv(k) or "").strip() for k in _CF_PROXY_ENV_KEYS)
    )
    t_rpc0 = time.monotonic()
    try:
        if use_keepalive:
            status_code, reason, body_bytes = _cf_http_get_keepalive(endpoint, proxy_url, headers, timeout)
            rpc_ms = max(1, int((time.monotonic() - t_rpc0) * 1000))
            return _parse_cf_http_response(status_code, reason, body_bytes, proxy_url, rpc_ms)

        target_url = f"{endpoint}/check?proxy={urllib.parse.quote(proxy_url)}"
        req = urllib.request.Request(target_url, headers=headers)
        opener = get_cf_opener()
        with opener.open(req, timeout=timeout) as resp:
            body_bytes = resp.read()
            status_code = getattr(resp, "status", 200)
            reason = getattr(resp, "reason", "OK")
        rpc_ms = max(1, int((time.monotonic() - t_rpc0) * 1000))
        return _parse_cf_http_response(status_code, reason, body_bytes, proxy_url, rpc_ms)
    except urllib.error.HTTPError as he:
        # Worker 在抛出 400/429/500/524 时属于端点自身或边缘异常，标记 network_error 避免归罪代理节点
        rpc_ms = max(1, int((time.monotonic() - t_rpc0) * 1000))
        try:
            body_bytes = he.read()
        except Exception:
            body_bytes = b""
        return _parse_cf_http_response(he.code, str(he.reason or ""), body_bytes, proxy_url, rpc_ms)
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as ne:
        rpc_ms = max(1, int((time.monotonic() - t_rpc0) * 1000))
        log.debug("Cloudflare Worker 代理网络超时/故障 [%s]: %s", proxy_url, ne)
        return {"success": False, "error": f"network_error: {ne}", "network_error": True, "_rpc_ms": rpc_ms}
    except Exception as e:
        rpc_ms = max(1, int((time.monotonic() - t_rpc0) * 1000))
        log.debug("Cloudflare Worker 代理质检未决异常 [%s]: %s", proxy_url, e)
        return {"success": False, "error": str(e), "network_error": True, "_rpc_ms": rpc_ms}


def _classify_cf_worker_error(cf_res: dict) -> str:
    """对 Cloudflare Worker 探测异常做结构化归因标签，便于区分边缘限流/1102/目标接口与代理自身超时。"""
    if cf_res.get("success"):
        return "ok"
    http_code = cf_res.get("http_code")
    cf_err = str(cf_res.get("cf_error") or "").strip()
    if http_code:
        return f"http_{http_code}_cf_{cf_err}" if cf_err else f"http_{http_code}"
    err_str = str(cf_res.get("error") or "")
    err_lower = err_str.lower()
    if err_str.startswith("Target /api/lookup"):
        return "iplocate_err"
    if err_str.startswith("network_error:"):
        return "client_timeout" if "timed out" in err_lower else "client_net_err"
    if cf_res.get("network_error"):
        return "client_net_err"
    if "timed out" in err_lower:
        return "worker_proxy_timeout"
    return "worker_proxy_fail"


def _attach_worker_diag(
    row: dict,
    proto_key: str,
    cf_res: dict,
    wall_ms: int,
    *,
    rpc_ms: int | None = None,
    fallback_used: bool = False,
    fallback_alive: bool = False,
) -> None:
    """在单行记录上暂存 Worker 通道诊断信息（汇总打印后由主流程弹出，绝不落盘）。"""
    worker_ms = safe_int(cf_res.get("responseTime") or cf_res.get("latency_ms") or cf_res.get("time"), 0)
    eff_rpc_ms = rpc_ms if (rpc_ms is not None and rpc_ms > 0) else wall_ms
    queue_ms = max(0, wall_ms - eff_rpc_ms)
    row["_worker_diag"] = {
        "proto": proto_key,
        "wall_ms": wall_ms,
        "rpc_ms": eff_rpc_ms,
        "queue_ms": queue_ms,
        "worker_ms": worker_ms,
        "worker_ok": bool(cf_res.get("success")),
        "network_error": bool(cf_res.get("network_error")),
        "err_tag": _classify_cf_worker_error(cf_res),
        "fallback_used": fallback_used,
        "fallback_alive": fallback_alive,
    }


def _format_latency_stats(values: list[int]) -> str:
    """将耗时样本列表格式化为 avg/p50/p90/max 观测字符串。"""
    if not values:
        return "n=0"
    ordered = sorted(values)
    n = len(ordered)
    avg = int(sum(ordered) / n)
    p50 = ordered[n // 2]
    p90 = ordered[min(n - 1, int(n * 0.9))]
    return f"n={n}: avg={avg}ms p50={p50}ms p90={p90}ms max={ordered[-1]}ms"


def _log_and_clear_worker_diagnostics(
    results: list[dict],
    cf_concurrency: int,
    local_done_cnt: int,
    local_wall_s: float,
    worker_done_cnt: int,
    worker_wall_s: float,
) -> None:
    """汇总并输出本地直连与 Worker 通道的独立耗时、异常分类及静默回退观测指标，并清理临时字段。"""
    diags = []
    for r in results:
        d = r.pop("_worker_diag", None)
        if d:
            diags.append(d)

    if not diags and worker_done_cnt == 0:
        return

    log.info(
        "[通道耗时统计] 本地直连: %d 条完成于 %.1fs | Worker 通道: %d 条完成于 %.1fs (专用并发: %d)",
        local_done_cnt,
        local_wall_s,
        worker_done_cnt,
        worker_wall_s,
        cf_concurrency,
    )

    if not diags:
        return

    total_calls = len(diags)
    ok_cnt = sum(1 for d in diags if d["worker_ok"])
    proxy_fail_cnt = sum(1 for d in diags if not d["worker_ok"] and not d["network_error"])
    net_err_cnt = sum(1 for d in diags if not d["worker_ok"] and d["network_error"])
    fb_cnt = sum(1 for d in diags if d["fallback_used"])
    fb_alive_cnt = sum(1 for d in diags if d["fallback_used"] and d["fallback_alive"])
    fb_net_alive_cnt = sum(
        1 for d in diags if d["fallback_used"] and d["fallback_alive"] and d["network_error"]
    )

    err_counts: dict[str, int] = defaultdict(int)
    for d in diags:
        if not d["worker_ok"]:
            err_counts[d["err_tag"]] += 1
    err_summary = ", ".join(
        f"{k}={v}" for k, v in sorted(err_counts.items(), key=lambda x: (-x[1], x[0]))
    ) or "无"

    log.info(
        "[Worker 通道观测] 调用 %d 条 | Worker 通过 %d | 代理失败 %d | 边缘/网络异常 %d | 本地回退 %d 条 (回退存活 %d 条 [network_error触发 %d]) | 失败归因: %s",
        total_calls,
        ok_cnt,
        proxy_fail_cnt,
        net_err_cnt,
        fb_cnt,
        fb_alive_cnt,
        fb_net_alive_cnt,
        err_summary,
    )

    proto_parts = []
    for key in ("sstp",):
        sub = [d for d in diags if d["proto"] == key]
        if not sub:
            continue
        rpcs = [safe_int(d.get("rpc_ms"), 0) or d["wall_ms"] for d in sub]
        parts = [f"rpc({_format_latency_stats(rpcs)})"]
        workers = [safe_int(d.get("worker_ms"), 0) for d in sub if safe_int(d.get("worker_ms"), 0) > 0]
        if workers:
            parts.append(f"worker({_format_latency_stats(workers)})")
        queues = [safe_int(d.get("queue_ms"), 0) for d in sub if safe_int(d.get("queue_ms"), 0) > 0]
        if queues:
            parts.append(f"queue(avg={int(sum(queues) / len(queues))}ms, max={max(queues)}ms)")
        proto_parts.append(f"{key}[{'; '.join(parts)}]")
    if proto_parts:
        log.info("[Worker 耗时分布] %s", " | ".join(proto_parts))


async def check_proxy_exit_cf_worker(
    endpoint: str,
    proxy_url: str,
    timeout: float = 18.0,
    executor: concurrent.futures.ThreadPoolExecutor | None = None,
    token: str = "",
) -> dict:
    """
    异步调用 Cloudflare Worker 端点针对指定代理执行直连全链路穿透鉴真与出口 IP/ASN 探测。
    使用独立的高并发 ThreadPoolExecutor 分派同步 HTTP 探测，打破默认 6 线程瓶颈。
    返回标准 dict 结构（始终保证含 success 字段，绝不返回 None）。
    """
    clean_ep = normalize_endpoint(endpoint)
    if not clean_ep:
        return {"success": False, "error": "endpoint_empty"}
    exec_pool = executor or get_cf_check_executor()
    loop = asyncio.get_running_loop()
    auth_token = token.strip() if token else CF_CHECK_TOKEN
    return await loop.run_in_executor(exec_pool, _sync_cf_check, clean_ep, proxy_url, timeout, auth_token)


async def check_sstp_exit_cf_worker(
    endpoint: str,
    host: str,
    port: int,
    user: str | None = None,
    pwd: str | None = None,
    timeout: float = 18.0,
    executor: concurrent.futures.ThreadPoolExecutor | None = None,
    token: str = "",
) -> dict:
    """向后兼容 SSTP 质检专用封装"""
    proxy_url = build_sstp_url(host, port, user, pwd)
    return await check_proxy_exit_cf_worker(endpoint, proxy_url, timeout=timeout, executor=executor, token=token)


def extract_worker_country_code(exit_info: dict) -> str:
    """
    从 Worker 返回的 exit_info 结构中严谨提取符合 ISO 3166-1 alpha-2 标准的两位大写国家代码。
    严格仅返回收录于 ISO_3166_COUNTRY_CODES 的合法国家代码（如 'US', 'GB', 'HK'）。
    对非标准代码（如 'UK'）自动归一为 'GB'；对无效代码（如 'ZZ'）或未知字符串安全返回空字符串，
    杜绝向 proxies.csv / 数据库写入脏数据，未识别项统一留待二阶段按 IP 查询离线权威库。
    """
    if not isinstance(exit_info, dict):
        return ""

    loc_obj = exit_info.get("location") if isinstance(exit_info.get("location"), dict) else {}
    asn_obj = exit_info.get("asn") if isinstance(exit_info.get("asn"), dict) else {}

    # 1. 优先提取明确的代码候选字段并通过 get_country_code 严格校验合法性
    code_candidates = [
        exit_info.get("country_code"),
        exit_info.get("countryCode"),
        loc_obj.get("country_code"),
        loc_obj.get("countryCode"),
        asn_obj.get("country"),
    ]
    for cand in code_candidates:
        if isinstance(cand, str) and cand.strip():
            code = get_country_code(cand.strip())
            if code:
                return code

    # 2. 次选包含国名全称的候选字段（中/英文国名）
    name_candidates = [
        exit_info.get("country"),
        loc_obj.get("country"),
    ]
    for name_cand in name_candidates:
        if isinstance(name_cand, str) and name_cand.strip():
            code = get_country_code(name_cand.strip())
            if code:
                return code

    return ""


# ---------- 协议探测实现 ----------

@functools.lru_cache(maxsize=8192)
def is_ip_literal(host: str) -> bool:
    """快速判断 host 是否为 IP 字面量地址 (IPv4/IPv6)，杜绝向 DoH 发起无意义的 IP 域名反解"""
    if not host or not isinstance(host, str):
        return False
    try:
        ipaddress.ip_address(host.strip())
        return True
    except Exception:
        return False


_DNS_LOCK_POOL_SIZE = 1024
_DNS_LOCK_POOL_MASK = _DNS_LOCK_POOL_SIZE - 1
_DNS_LOCK_POOL: list[asyncio.Lock] | None = None
_DNS_LOCK_POOL_LOOP: asyncio.AbstractEventLoop | None = None


def _get_dns_lock(domain: str) -> asyncio.Lock:
    """返回与域名绑定的独立分段锁池，隔离于 host:port 探测锁池，防止同桶碰撞触发自死锁。"""
    global _DNS_LOCK_POOL, _DNS_LOCK_POOL_LOOP
    try:
        current_loop = asyncio.get_running_loop()
    except RuntimeError:
        current_loop = None

    if _DNS_LOCK_POOL is None or current_loop != _DNS_LOCK_POOL_LOOP:
        _DNS_LOCK_POOL = [asyncio.Lock() for _ in range(_DNS_LOCK_POOL_SIZE)]
        _DNS_LOCK_POOL_LOOP = current_loop

    idx = zlib.crc32(str(domain).encode("utf-8")) & _DNS_LOCK_POOL_MASK
    return _DNS_LOCK_POOL[idx]


async def _async_resolve_domain(host: str) -> str:
    """使用独立高并发 DNS 线程池并按域名分段加锁去重，避免大量 DoH 回退塞满默认 asyncio 线程池。"""
    clean = (host or "").strip()
    if not clean or is_ip_literal(clean):
        return clean
    async with _get_dns_lock(clean.lower()):
        loop = asyncio.get_running_loop()
        resolved = await loop.run_in_executor(get_dns_executor(), resolve_domain_to_ip, clean)
        return resolved or ""


def _classify_socket_error(exc: Exception) -> str:
    """区分真实端口拒绝与瞬时网络/DNS/TLS重置，避免将软抖动误判为 conn_err/tls_err 致命故障"""
    if isinstance(exc, asyncio.TimeoutError):
        return "timeout"
    if isinstance(exc, ssl.SSLEOFError):
        return "conn_reset"
    if isinstance(exc, (ssl.SSLError, ssl.CertificateError)):
        return "tls_err"
    if isinstance(exc, ConnectionRefusedError):
        return "conn_err"
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return "conn_reset"
    if isinstance(exc, socket.gaierror):
        return "dns_err"
    if isinstance(exc, OSError):
        return "net_err"
    return "fail"


async def _run_worker_local_fallback(
    cf_res: dict,
    local_probe_fn,
    fallback_sem: asyncio.Semaphore | None = None,
    keyed_lock_key: str | None = None,
) -> tuple[bool, int, str, str, str, str]:
    """Worker 探测失败时严格按 semaphore -> keyed_lock 顺序执行本地直连复核，避免锁反转死锁并防止误杀正常节点"""
    async def _probe_locked() -> tuple[bool, int, str, str, str, str]:
        if keyed_lock_key:
            async with get_keyed_lock(keyed_lock_key):
                return await local_probe_fn()
        return await local_probe_fn()

    if fallback_sem is not None:
        async with fallback_sem:
            is_alive, delay_ms, status, colo, country, egress_ip = await _probe_locked()
    else:
        is_alive, delay_ms, status, colo, country, egress_ip = await _probe_locked()

    if is_alive:
        return True, delay_ms, status, colo, country, egress_ip
    if cf_res.get("network_error") and status not in FATAL_FAIL_STATUSES:
        return False, 0, "worker_unreachable", "", "", ""
    return False, delay_ms, status, colo, country, egress_ip


def _validate_cf_trace_response(
    resp_text: str,
    *,
    empty_status: str = "http_fail",
) -> tuple[bool, str, str, str, str]:
    """
    统一校验 /cdn-cgi/trace 响应真实性，防御硬编码蜜罐：
    1. HTTP 200 与有效 colo=；
    2. 若包含 h= 字段，必须与 PROBE_HOST 一致（拦截硬编码 h=support.cloudflare.com 的模板蜜罐）；
    3. 必须提取到有效公网 IPv4/IPv6 egress_ip（空 ip= 视作报文截断返回 empty_status 软失败；
       非空但属于回环/内网如 127.0.0.1 则判为致命 fake_trace）。
    返回 (is_valid, status, colo, country, egress_ip)
    """
    first_line = resp_text.splitlines()[0] if resp_text else ""
    colo_match = RE_COLO.search(resp_text)
    colo = colo_match.group(1).upper() if colo_match else ""
    if not (RE_HTTP_200.search(first_line) and colo):
        return False, empty_status, "", "", ""

    host_match = RE_TRACE_HOST.search(resp_text)
    trace_host = host_match.group(1).strip() if host_match else ""
    if trace_host and trace_host.lower() != PROBE_HOST.lower():
        return False, "fake_trace", "", "", ""

    ip_match = RE_IP.search(resp_text)
    egress_ip = ip_match.group(1).strip() if ip_match else ""
    if not egress_ip:
        return False, empty_status, "", "", ""
    if not is_valid_public_ip(egress_ip):
        return False, "fake_trace", "", "", ""

    loc_match = RE_LOC.search(resp_text)
    country = loc_match.group(1).upper() if loc_match else ""
    return True, "alive", colo, country, egress_ip


async def probe_socks5(
    host: str,
    port: int,
    user: str | None,
    pwd: str | None,
    connect_timeout: float = SOCKS5_CONNECT_TIMEOUT,
    http_timeout: float = HTTP_TIMEOUT,
) -> tuple[bool, int, str, str, str, str]:
    """
    SOCKS5 RFC 1928 / RFC 1929 全链路鉴真（端到端 TLS 443 + 防蜜罐出口校验）：
    1. TCP 连接
    2. 方法协商 (0x00 无需认证, 0x02 账密认证)
    3. 子协商 (若服务端要求 0x02)
    4. CONNECT speed.cloudflare.com:443
    4b. 通过 CF_SSL_CTX 执行正规 TLS 握手与证书/主机名校验，拦截伪造 CA 证书的 TLS-MITM 劫持代理
    5. HTTPS GET /cdn-cgi/trace 并经 _validate_cf_trace_response 校验 200、colo、h= 与公网 egress_ip
    返回 (is_alive, delay_ms, status, colo, country, egress_ip)
    """
    connect_host = host
    if not is_ip_literal(host):
        resolved = await _async_resolve_domain(host)
        if resolved and is_valid_public_ip(resolved):
            connect_host = resolved
    t0 = time.monotonic()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_host, port),
            timeout=connect_timeout,
        )

        # 步骤 2: 协商认证方式
        if user and pwd:
            writer.write(b"\x05\x02\x00\x02")
        else:
            writer.write(b"\x05\x01\x00")
        await asyncio.wait_for(writer.drain(), timeout=connect_timeout)

        resp = await asyncio.wait_for(reader.readexactly(2), timeout=connect_timeout)
        if resp[0] != 0x05:
            return False, 0, "bad_handshake", "", "", ""

        method = resp[1]
        if method == 0xFF:
            return False, 0, "no_acceptable_auth", "", "", ""
        elif method == 0x02:
            if not (user and pwd):
                return False, 0, "auth_required_missing", "", "", ""
            # 步骤 3: 账密认证 RFC 1929
            u_b = user.encode("utf-8")
            p_b = pwd.encode("utf-8")
            auth_req = b"\x01" + bytes([len(u_b)]) + u_b + bytes([len(p_b)]) + p_b
            writer.write(auth_req)
            await asyncio.wait_for(writer.drain(), timeout=connect_timeout)
            auth_resp = await asyncio.wait_for(reader.readexactly(2), timeout=connect_timeout)
            if auth_resp[1] != 0x00:
                return False, 0, "auth_fail", "", "", ""
        elif method != 0x00:
            return False, 0, "unsupported_method", "", "", ""

        # 步骤 4: CONNECT speed.cloudflare.com:443
        target = PROBE_HOST.encode("ascii")
        conn_req = (
            b"\x05\x01\x00\x03"
            + bytes([len(target)])
            + target
            + struct.pack("!H", PROBE_TLS_PORT)
        )
        writer.write(conn_req)
        await asyncio.wait_for(writer.drain(), timeout=connect_timeout)

        conn_resp = await asyncio.wait_for(reader.readexactly(4), timeout=connect_timeout)
        if conn_resp[0] != 0x05 or conn_resp[1] != 0x00:
            return False, 0, "connect_fail", "", "", ""

        # 排空 BND.ADDR / BND.PORT (RFC 1928 严谨读取)
        atyp = conn_resp[3]
        if atyp == 0x01:  # IPv4: 4 字节 IP + 2 字节端口
            await asyncio.wait_for(reader.readexactly(6), timeout=connect_timeout)
        elif atyp == 0x03:  # Domain: 1 字节长度 + N 字节域名 + 2 字节端口
            dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=connect_timeout))[0]
            await asyncio.wait_for(reader.readexactly(dlen + 2), timeout=connect_timeout)
        elif atyp == 0x04:  # IPv6: 16 字节 IP + 2 字节端口
            await asyncio.wait_for(reader.readexactly(18), timeout=connect_timeout)
        else:
            return False, 0, "bad_handshake", "", "", ""

        # 步骤 4b: 隧道内升级端到端正规 TLS (CF_SSL_CTX)，阻断 TLS-MITM 伪造证书劫持节点
        loop = asyncio.get_running_loop()
        protocol = writer.transport.get_protocol()
        tls_transport = await asyncio.wait_for(
            loop.start_tls(writer.transport, protocol, sslcontext=CF_SSL_CTX, server_hostname=PROBE_HOST),
            timeout=connect_timeout,
        )
        writer._transport = tls_transport
        if hasattr(protocol, "_over_ssl"):
            protocol._over_ssl = True

        # 步骤 5: HTTPS GET /cdn-cgi/trace
        http_req = (
            f"GET {PROBE_PATH} HTTP/1.1\r\n"
            f"Host: {PROBE_HOST}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("latin1")
        writer.write(http_req)
        await asyncio.wait_for(writer.drain(), timeout=http_timeout)

        http_resp = await read_full_response(reader, http_timeout, need_body=True)
        http_text = http_resp.decode("utf-8", errors="ignore")
        lat = max(1, int((time.monotonic() - t0) * 1000))

        trace_ok, trace_status, colo, country, egress_ip = _validate_cf_trace_response(
            http_text, empty_status="http_fail"
        )
        if trace_ok:
            return True, lat, "alive", colo, country, egress_ip
        return False, lat, trace_status, "", "", ""
    except (asyncio.TimeoutError, OSError) as e:
        err_status = _classify_socket_error(e)
        log.debug("SOCKS5 节点连接/传输异常 [%s:%s] (%s): %s", host, port, err_status, e)
        return False, 0, err_status, "", "", ""
    except Exception as e:
        log.debug("SOCKS5 节点未知探测异常 [%s:%s]: %s", host, port, e)
        return False, 0, "fail", "", "", ""
    finally:
        if writer is not None:
            await safe_close_writer(writer)


async def probe_http(
    host: str,
    port: int,
    user: str | None,
    pwd: str | None,
    connect_timeout: float = TIMEOUT,
    http_timeout: float = HTTP_TIMEOUT,
    max_latency_ms: int = 0,
) -> tuple[bool, int, str, str, str, str]:
    """
    明文 HTTP 代理单阶段标准 RFC 7230 正向代理深度穿透鉴真：
    1. 目标直通：向代理发送标准绝对 URI 请求 (GET http://speed.cloudflare.com/cdn-cgi/trace HTTP/1.1)
    2. 严格鉴真：必须收到 200 OK 且正文必须解析出 Cloudflare 的 colo 与 egress_ip，100% 杜绝假 200 代理
    3. 敏捷判死：单次探测失败（超时、端口拒绝、鉴权失败、非 200 等）立即淘汰，绝不发起第二阶段串行回退
    4. 延迟保护: 若配置了 max_latency_ms (>0) 且总延迟超过上限，判定为 slow_timeout 淘汰
    返回 (is_alive, delay_ms, status, colo, country, egress_ip)
    """
    connect_host = host
    if not is_ip_literal(host):
        resolved = await _async_resolve_domain(host)
        if resolved and is_valid_public_ip(resolved):
            connect_host = resolved

    auth_header = ""
    if user and pwd:
        cred = base64.b64encode(f"{user}:{pwd}".encode()).decode()
        auth_header = f"Proxy-Authorization: Basic {cred}\r\n"

    t0 = time.monotonic()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_host, port),
            timeout=connect_timeout,
        )
        forward_req = (
            f"GET http://{PROBE_HOST}{PROBE_PATH} HTTP/1.1\r\n"
            f"Host: {PROBE_HOST}\r\n"
            f"{auth_header}"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("latin1")
        writer.write(forward_req)
        await asyncio.wait_for(writer.drain(), timeout=connect_timeout)

        resp = await read_full_response(reader, http_timeout, need_body=True)
        await safe_close_writer(writer)
        writer = None

        resp_text = resp.decode("utf-8", errors="ignore") if resp else ""
        first_line = resp_text.splitlines()[0] if resp_text else ""
        lat = max(1, int((time.monotonic() - t0) * 1000))

        if RE_HTTP_407.search(first_line):
            status = "auth_fail" if (user and pwd) else "auth_required_missing"
            return False, lat, status, "", "", ""

        trace_ok, trace_status, colo, country, egress_ip = _validate_cf_trace_response(
            resp_text, empty_status="http_fail"
        )
        if trace_ok:
            if max_latency_ms > 0 and lat > max_latency_ms:
                return False, lat, "slow_timeout", "", "", ""
            return True, lat, "alive", colo, country, egress_ip
        return False, lat, trace_status, "", "", ""
    except (asyncio.TimeoutError, OSError) as e:
        err_status = _classify_socket_error(e)
        log.debug("HTTP 节点连接/传输异常 [%s:%s] (%s): %s", host, port, err_status, e)
        return False, 0, err_status, "", "", ""
    except Exception as e:
        log.debug("HTTP 节点未知探测异常 [%s:%s]: %s", host, port, e)
        return False, 0, "fail", "", "", ""
    finally:
        if writer is not None:
            await safe_close_writer(writer)


async def probe_https(
    host: str,
    port: int,
    user: str | None,
    pwd: str | None,
    connect_timeout: float = 7.0,
    http_timeout: float = HTTP_TIMEOUT,
    max_latency_ms: int = 0,
) -> tuple[bool, int, str, str, str, str]:
    """
    HTTPS 代理双模稳健鉴真 (TLS 传输层加密握手 + RFC 7230 穿透优先 + CONNECT 443 隧道回退)：
    专用于 proto == "https" 的加密代理服务（高校/企业专网为主，存活率高）：
    1. 首先与代理服务器建立 TLS 加密会话 (支持老旧版本与 SECLEVEL=0)
    2. 阶段 1: 优先发送 RFC 7230 §5.3.2 绝对 URI GET 请求，校验 200 与解析 colo/ip
    3. 阶段 2: 回退标准 CONNECT speed.cloudflare.com:443 隧道请求
    4. 延迟保护: 若配置了 max_latency_ms (>0) 且总探测延迟超过上限，判定为 slow_timeout 淘汰
    返回 (is_alive, delay_ms, status, colo, country, egress_ip)
    """
    connect_host = host
    is_ip = is_ip_literal(host)
    if not is_ip:
        resolved = await _async_resolve_domain(host)
        if resolved and is_valid_public_ip(resolved):
            connect_host = resolved

    ssl_ctx = INSECURE_SSL_CTX
    sni = None if is_ip else host

    auth_header = ""
    if user and pwd:
        cred = base64.b64encode(f"{user}:{pwd}".encode()).decode()
        auth_header = f"Proxy-Authorization: Basic {cred}\r\n"

    t0 = time.monotonic()

    # --- 阶段 1: 优先尝试 RFC 7230 §5.3.2 绝对 URI GET 深度穿透 (提取真实 colo 与 egress_ip) ---
    writer = None
    connected = False
    stage1_err_status: str | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_host, port, ssl=ssl_ctx, server_hostname=sni),
            timeout=connect_timeout,
        )
        connected = True
        forward_req = (
            f"GET http://{PROBE_HOST}{PROBE_PATH} HTTP/1.1\r\n"
            f"Host: {PROBE_HOST}\r\n"
            f"{auth_header}"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("latin1")
        writer.write(forward_req)
        await asyncio.wait_for(writer.drain(), timeout=connect_timeout)

        resp = await read_full_response(reader, http_timeout, need_body=True)
        await safe_close_writer(writer)
        writer = None

        resp_text = resp.decode("utf-8", errors="ignore") if resp else ""
        first_line = resp_text.splitlines()[0] if resp_text else ""

        trace_ok, trace_status, colo, country, egress_ip = _validate_cf_trace_response(
            resp_text, empty_status="http_fail"
        )
        if trace_ok:
            lat = max(1, int((time.monotonic() - t0) * 1000))
            if max_latency_ms > 0 and lat > max_latency_ms:
                return False, lat, "slow_timeout", "", "", ""
            return True, lat, "alive", colo, country, egress_ip
        if trace_status == "fake_trace":
            lat = max(1, int((time.monotonic() - t0) * 1000))
            return False, lat, "fake_trace", "", "", ""
        if RE_HTTP_407.search(first_line):
            lat = max(1, int((time.monotonic() - t0) * 1000))
            status = "auth_fail" if (user and pwd) else "auth_required_missing"
            return False, lat, status, "", "", ""
    except asyncio.TimeoutError:
        if not connected:
            # 建立 TLS 连接超时，对端不可达，直接返回避免进入阶段 2 造成二次超时叠加
            stage1_err_status = "timeout"
    except ssl.SSLError as e:
        err_status = _classify_socket_error(e)
        log.debug("HTTPS 节点 TLS 握手异常 [%s:%s] (%s): %s", host, port, err_status, e)
        if err_status == "tls_err" or not connected:
            stage1_err_status = err_status
    except OSError as e:
        err_status = _classify_socket_error(e)
        log.debug("HTTPS 节点连接/传输异常 [%s:%s] (%s): %s", host, port, err_status, e)
        if err_status == "conn_err" or not connected:
            stage1_err_status = err_status
    except Exception as e:
        log.debug("HTTPS 绝对 URI 探测异常 [%s:%s]: %s", host, port, e)
    finally:
        if writer is not None:
            await safe_close_writer(writer)
            writer = None

    # 若阶段 1 在传输层 (TCP/TLS/DNS) 即发生确定性硬故障或连接超时，直接返回对应状态，避免进入阶段 2 造成二次超时叠加
    if stage1_err_status:
        return False, 0, stage1_err_status, "", "", ""

    # --- 阶段 2: 回退标准 CONNECT 隧道深度穿透探测 (RFC 2817 / RFC 7231 §4.3.6) ---
    t0_connect = time.monotonic()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_host, port, ssl=ssl_ctx, server_hostname=sni),
            timeout=connect_timeout,
        )
        connect_req = (
            f"CONNECT {PROBE_HOST}:443 HTTP/1.1\r\n"
            f"Host: {PROBE_HOST}:443\r\n"
            f"{auth_header}"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\r\n"
            f"Proxy-Connection: keep-alive\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode("latin1")
        writer.write(connect_req)
        await asyncio.wait_for(writer.drain(), timeout=connect_timeout)

        # 校验代理端的 CONNECT 建立响应 (必须包含 HTTP 200 Connection Established，且完整排空至 \r\n\r\n 防止残留头部污染后续 start_tls)
        resp = b""
        while b"\r\n\r\n" not in resp and len(resp) < 4096:
            chunk = await asyncio.wait_for(reader.read(1024), timeout=connect_timeout)
            if not chunk:
                break
            resp += chunk
        resp_text = resp.decode("latin1", errors="ignore") if resp else ""
        first_line = resp_text.splitlines()[0] if resp_text else ""

        if not RE_HTTP_200.search(first_line):
            lat = max(1, int((time.monotonic() - t0_connect) * 1000))
            if RE_HTTP_407.search(first_line):
                status = "auth_fail" if (user and pwd) else "auth_required_missing"
                return False, lat, status, "", "", ""
            return False, lat, "http_connect_fail", "", "", ""

        # 阶段 2b: CONNECT 443 隧道建立成功后，升级端到端 TLS (loop.start_tls) 并发送 GET /cdn-cgi/trace
        loop = asyncio.get_running_loop()
        protocol = writer.transport.get_protocol()
        tls_transport = await asyncio.wait_for(
            loop.start_tls(writer.transport, protocol, sslcontext=CF_SSL_CTX, server_hostname=PROBE_HOST),
            timeout=connect_timeout,
        )
        writer._transport = tls_transport
        if hasattr(protocol, "_over_ssl"):
            protocol._over_ssl = True

        trace_req = (
            f"GET {PROBE_PATH} HTTP/1.1\r\n"
            f"Host: {PROBE_HOST}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) tg-proxy-fetcher\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("latin1")
        writer.write(trace_req)
        await asyncio.wait_for(writer.drain(), timeout=connect_timeout)

        trace_resp = await read_full_response(reader, http_timeout, need_body=True)
        await safe_close_writer(writer)
        writer = None

        trace_text = trace_resp.decode("utf-8", errors="ignore") if trace_resp else ""
        lat = max(1, int((time.monotonic() - t0_connect) * 1000))
        if not trace_resp:
            return False, lat, "conn_reset", "", "", ""

        trace_ok, trace_status, colo, country, egress_ip = _validate_cf_trace_response(
            trace_text, empty_status="http_connect_no_colo"
        )
        if trace_ok:
            if max_latency_ms > 0 and lat > max_latency_ms:
                return False, lat, "slow_timeout", "", "", ""
            return True, lat, "alive", colo, country, egress_ip
        return False, lat, trace_status, "", "", ""
    except (asyncio.TimeoutError, OSError) as e:
        err_status = _classify_socket_error(e)
        log.debug("HTTPS 节点 CONNECT 阶段连接/TLS异常 [%s:%s] (%s): %s", host, port, err_status, e)
        return False, 0, err_status, "", "", ""
    except Exception as e:
        log.debug("HTTPS 节点未知探测异常 [%s:%s]: %s", host, port, e)
        return False, 0, "fail", "", "", ""
    finally:
        if writer is not None:
            await safe_close_writer(writer)


async def probe_turn(
    host: str,
    port: int,
    connect_timeout: float = TIMEOUT,
    read_timeout: float = HTTP_TIMEOUT,
    use_tls: bool = False,
) -> tuple[bool, int, str, str, str, str]:
    """
    TURN/TURNS 协议鉴真：
    通过 TCP（或 TLS 握手，对于 TURNS）发送标准 STUN/TURN Allocate 请求 (RFC 5766)，
    校验 20 字节响应头部 Magic Cookie (0x2112A442) 以及 Transaction ID 匹配。
    返回 (is_alive, delay_ms, status, colo, country, egress_ip)
    """
    connect_host = host
    if not is_ip_literal(host):
        resolved = await _async_resolve_domain(host)
        if resolved and is_valid_public_ip(resolved):
            connect_host = resolved
    t0 = time.monotonic()
    writer = None
    try:
        ssl_ctx = INSECURE_SSL_CTX if use_tls else None
        sni = (None if is_ip_literal(host) else host) if use_tls else None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_host, port, ssl=ssl_ctx, server_hostname=sni),
            timeout=connect_timeout,
        )

        tx_id = os.urandom(12)
        # RFC 5766 §6.2 TURN Allocate 请求 (Type: 0x0003, Length: 0x0008, Magic Cookie: 0x2112A442)
        # 属性 0x0019 (REQUESTED-TRANSPORT, 长度 4 字节, 协议值 0x11 = 17 UDP + 3 字节保留对齐)
        allocate_req = (
            b"\x00\x03\x00\x08\x21\x12\xa4\x42" + tx_id +
            b"\x00\x19\x00\x04\x11\x00\x00\x00"
        )
        writer.write(allocate_req)
        await asyncio.wait_for(writer.drain(), timeout=connect_timeout)

        resp = await asyncio.wait_for(reader.read(1024), timeout=read_timeout)
        lat = max(1, int((time.monotonic() - t0) * 1000))

        # 校验 STUN Magic Cookie 与 Transaction ID，并验证服务端支持 TURN Allocate (0x0103成功或0x0113鉴权挑战)
        if len(resp) >= 20 and resp[4:8] == b"\x21\x12\xa4\x42" and resp[8:20] == tx_id:
            msg_type = resp[0:2]
            if msg_type in (b"\x01\x03", b"\x01\x13"):
                return True, lat, "alive", "-", "", connect_host
            return False, lat, "stun_not_turn", "", "", ""
        return False, lat, "stun_fail", "", "", ""
    except (asyncio.TimeoutError, OSError) as e:
        err_status = _classify_socket_error(e)
        log.debug("TURN 节点连接/TLS异常 [%s:%s] (%s): %s", host, port, err_status, e)
        return False, 0, err_status, "", "", ""
    except Exception as e:
        log.debug("TURN 节点未知探测异常 [%s:%s]: %s", host, port, e)
        return False, 0, "fail", "", "", ""
    finally:
        if writer is not None:
            await safe_close_writer(writer)


async def probe_sstp(
    host: str,
    port: int,
    connect_timeout: float = SSTP_TIMEOUT,
    read_timeout: float = SSTP_READ_TIMEOUT,
) -> tuple[bool, int, str, str, str, str]:
    """
    SSTP (Secure Socket Tunneling Protocol) 鉴真：
    1. TLS 握手建立加密信道 (兼容自签名证书与通配符证书 ssl.CERT_NONE，支持老旧节点 TLS 1.0/1.1 与 SECLEVEL=0 密码套件)
    2. 发送标准 MS-SSTP 初始双工隧道请求 (携带 SSTPCORRELATIONID 与标准客户端标头):
       SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1
    3. 校验服务端是否返回 HTTP/1.1 200 OK，确认 SSTP 隧道服务活跃就绪
    返回 (is_alive, delay_ms, status, colo, country, egress_ip)
    """
    ctx = INSECURE_SSL_CTX

    # RFC 6066: 纯 IP 地址不应作为 TLS SNI 发送
    is_ip = is_ip_literal(host)
    sni = None if is_ip else host

    # 对域名进行异步安全解析 (DoH 权威防 DNS 污染)，若能解析出公网 IP 则优先直连真实 IP，并将原域名作为 TLS SNI 发送
    connect_host = host
    if not is_ip:
        resolved = await _async_resolve_domain(host)
        if resolved and is_valid_public_ip(resolved):
            connect_host = resolved

    t0 = time.monotonic()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_host, port, ssl=ctx, server_hostname=sni),
            timeout=connect_timeout,
        )

        uri = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"
        req = (
            f"SSTP_DUPLEX_POST {uri} HTTP/1.1\r\n"
            f"SSTPCORRELATIONID: {{BA195980-CD49-458b-9E23-C84EE0ADCD75}}\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: SSTP Client\r\n"
            f"Connection: Keep-Alive\r\n"
            f"Content-Length: 18446744073709551615\r\n"
            f"\r\n"
        ).encode("latin1")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=connect_timeout)

        resp = await asyncio.wait_for(reader.read(1024), timeout=read_timeout)
        lat = max(1, int((time.monotonic() - t0) * 1000))
        resp_text = resp.decode("latin1", errors="ignore")
        first_line = resp_text.splitlines()[0] if resp_text else ""

        if re.search(r"\b200\b", first_line):
            return True, lat, "alive", "-", "", connect_host
        return False, lat, "sstp_fail", "", "", ""
    except (asyncio.TimeoutError, OSError) as e:
        err_status = _classify_socket_error(e)
        log.debug("SSTP 节点连接/TLS异常 [%s:%s] (%s): %s", host, port, err_status, e)
        return False, 0, err_status, "", "", ""
    except Exception as e:
        log.debug("SSTP 节点未知探测异常 [%s:%s]: %s", host, port, e)
        return False, 0, "fail", "", "", ""
    finally:
        if writer is not None:
            await safe_close_writer(writer)


async def probe_single(
    row: dict,
    sem: asyncio.Semaphore | None = None,
    timeout: float = TIMEOUT,
    http_timeout: float = HTTP_TIMEOUT,
    sstp_timeout: float = SSTP_TIMEOUT,
    cf_check_endpoint: str | None = None,
    cf_executor: concurrent.futures.ThreadPoolExecutor | None = None,
    http_probe_timeout: float = HTTP_PROBE_TIMEOUT,
    http_max_latency_ms: int = HTTP_MAX_LATENCY_MS,
    max_fails: int = MAX_FAILS,
    http_max_fails: int = HTTP_MAX_FAILS,
    fallback_sem: asyncio.Semaphore | None = None,
    cf_sem: asyncio.Semaphore | None = None,
    keyed_lock_key: str | None = None,
    cf_check_token: str = "",
) -> dict:
    """协议分流路由与执行"""
    proto = row.get("proto", "socks5").lower()
    uses_cf_worker = bool(cf_check_endpoint) and proto == "sstp"
    if sem is not None and not uses_cf_worker:
        async with sem:
            return await probe_single(
                row,
                sem=None,
                timeout=timeout,
                http_timeout=http_timeout,
                sstp_timeout=sstp_timeout,
                cf_check_endpoint=cf_check_endpoint,
                cf_executor=cf_executor,
                http_probe_timeout=http_probe_timeout,
                http_max_latency_ms=http_max_latency_ms,
                max_fails=max_fails,
                http_max_fails=http_max_fails,
                fallback_sem=None,
                cf_sem=None,
                keyed_lock_key=None,
                cf_check_token=cf_check_token,
            )

    eff_fallback_sem = fallback_sem if fallback_sem is not None else sem

    host = row.get("host", "")
    port = safe_int(row.get("port"), 0)
    user = row.get("user") or None
    pwd = row.get("pwd") or None

    if proto == "socks5":
        is_alive, delay_ms, status, colo, country, egress_ip = await probe_socks5(
            host, port, user, pwd, max(timeout, SOCKS5_CONNECT_TIMEOUT), http_timeout
        )
    elif proto == "http":
        h_conn_to = min(timeout, http_probe_timeout)
        h_read_to = min(http_timeout, http_probe_timeout)
        is_alive, delay_ms, status, colo, country, egress_ip = await probe_http(
            host,
            port,
            user,
            pwd,
            h_conn_to,
            h_read_to,
            max_latency_ms=http_max_latency_ms,
        )
    elif proto == "https":
        # 全来源统一走本地 probe_https 进行 TLS 握手与 /cdn-cgi/trace 深度穿透，提取真实 colo 与 egress_ip：
        # 1. 频道与群组 / 内部来源 (@otcjlq, @otcfxq, @danfeng_chat, @user 等)：不论机房或家宽，连通即准入存活。
        # 2. 外部公用代理源 (EDT-Pages, proxifly 等)：本地实测拿到真实 egress_ip 后，统一在 enrich_proxies_metadata 与
        #    [通用代理 准入控制] 阶段按权威 ASN 库严格过滤机房节点 (不入墓地)，避免占用稀缺 Worker 并发槽位。
        is_alive, delay_ms, status, colo, country, egress_ip = await probe_https(
            host, port, user, pwd, max(timeout, 7.0), http_timeout
        )
    elif proto in ("turn", "turns"):
        is_alive, delay_ms, status, colo, country, egress_ip = await probe_turn(
            host, port, timeout, http_timeout, use_tls=(proto == "turns")
        )
    elif proto == "sstp":
        if cf_check_endpoint:
            # SSTP 直通 Cloudflare Worker 进行端到端全隧道 PPP 拨号与出口探测，单步到位：
            # 排队等待 cf_sem 期间不持任何 host:port 分段锁，获取槽位后仅在单次 RPC 调用期间短持有锁
            async def _invoke_sstp_worker() -> tuple[dict, int]:
                t_call0 = time.monotonic()
                res = await check_sstp_exit_cf_worker(
                    cf_check_endpoint, host, port, user, pwd, timeout=18.0, executor=cf_executor, token=cf_check_token
                )
                return res, max(1, int((time.monotonic() - t_call0) * 1000))

            async def _locked_sstp_worker() -> tuple[dict, int]:
                if keyed_lock_key:
                    async with get_keyed_lock(keyed_lock_key):
                        return await _invoke_sstp_worker()
                return await _invoke_sstp_worker()

            t_enqueue = time.monotonic()
            if cf_sem is not None:
                async with cf_sem:
                    cf_res, call_ms = await _locked_sstp_worker()
            else:
                cf_res, call_ms = await _locked_sstp_worker()
            calc_delay = max(1, int((time.monotonic() - t_enqueue) * 1000))
            rpc_ms = safe_int(cf_res.get("_rpc_ms"), 0) or call_ms
            if cf_res.get("success"):
                is_alive = True
                delay_ms = safe_int(
                    cf_res.get("responseTime") or cf_res.get("latency_ms") or cf_res.get("time") or rpc_ms,
                    rpc_ms,
                )
                status = "alive"
                colo = "-"
                country = ""
                egress_ip = ""
                exit_info = cf_res.get("exit") or {}
                exit_ip = str(exit_info.get("ip") or "").strip()
                if is_valid_public_ip(exit_ip):
                    egress_ip = exit_ip
                asn_obj = exit_info.get("asn") or {}
                c_code = extract_worker_country_code(exit_info)
                if c_code:
                    country = c_code
                # 若 Worker 已附带 ASN/ISP 归属，直接结构化丰富
                cf_asn_raw = str(asn_obj.get("asn") or "").strip()
                cf_isp_raw = str(asn_obj.get("name") or asn_obj.get("org") or "").strip()
                cf_asn = _extract_asn_code(cf_asn_raw, cf_isp_raw) or cf_asn_raw
                cf_isp = cf_isp_raw
                if cf_asn in ASN_TO_PROVIDER:
                    cf_isp = ASN_TO_PROVIDER[cf_asn]
                elif not cf_isp and cf_asn in ASN_DATABASE_ASN_TO_ISP:
                    cf_isp = ASN_DATABASE_ASN_TO_ISP[cf_asn]
                if cf_asn:
                    row["asn"] = format_asn_isp(cf_asn, cf_isp)
                    row["isp"] = cf_isp
                    row["net_type"] = classify_asn(cf_asn, cf_isp)
                    if host:
                        row["_cache_update"] = {
                            "host": host,
                            "entry": {
                                "asn": cf_asn,
                                "isp": cf_isp,
                                "net_type": row["net_type"],
                                "country": country,
                                "resolved_ip": egress_ip,
                            },
                        }
                    if not is_asn_recorded(cf_asn):
                        row["_worker_exit"] = {
                            "mode": "sstp",
                            "clean_asn": cf_asn,
                            "clean_isp": cf_isp,
                            "exit_ip": egress_ip,
                            "c_code": country,
                        }
                _attach_worker_diag(row, "sstp", cf_res, calc_delay, rpc_ms=rpc_ms)
            else:
                log.debug(
                    "SSTP 节点 [%s:%s] Worker 探测未通过 (%s)，自动降级回退本地原生 SSTP 探针复核",
                    host, port, cf_res.get("error") or ("network_error" if cf_res.get("network_error") else "fail"),
                )
                is_alive, delay_ms, status, colo, country, egress_ip = await _run_worker_local_fallback(
                    cf_res,
                    lambda: probe_sstp(host, port, sstp_timeout, max(http_timeout, SSTP_READ_TIMEOUT)),
                    fallback_sem=eff_fallback_sem,
                    keyed_lock_key=keyed_lock_key,
                )
                if is_alive and row.get("egress_ip"):
                    egress_ip = row.get("egress_ip") or egress_ip
                _attach_worker_diag(
                    row, "sstp", cf_res, calc_delay, rpc_ms=rpc_ms, fallback_used=True, fallback_alive=is_alive
                )
        else:
            # 未配置外部检测端点，执行本地轻量握手探测（无外部依赖）
            is_alive, delay_ms, status, colo, country, egress_ip = await probe_sstp(
                host, port, sstp_timeout, max(http_timeout, SSTP_READ_TIMEOUT)
            )
    else:
        is_alive, delay_ms, status, colo, country, egress_ip = False, 0, "unknown_proto", "", "", ""

    row["is_alive"] = is_alive
    row["status"] = status

    fc = safe_int(row.get("fail_count"), 0)
    row["_old_fc"] = fc
    if is_alive:
        row["fail_count"] = 0
        row["delay_ms"] = delay_ms
        row["colo"] = colo
        row["country"] = country or row.get("country", "")
        row["egress_ip"] = egress_ip or row.get("egress_ip", "")
    else:
        eff_max_fails = http_max_fails if proto == "http" else max_fails
        if status in FATAL_FAIL_STATUSES:
            row["fail_count"] = eff_max_fails
        elif status == "worker_unreachable":
            row["fail_count"] = fc  # Worker 侧网络抖动，保持原有 fail_count，不扣节点分数
        else:
            row["fail_count"] = fc + 1
        if not row.get("delay_ms"):
            row["delay_ms"] = 0
        row.setdefault("country", row.get("country", ""))
        row.setdefault("egress_ip", row.get("egress_ip", ""))
        row.setdefault("asn", row.get("asn", ""))
        row.setdefault("isp", row.get("isp", ""))
        row.setdefault("net_type", row.get("net_type", ""))
        row.setdefault("source", row.get("source", ""))

    return row


# ---------- 数据加载与保存 ----------

def parse_proxy_url(url: str) -> dict | None:
    """从代理 URL 解析结构化元数据"""
    url = url.strip()
    if not url or url.startswith("#"):
        return None
    try:
        u = urllib.parse.urlparse(url)
        if not u.scheme or not u.hostname or not u.port:
            return None
        return {
            "url": url,
            "proto": u.scheme.lower(),
            "host": u.hostname,
            "port": u.port,
            "user": urllib.parse.unquote(u.username) if u.username else "",
            "pwd": urllib.parse.unquote(u.password) if u.password else "",
            "delay_ms": 0,
            "fail_count": 0,
            "status": "pending",
            "colo": "",
            "country": "",
            "egress_ip": "",
            "asn": "",
            "isp": "",
            "net_type": "",
            "source": "",
        }
    except Exception:
        return None


def load_proxies_data(
    txt_path: str = PROXIES_TXT,
    csv_path: str = PROXIES_CSV,
    proxies_dir: str = PROXIES_DIR,
) -> list[dict]:
    """
    加载待检代理节点：
    1. 优先读取 proxies.csv，保留既有 fail_count 与历史统计
    2. 合并 proxies.txt 中新增的节点
    3. 自动过滤墓地黑名单中的冷却期死节点
    """
    tombstone = load_tombstone()
    url_map: dict[str, dict] = {}

    target_csv = csv_path

    # 读取已有 CSV
    if os.path.isfile(target_csv):
        try:
            with open(target_csv, "r", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                for r in reader:
                    url = r.get("url", "").strip()
                    if not url:
                        continue
                    parsed = parse_proxy_url(url)
                    if not parsed:
                        continue
                    key = canonical_key(parsed["host"], parsed["port"])
                    if is_tombstoned(key, tombstone):
                        continue

                    parsed["fail_count"] = safe_int(r.get("fail_count"), 0)
                    parsed["delay_ms"] = safe_int(r.get("delay_ms"), 0)
                    parsed["status"] = r.get("status", "pending")
                    parsed["colo"] = r.get("colo", "")
                    parsed["country"] = r.get("country", "")
                    parsed["egress_ip"] = r.get("egress_ip", "")
                    parsed["asn"] = r.get("asn", "")
                    parsed["isp"] = r.get("isp", "")
                    parsed["net_type"] = r.get("net_type", "")
                    parsed["first_seen"] = r.get("first_seen", "").strip() or LEGACY_DEFAULT_FIRST_SEEN
                    parsed["source"] = r.get("source", "").strip()
                    url_map[url] = parsed
            log.info("从 %s 加载已有记录 %d 条", target_csv, len(url_map))
        except Exception as e:
            log.warning("读取 %s 失败: %s", target_csv, e)

    target_txt = txt_path

    # 合并 proxies.txt 中的新节点
    if os.path.isfile(target_txt):
        txt_count = 0
        now_str = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
        try:
            with open(target_txt, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    txt_count += 1
                    if line not in url_map:
                        parsed = parse_proxy_url(line)
                        if parsed:
                            key = canonical_key(parsed["host"], parsed["port"])
                            if is_tombstoned(key, tombstone):
                                continue
                            parsed["first_seen"] = now_str
                            url_map[line] = parsed
            log.info("从 %s 读取 %d 行，合并后待检节点共: %d 条", target_txt, txt_count, len(url_map))
        except Exception as e:
            log.warning("读取 %s 失败: %s", target_txt, e)

    # 合并 data/proxies/ 子目录各独立协议文件中的新节点（如 https.csv, https.txt，防止遗漏单协议新增节点）
    if proxies_dir and os.path.isdir(proxies_dir):
        now_str = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
        sub_added = 0
        for fname in sorted(os.listdir(proxies_dir)):
            sub_path = os.path.join(proxies_dir, fname)
            if fname.endswith(".csv"):
                try:
                    with open(sub_path, "r", encoding="utf-8-sig") as f:
                        for r in csv.DictReader(f):
                            url = r.get("url", "").strip()
                            if not url or url in url_map:
                                continue
                            parsed = parse_proxy_url(url)
                            if not parsed:
                                continue
                            key = canonical_key(parsed["host"], parsed["port"])
                            if is_tombstoned(key, tombstone):
                                continue
                            parsed["fail_count"] = safe_int(r.get("fail_count"), 0)
                            parsed["delay_ms"] = safe_int(r.get("delay_ms"), 0)
                            parsed["status"] = r.get("status", "pending")
                            parsed["colo"] = r.get("colo", "")
                            parsed["country"] = r.get("country", "")
                            parsed["egress_ip"] = r.get("egress_ip", "")
                            parsed["asn"] = r.get("asn", "")
                            parsed["isp"] = r.get("isp", "")
                            parsed["net_type"] = r.get("net_type", "")
                            parsed["first_seen"] = r.get("first_seen", "").strip() or now_str
                            parsed["source"] = r.get("source", "").strip()
                            url_map[url] = parsed
                            sub_added += 1
                except Exception as e:
                    log.warning("读取子协议文件 %s 失败: %s", sub_path, e)
            elif fname.endswith(".txt"):
                try:
                    with open(sub_path, "r", encoding="utf-8") as f:
                        for line in f:
                            line = line.strip()
                            if not line or line.startswith("#") or line in url_map:
                                continue
                            parsed = parse_proxy_url(line)
                            if not parsed:
                                continue
                            key = canonical_key(parsed["host"], parsed["port"])
                            if is_tombstoned(key, tombstone):
                                continue
                            parsed["first_seen"] = now_str
                            url_map[line] = parsed
                            sub_added += 1
                except Exception as e:
                    log.warning("读取子协议文件 %s 失败: %s", sub_path, e)
        if sub_added > 0:
            log.info("从 %s 子目录合并新增节点 %d 条，合并后待检节点共: %d 条", proxies_dir, sub_added, len(url_map))

    return list(url_map.values())


def _normalize_asn_fields(raw_asn: str, raw_isp: str = "") -> tuple[str, str, str]:
    """归一化 ASN/ISP 展示格式并基于权威数据库判定网络属性 (net_type)。"""
    asn_str = str(raw_asn or "").strip()
    isp_str = str(raw_isp or "").strip()
    if not asn_str:
        return "", isp_str, classify_asn("", "")
    code_only = _extract_asn_code(asn_str, isp_str)
    lookup_key = code_only or asn_str
    norm_isp = (
        ASN_TO_PROVIDER.get(lookup_key)
        or isp_str
        or ASN_DATABASE_ASN_TO_ISP.get(lookup_key, "")
    )
    formatted_asn = format_asn_isp(lookup_key, norm_isp)
    net_type = classify_asn(lookup_key, norm_isp)
    return formatted_asn, norm_isp, net_type


async def enrich_proxies_metadata(survivors: list[dict], cache_path: str = "") -> dict[str, int]:
    """
    为质检存活代理节点补全 ASN、ISP 及网络属性 (net_type：isp/datacenter/business 等)：
    1. 严格以持久化 ip_cache 为准判断是否需要在线补全真实 egress_ip/host 画像（不被外部预填 ASN 屏蔽）
    2. 分两阶段去重反查：Pass A 先查落地出口 egress_ip，已确认非 WARP 的外部机房直接跳过多跳入口 host_ip 查询；Pass B 仅按需补查其余多跳入口
    3. 优先以真实出口的 ip_cache / 在线反查结果校准行元数据，严禁反向覆盖污染 ip_cache
    4. 返回各网络属性的统计分布 dict，如 {"isp": 12, "datacenter": 35}
    """
    if not survivors:
        return {}

    persistent_cache = load_ip_cache(filepath=cache_path)
    fresh_proxies = select_quality_proxies_from_rows(
        survivors,
        limit=32,
        max_delay=500,
        allowed_protos=("socks5", "https", "http"),
        fallback_max_delay=1000,
    )

    # Pass A: 先收集并批量解析所有落地出口 (target_ip = egress_ip or host)
    egress_to_resolve = set()
    for r in survivors:
        target_ip = r.get("egress_ip", "").strip() or r.get("host", "").strip()

        # 以持久化缓存是否真正拥有完整出口画像为准，绝不因外部来源预填字段而跳过真实出口校验
        if target_ip and target_ip not in ("127.0.0.1", "localhost"):
            cached_entry = persistent_cache.get(target_ip, {})
            if (
                not cached_entry.get("asn")
                or not cached_entry.get("country")
                or (not is_ip_literal(target_ip) and not cached_entry.get("resolved_ip"))
            ):
                egress_to_resolve.add(target_ip)

    ip_cache: dict[str, tuple[str, str]] = {}
    if egress_to_resolve:
        log.info("正在为 %d 个唯一出口 IP/域名批量解析 ASN 与国家属性...", len(egress_to_resolve))
        if fresh_proxies:
            ip_cache = await resolve_asn_batch_online_async(
                list(egress_to_resolve), cache_path=cache_path, proxy_candidates=fresh_proxies
            )
        else:
            ip_cache = await resolve_asn_batch_online_async(list(egress_to_resolve), cache_path=cache_path)

    def _collect_unrecorded(
        asn_pairs: dict[str, tuple[str, str]],
        include_survivors: bool,
        cur_persistent_cache: dict[str, dict],
    ) -> dict[str, dict]:
        unrec: dict[str, dict] = {}
        for tip, (asn_c, isp_n) in asn_pairs.items():
            code = _extract_asn_code(asn_c, isp_n)
            if code and not is_asn_recorded(code) and code not in unrec:
                unrec[code] = {"asn": code, "isp": isp_n, "ip": tip if is_valid_public_ip(tip) else "", "count": 0}
        if include_survivors:
            for r in survivors:
                tip = r.get("egress_ip", "").strip() or r.get("host", "").strip()
                raw_a, raw_i = "", ""
                if tip and tip in asn_pairs and asn_pairs[tip][0]:
                    raw_a, raw_i = asn_pairs[tip]
                elif tip and tip in cur_persistent_cache and cur_persistent_cache[tip].get("asn"):
                    raw_a = cur_persistent_cache[tip].get("asn", "")
                    raw_i = cur_persistent_cache[tip].get("isp", "")
                if not raw_a:
                    raw_a = r.get("asn", "").strip()
                    raw_i = r.get("isp", "").strip()
                code = _extract_asn_code(raw_a, raw_i)
                if code and not is_asn_recorded(code):
                    if code not in unrec:
                        unrec[code] = {"asn": code, "isp": raw_i, "ip": tip if is_valid_public_ip(tip) else "", "count": 0}
                    unrec[code]["count"] = unrec[code].get("count", 0) + 1
        return unrec

    # 统一汇流出口 ip_cache、存活节点自身 asn 与持久化缓存中所有未收录 ASN，单次批量定性入库后再执行 Pass B 筛选
    unrecorded_map = _collect_unrecorded(ip_cache, True, persistent_cache)
    if unrecorded_map:
        log.info("【质检在线反查】发现 %d 个未收录 ASN，执行权威自动入库...", len(unrecorded_map))
        auto_enrich_and_save_asns(list(unrecorded_map.values()))

    persistent_cache = load_ip_cache(filepath=cache_path)

    def _lookup_authoritative(ip_key: str) -> tuple[str, str]:
        if not ip_key:
            return "", ""
        if ip_key in ip_cache and ip_cache[ip_key][0]:
            return ip_cache[ip_key]
        c_item = persistent_cache.get(ip_key)
        if isinstance(c_item, dict) and c_item.get("asn"):
            return str(c_item.get("asn") or "").strip(), str(c_item.get("isp") or "").strip()
        return "", ""

    # Pass B: 仅对保留或需 WARP 救回的多跳节点补查入口 host_ip，跳过已确认非 WARP 外部机房节点的入口查询
    host_to_resolve = set()
    for r in survivors:
        curr_egress = r.get("egress_ip", "").strip()
        host_ip = r.get("host", "").strip()
        target_ip = curr_egress or host_ip
        if not host_ip or host_ip == target_ip or host_ip in ("127.0.0.1", "localhost"):
            continue
        h_entry = persistent_cache.get(host_ip, {})
        if (
            host_ip in ip_cache and ip_cache[host_ip][0]
        ) or (
            h_entry.get("asn") and (is_ip_literal(host_ip) or h_entry.get("resolved_ip"))
        ):
            continue

        auth_asn, auth_isp = _lookup_authoritative(target_ip)
        is_warp = bool(
            curr_egress
            and (is_cloudflare_ip(curr_egress) or is_cloudflare_asn_or_isp(auth_asn, auth_isp))
        )
        egress_nt = _normalize_asn_fields(auth_asn, auth_isp)[2] if auth_asn else classify_asn("", "")
        if not is_warp and not is_channel_or_user_source(str(r.get("source") or "").strip()) and egress_nt == "datacenter":
            continue
        host_to_resolve.add(host_ip)

    if host_to_resolve:
        log.info("正在为 %d 个多跳入口 IP/域名补全 ASN 属性...", len(host_to_resolve))
        if fresh_proxies:
            host_ip_cache = await resolve_asn_batch_online_async(
                list(host_to_resolve), cache_path=cache_path, proxy_candidates=fresh_proxies
            )
        else:
            host_ip_cache = await resolve_asn_batch_online_async(list(host_to_resolve), cache_path=cache_path)
        ip_cache.update(host_ip_cache)
        host_unrecorded = _collect_unrecorded(host_ip_cache, False, persistent_cache)
        if host_unrecorded:
            log.info("【质检在线反查】多跳入口发现 %d 个未收录 ASN，执行权威自动入库...", len(host_unrecorded))
            auto_enrich_and_save_asns(list(host_unrecorded.values()))
        persistent_cache = load_ip_cache(filepath=cache_path)

    calibrated_ips: set[str] = set()
    net_stats: dict[str, int] = {}

    for r in survivors:
        curr_country = r.get("country", "").strip()
        curr_egress = r.get("egress_ip", "").strip()
        host_ip = r.get("host", "").strip()
        target_ip = curr_egress or host_ip

        if target_ip:
            auth_asn, auth_isp = _lookup_authoritative(target_ip)
            is_warp_egress = bool(
                curr_egress
                and host_ip
                and curr_egress != host_ip
                and (is_cloudflare_ip(curr_egress) or is_cloudflare_asn_or_isp(auth_asn, auth_isp))
            )

            chosen_asn, chosen_isp = auth_asn, auth_isp
            if is_warp_egress:
                # 第三方 VPS 挂载 WARP 出站时，保留真实入口 VPS ASN（避免被出口 AS13335 覆盖后连坐剔除）
                host_asn, host_isp = _lookup_authoritative(host_ip)
                if host_asn:
                    chosen_asn, chosen_isp = host_asn, host_isp
                else:
                    existing_asn = str(r.get("asn") or "").strip()
                    existing_isp = str(r.get("isp") or "").strip()
                    if existing_asn and not is_cloudflare_asn_or_isp(existing_asn, existing_isp):
                        chosen_asn, chosen_isp = "", ""

            if chosen_asn:
                fmt_asn, norm_isp, norm_nt = _normalize_asn_fields(chosen_asn, chosen_isp)
                r["asn"] = fmt_asn
                r["isp"] = norm_isp
                r["net_type"] = norm_nt

            if not curr_country:
                c_code = ""
                if target_ip in persistent_cache:
                    c_code = persistent_cache[target_ip].get("country", "")
                if c_code:
                    r["country"] = c_code

            if not curr_egress or not is_valid_public_ip(curr_egress):
                if target_ip in persistent_cache and persistent_cache[target_ip].get("resolved_ip"):
                    r["egress_ip"] = persistent_cache[target_ip]["resolved_ip"]
                elif is_valid_public_ip(target_ip):
                    r["egress_ip"] = target_ip

        if r.get("asn"):
            fmt_asn, norm_isp, norm_nt = _normalize_asn_fields(r.get("asn", ""), r.get("isp", ""))
            r["asn"] = fmt_asn
            r["isp"] = norm_isp
            r["net_type"] = norm_nt
        else:
            r["net_type"] = classify_asn("", "")

        # 仅依据 ip_cache 自身已校验 ASN 重新校准 net_type，绝不用行上预填值反写覆写缓存
        for cache_key in (target_ip, host_ip):
            if cache_key and cache_key in persistent_cache and cache_key not in calibrated_ips:
                calibrated_ips.add(cache_key)
                c_item = persistent_cache[cache_key]
                c_asn_val = str(c_item.get("asn") or "").strip()
                c_isp_val = str(c_item.get("isp") or "").strip()
                if c_asn_val:
                    c_fmt_asn, c_norm_isp, c_norm_nt = _normalize_asn_fields(c_asn_val, c_isp_val)
                    c_item["asn"] = c_fmt_asn
                    c_item["isp"] = c_norm_isp
                    c_item["net_type"] = c_norm_nt
                else:
                    c_item["net_type"] = classify_asn("", "")

        nt = r.get("net_type", "datacenter")
        net_stats[nt] = net_stats.get(nt, 0) + 1

    try:
        save_ip_cache(persistent_cache, filepath=cache_path, compact=True)
    except Exception as e:
        log.debug("保存同步后的 ip_cache 失败: %s", e)

    return net_stats


def save_proxies_data(
    survivors: list[dict],
    txt_path: str = PROXIES_TXT,
    csv_path: str = PROXIES_CSV,
    proxies_dir: str = PROXIES_DIR,
):
    """
    保存质检幸存节点：
    按 (协议顺序, fail_count 升序, delay_ms 升序) 排序，确保在 CSV 与 TXT 中各协议严格分块独立，绝不交错混杂。
    覆写 proxies.txt 与 proxies.csv，并按协议独立拆分保存至 proxies/ 子目录（包含 .txt, .csv, .json 纯净单协议版）。
    """
    PROTO_ORDER = ["socks5", "http", "https", "turn", "turns", "sstp"]

    def _sort_key(r):
        proto = (r.get("proto") or "").strip().lower()
        p_idx = PROTO_ORDER.index(proto) if proto in PROTO_ORDER else len(PROTO_ORDER)
        fc = safe_int(r.get("fail_count"), 0)
        dms = safe_int(r.get("delay_ms"), 0)
        # 0 delay 视作未测通或失败，排在后面
        if dms <= 0:
            dms = 99999
        return (p_idx, fc, dms)

    survivors.sort(key=_sort_key)

    # 写入 proxies.txt (纯文本 URL 清单，按协议分段归类；原子写入防截断)
    formatted_txt = format_proxies_txt(survivors)
    atomic_write_text(txt_path, formatted_txt, encoding="utf-8")
    log.info("已按协议分段覆写保存 %s: %d 个高可用节点", txt_path, len(survivors))

    # 按协议拆分独立文件至 data/proxies/ 子目录 (.txt, .csv, .json)
    proto_counts = save_proxies_by_protocol(survivors, proxies_dir)
    log.info("已在 %s/ 目录下同步覆写 %d 个独立协议文件 (.txt/.csv/.json): %s", proxies_dir, len(proto_counts), proto_counts)

    # 写入 proxies.csv (完整元数据表，按协议分块严格隔离，不混杂；原子写入防截断)
    save_proxies_csv(survivors, csv_path=csv_path)


# ---------- Telegram 通知 ----------


def send_proxies_notification(
    total: int,
    pass_count: int,
    fail_count: int,
    eliminated: int,
    survivors: int,
    avg_delay: int,
    proto_stats: dict,
    concurrency: int,
    max_fails: int,
    elapsed: float,
    fail_1: int = 0,
    fail_2: int = 0,
    buf_new: int = 0,
    buf_rec: int = 0,
    net_stats: dict | None = None,
):
    """发送独立的 SOCKS5 代理质检报告卡片"""
    token = TG_BOT_TOKEN
    chat_id = TG_CHAT_ID
    if not token or not chat_id:
        log.info("未配置 TG_BOT_TOKEN 或 TG_CHAT_ID，跳过独立卡片推送")
        return

    bjt = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
    div = "━━━━━━━━━━━━━━━━━━━━"

    proto_lines = []
    for proto, stat in sorted(proto_stats.items()):
        proto_lines.append(f"   • {proto.upper()}: {stat['alive']} 存活 / {stat['total']} 总量")
    proto_str = "\n".join(proto_lines)

    net_lines = []
    if net_stats:
        type_labels = {
            "isp": "🏠 原生家宽",
            "datacenter": "🏢 数据中心",
            "business": "💼 商业专线",
            "education": "🎓 教育网",
            "government": "🏛️ 政府机构",
        }
        for k, count in sorted(net_stats.items(), key=lambda x: -x[1]):
            lbl = type_labels.get(k, k.upper())
            net_lines.append(f"{lbl} {count}")
    net_str = f"\n🌐 <b>网络属性</b>：{' · '.join(net_lines)}" if net_lines else ""

    elim_str = f"<code>{eliminated}</code> 条 (连续失败 ≥ {max_fails} 次)" if eliminated > 0 else "无 (全部在存活阈值内)"
    buffer_badge = format_buffer_badge(fail_count, buf_new=buf_new, buf_rec=buf_rec, f1=fail_1, f2=fail_2)
    status_str = f"✅ {pass_count} 存活{buffer_badge}"

    message = (
        f"🚀 <b>SOCKS5 / 通用代理连通性质检完成</b>\n"
        f"{div}\n"
        f"📅 <b>时间</b>：{bjt} (北京时间)\n"
        f"📫 <b>可用代理</b>：<code>{survivors}</code> 个 ({status_str})\n"
        f"⚡ <b>存活均延</b>：<code>{avg_delay}ms</code>\n"
        f"🗑️ <b>淘汰死节点</b>：{elim_str}\n"
        f"📊 <b>协议分布</b>：\n{proto_str}"
        f"{net_str}\n"
        f"{div}\n"
        f"⚙️ <b>检测规格</b>：多协议全链路穿透 · {concurrency} 并发\n"
        f"⏱️ <b>质检耗时</b>：{elapsed:.1f}s\n"
    )

    try:
        send_tg_message(message, token=token, chat_id=chat_id, tag="proxies-verify")
    except Exception as e:
        log.warning("发送 Telegram 消息时出现异常: %s", e)


# ---------- 主流程 ----------

async def async_main(args):
    t_start = time.time()
    rows = load_proxies_data(PROXIES_TXT, PROXIES_CSV, proxies_dir=PROXIES_DIR)
    cache_path = _ip_cache_path()
    init_cache, _ = await asyncio.to_thread(
        rescue_mislabeled_cloudflare_rows,
        rows,
        load_ip_cache(filepath=cache_path),
        True,
        cache_path,
    )
    filtered_rows = [r for r in rows if not is_cloudflare_node(r, init_cache)]
    cf_init_dropped = len(rows) - len(filtered_rows)
    if cf_init_dropped > 0:
        log.info("[通用代理 CF 拦截] 前置拒收 %d 个 Cloudflare 入口节点", cf_init_dropped)
        rows = filtered_rows
        if not rows:
            save_proxies_data([], PROXIES_TXT, PROXIES_CSV, proxies_dir=PROXIES_DIR)
            log.info("剔除 Cloudflare 入口后已清空通用代理产物，流程结束")
            return
    total = len(rows)
    if total == 0:
        log.warning("未加载到任何待检代理节点，流程结束")
        return

    # 乱序执行，打散同目标并发
    random.shuffle(rows)

    sem = asyncio.Semaphore(args.concurrency)
    completed = 0
    pass_count = 0
    fail_count = 0
    min_delay = 99999
    local_done_cnt = 0
    local_wall_s = 0.0
    worker_done_cnt = 0
    worker_wall_s = 0.0
    t_probe_start = 0.0

    proto_stats = {}
    reasons_counter: dict[str, int] = defaultdict(int)

    h_to = getattr(args, "http_probe_timeout", HTTP_PROBE_TIMEOUT)
    h_lat = getattr(args, "http_max_latency", HTTP_MAX_LATENCY_MS)
    h_mf = getattr(args, "http_max_fails", HTTP_MAX_FAILS)

    log.info(
        "开始并发质检代理连通性: 共 %d 条 | 并发: %d | 超时: %.1fs (HTTP专属: %.1fs, 延迟上限: %dms) | 淘汰阈值: 连续失败 >= %d 次 (HTTP专属: >= %d 次)",
        total,
        args.concurrency,
        args.timeout,
        h_to,
        h_lat,
        args.max_fails,
        h_mf,
    )

    # 全局显式初始化 _old_fc，确保异常提前返回或空跑时不遗留未定义状态
    for r in rows:
        r.setdefault("_old_fc", safe_int(r.get("fail_count"), 0))

    cf_endpoint = normalize_endpoint(getattr(args, "cf_check_endpoint", CF_CHECK_ENDPOINT))
    cf_token = getattr(args, "cf_check_token", "").strip() or CF_CHECK_TOKEN
    cf_concurrency = getattr(args, "cf_concurrency", CF_CONCURRENCY)
    cf_executor = None
    cf_sem = None
    if cf_endpoint:
        # 质检启动前对 Worker 端点进行单次健康探针校验，若端点自身不可达则全局安全熔断降级
        is_worker_ok = await asyncio.to_thread(check_cf_worker_health, cf_endpoint, 6.0, cf_token)
        if is_worker_ok:
            cf_executor = get_cf_check_executor(max_workers=cf_concurrency)
            cf_sem = asyncio.Semaphore(max(1, cf_concurrency))
            log.info(
                "🚀 启用 Cloudflare Worker 独占直连穿透鉴真端点 (SSTP 全隧道鉴真): %s (专用并发: %d)",
                cf_endpoint,
                cf_concurrency,
            )
        else:
            log.warning(
                "⚠️ Cloudflare Worker 端点 [%s] 健康探针失败 (不可达/响应异常)，本轮将全局熔断降级为本地轻量握手探测（SSTP 全隧道探测暂不可用）",
                cf_endpoint,
            )
            cf_endpoint = ""
    else:
        log.info("未配置外部检测端点 (CF_CHECK_ENDPOINT 留空)，采用本地解析轻量直连（无外部依赖）")

    async def _worker(r):
        nonlocal completed, pass_count, fail_count, min_delay
        nonlocal local_done_cnt, local_wall_s, worker_done_cnt, worker_wall_s
        host = r.get("host", "")
        port = r.get("port", 0)
        lock_key = f"{host}:{port}"
        proto_lower = (r.get("proto") or "socks5").lower()
        uses_cf_worker = bool(cf_endpoint) and proto_lower == "sstp"
        if uses_cf_worker:
            res = await probe_single(
                r,
                sem=None,
                timeout=args.timeout,
                http_timeout=args.http_timeout,
                sstp_timeout=args.sstp_timeout,
                cf_check_endpoint=cf_endpoint,
                cf_executor=cf_executor,
                http_probe_timeout=h_to,
                http_max_latency_ms=h_lat,
                max_fails=args.max_fails,
                http_max_fails=h_mf,
                fallback_sem=sem,
                cf_sem=cf_sem,
                keyed_lock_key=lock_key,
                cf_check_token=cf_token,
            )
            worker_done_cnt += 1
            worker_wall_s = max(worker_wall_s, time.monotonic() - t_probe_start)
        else:
            async with sem:
                async with get_keyed_lock(lock_key):
                    res = await probe_single(
                        r,
                        sem=None,
                        timeout=args.timeout,
                        http_timeout=args.http_timeout,
                        sstp_timeout=args.sstp_timeout,
                        cf_check_endpoint=cf_endpoint,
                        cf_executor=cf_executor,
                        http_probe_timeout=h_to,
                        http_max_latency_ms=h_lat,
                        max_fails=args.max_fails,
                        http_max_fails=h_mf,
                    )
            local_done_cnt += 1
            local_wall_s = max(local_wall_s, time.monotonic() - t_probe_start)
        completed += 1

        proto = res.get("proto", "unknown")
        if proto not in proto_stats:
            proto_stats[proto] = {"total": 0, "alive": 0}
        proto_stats[proto]["total"] += 1

        if res.get("is_alive"):
            pass_count += 1
            proto_stats[proto]["alive"] += 1
            dms = res.get("delay_ms", 0)
            if dms > 0 and dms < min_delay:
                min_delay = dms
        else:
            fail_count += 1

        st = res.get("status") or ("alive" if res.get("is_alive") else "fail")
        reasons_counter[st] += 1

        if completed % 1000 == 0 or completed == total:
            pct = (completed / total) * 100
            min_str = f"{min_delay}ms" if min_delay < 99999 else "-"
            log.info(
                "[通用代理 质检进度] %d/%d (%.1f%%) - 存活: %d 个 (延迟最低: %s)",
                completed,
                total,
                pct,
                pass_count,
                min_str,
            )
        return res

    t_probe_start = time.monotonic()
    tasks = [_worker(r) for r in rows]
    results = await asyncio.gather(*tasks)

    # 二阶段批量补全与重裁决：针对 SSTP Worker 探测发现的未收录出口 ASN，统一入库并刷新属性与画像
    worker_pending_rows = [r for r in results if r.get("_worker_exit")]
    if worker_pending_rows:
        worker_unrecorded_map: dict[str, dict] = {}
        for r in worker_pending_rows:
            w_exit = r.get("_worker_exit") or {}
            c_asn = w_exit.get("clean_asn", "")
            c_isp = w_exit.get("clean_isp", "")
            e_ip = w_exit.get("exit_ip", "") or r.get("host", "")
            if c_asn and not is_asn_recorded(c_asn):
                if c_asn not in worker_unrecorded_map:
                    worker_unrecorded_map[c_asn] = {"asn": c_asn, "isp": c_isp, "ip": e_ip if is_valid_public_ip(e_ip) else "", "count": 0}
                worker_unrecorded_map[c_asn]["count"] = worker_unrecorded_map[c_asn].get("count", 0) + 1
        if worker_unrecorded_map:
            log.info("【Worker 出口鉴真】发现 %d 个未收录出口 ASN，执行批量权威探针入库与二次准入裁决...", len(worker_unrecorded_map))
            auto_enrich_and_save_asns(list(worker_unrecorded_map.values()))

        for r in worker_pending_rows:
            w_exit = r.pop("_worker_exit", None) or {}
            mode = w_exit.get("mode")
            c_asn = w_exit.get("clean_asn", "")
            c_isp = ASN_TO_PROVIDER.get(c_asn, "") or w_exit.get("clean_isp", "") or ASN_DATABASE_ASN_TO_ISP.get(c_asn, "")
            e_ip = w_exit.get("exit_ip", "")
            c_code = w_exit.get("c_code", "")
            host = r.get("host", "")
            if mode == "sstp" and c_asn:
                n_type = classify_asn(c_asn, c_isp)
                r["asn"] = format_asn_isp(c_asn, c_isp)
                r["isp"] = c_isp
                r["net_type"] = n_type
                if host:
                    r["_cache_update"] = {
                        "host": host,
                        "entry": {
                            "asn": c_asn,
                            "isp": c_isp,
                            "net_type": n_type,
                            "country": c_code,
                            "resolved_ip": e_ip,
                        },
                    }

        # 刷新二次准入裁决后的全局汇总统计
        pass_count = 0
        fail_count = 0
        proto_stats.clear()
        reasons_counter.clear()
        for res in results:
            p = res.get("proto", "unknown")
            if p not in proto_stats:
                proto_stats[p] = {"total": 0, "alive": 0}
            proto_stats[p]["total"] += 1
            if res.get("is_alive"):
                pass_count += 1
                proto_stats[p]["alive"] += 1
            else:
                fail_count += 1
            st = res.get("status") or ("alive" if res.get("is_alive") else "fail")
            reasons_counter[st] += 1

    sorted_reasons = sorted(reasons_counter.items(), key=lambda x: x[1], reverse=True)
    reason_summary = ", ".join(f"{k}: {v}" for k, v in sorted_reasons)
    proto_summary = ", ".join(
        f"{p}: 存活 {d['alive']}/{d['total']} ({(d['alive']/d['total']*100) if d['total'] else 0:.1f}%)"
        for p, d in sorted(proto_stats.items())
    )
    log.info(
        "[通用代理 质检] 校验完成: 共 %d 条 | 存活通过 %d 条 (%.1f%%), 失败标记 %d 条",
        total, pass_count, (pass_count / total * 100) if total else 0, fail_count,
    )
    log.info("[通用代理 质检] 探测原因汇总: %s", reason_summary)
    log.info("[通用代理 质检] 协议分布明细: %s", proto_summary)

    _log_and_clear_worker_diagnostics(
        results,
        cf_concurrency=cf_concurrency,
        local_done_cnt=local_done_cnt,
        local_wall_s=local_wall_s,
        worker_done_cnt=worker_done_cnt,
        worker_wall_s=worker_wall_s,
    )

    # 沉淀本轮质检提取出的出口 IP 与域名网络画像至持久化 ip_cache (待最终落盘后统一修剪孤儿记录)
    cache_updates = [r.get("_cache_update") for r in results if r.get("_cache_update")]
    if cache_updates:
        persistent_cache = load_ip_cache(filepath=_ip_cache_path())
        added_dc = 0
        added_isp = 0
        for upd in cache_updates:
            h = upd.get("host")
            entry = upd.get("entry")
            if not (h and entry):
                continue
            res_ip = entry.get("resolved_ip")
            # 1. 出口 IP (res_ip) 永远记录该出口节点自身的真实网络画像
            if res_ip and is_valid_public_ip(res_ip):
                exit_entry = {
                    "asn": entry.get("asn", ""),
                    "isp": entry.get("isp", ""),
                    "net_type": entry.get("net_type", ""),
                    "country": entry.get("country", ""),
                }
                old_nt = (persistent_cache.get(res_ip) or {}).get("net_type")
                new_nt = exit_entry.get("net_type")
                if new_nt == "datacenter" and old_nt != "datacenter":
                    added_dc += 1
                elif new_nt != "datacenter" and old_nt != new_nt:
                    added_isp += 1
                persistent_cache[res_ip] = exit_entry

            # 2. 入口 (h)：区分域名与 IP 字面量，严禁将出口 ASN 强行写盖入口 IP
            if not is_valid_public_ip(h):
                # h 为域名：合法 DoH/DNS 解析，记录 resolved_ip 映射
                persistent_cache[h] = entry
            elif not res_ip or h == res_ip:
                # h 为 IP 且与出口相同 (单跳直连)：正常写入
                old_nt = (persistent_cache.get(h) or {}).get("net_type")
                new_nt = entry.get("net_type")
                if new_nt == "datacenter" and old_nt != "datacenter":
                    added_dc += 1
                elif new_nt != "datacenter" and old_nt != new_nt:
                    added_isp += 1
                persistent_cache[h] = {
                    "asn": entry.get("asn", ""),
                    "isp": entry.get("isp", ""),
                    "net_type": entry.get("net_type", ""),
                    "country": entry.get("country", ""),
                }
            else:
                # h 为 IP 且 h != res_ip (多跳/隧道代理)：
                # 严禁将出口 ASN 赋给入口 IP！保持 h 自身物理画像不受污染
                pass
        save_ip_cache(persistent_cache, filepath=_ip_cache_path())
        log.info(
            "【持久化 IP 缓存】本轮检测新增/更新出口画像 %d 个 (机房画像 +%d, 家宽/专线 +%d)，当前缓存库 %d 条",
            len(cache_updates),
            added_dc,
            added_isp,
            len(persistent_cache),
        )

    # 识别因外部源机房准入策略被拒收的节点（与物理超时的死节点严格解耦，绝不写入墓地）
    def _is_ext_datacenter(r) -> bool:
        src_val = str(r.get("source") or "").strip()
        if not is_channel_or_user_source(src_val):
            nt_check = str(r.get("net_type") or "").strip().lower()
            if not nt_check:
                c_code = _extract_asn_code(r.get("asn"), r.get("isp"))
                nt_check = classify_asn(c_code, r.get("isp", "")) if c_code else ""
            if nt_check == "datacenter":
                return True
        return False

    # 幸存者筛选（支持按协议分流淘汰阈值：HTTP 专属严格阈值，其余协议维持 max_fails 缓冲容错）
    def _is_survivor(r):
        if _is_ext_datacenter(r):
            return False
        proto = (r.get("proto") or "").lower()
        fc = safe_int(r.get("fail_count"), 0)
        eff_mf = h_mf if proto == "http" else args.max_fails
        return fc < eff_mf

    survivors = [r for r in results if _is_survivor(r)]
    dc_rejected_all = sum(1 for r in results if _is_ext_datacenter(r))
    dead_nodes = [r for r in results if not _is_survivor(r) and not _is_ext_datacenter(r)]
    eliminated = len(dead_nodes)

    if dead_nodes or dc_rejected_all > 0:
        log.info("[通用代理 淘汰] 剔除 %d 条达到淘汰阈值的死节点 (HTTP专属: >= %d 次, 其余协议: >= %d 次; 另拒收外部机房节点 %d 条)", len(dead_nodes), h_mf, args.max_fails, dc_rejected_all)
    else:
        log.info("[通用代理 淘汰] 本次无节点达到淘汰阈值")

    # 补全出口 IP 对应的 ASN 与网络属性打标
    net_stats = await enrich_proxies_metadata(survivors, cache_path=_ip_cache_path())

    # 准入安全兜底：过滤打标后确认属于 Cloudflare 入口的节点，或非频道/非用户外部来源的机房 (datacenter) 节点
    post_cache = load_ip_cache(filepath=_ip_cache_path())
    cf_dropped = 0
    ext_dc_dropped = 0
    clean_survivors = []
    for r in survivors:
        if is_cloudflare_node(r, post_cache):
            cf_dropped += 1
            continue
        src_val = str(r.get("source") or "").strip()
        nt_val = str(r.get("net_type") or "").strip().lower()
        if not is_channel_or_user_source(src_val) and nt_val == "datacenter":
            ext_dc_dropped += 1
            continue
        clean_survivors.append(r)
    if cf_dropped > 0 or ext_dc_dropped > 0:
        if cf_dropped > 0:
            log.info("[通用代理 CF 拦截] 剔除 %d 个 Cloudflare 入口节点", cf_dropped)
        if ext_dc_dropped > 0:
            log.info("[通用代理 准入控制] 剔除 %d 个外部来源的机房 (datacenter) 节点", ext_dc_dropped)
        survivors = clean_survivors
        net_stats = {}
        for r in survivors:
            nt = r.get("net_type") or "datacenter"
            net_stats[nt] = net_stats.get(nt, 0) + 1
    log.info("[通用代理 网络属性] %s", net_stats)

    survivors_len = len(survivors)
    pass_count = sum(1 for r in survivors if r.get("is_alive"))
    buffered_fail_count = max(0, survivors_len - pass_count)
    survivor_proto_stats: dict[str, dict[str, int]] = {}
    for r in survivors:
        p_key = r.get("proto", "unknown")
        if p_key not in survivor_proto_stats:
            survivor_proto_stats[p_key] = {"total": 0, "alive": 0}
        survivor_proto_stats[p_key]["total"] += 1
        if r.get("is_alive"):
            survivor_proto_stats[p_key]["alive"] += 1

    proxies_f1 = sum(1 for r in survivors if safe_int(r.get("fail_count"), 0) == 1)
    proxies_f2 = sum(1 for r in survivors if safe_int(r.get("fail_count"), 0) == 2)
    proxies_buf_new = sum(
        1 for r in survivors
        if not r.get("is_alive") and safe_int(r.get("_old_fc"), 0) == 0
    )
    proxies_buf_rec = sum(
        1 for r in survivors
        if r.get("is_alive") and safe_int(r.get("_old_fc"), 0) > 0
    )

    # 仅统计最终幸存且本次实测存活节点的网络延迟（排除处于缓冲期但本次已连通失败节点的旧延迟）
    alive_delays = [
        int(r.get("delay_ms", 0))
        for r in survivors
        if r.get("is_alive") and safe_int(r.get("delay_ms"), 0) > 0
    ]
    avg_delay = int(sum(alive_delays) / len(alive_delays)) if alive_delays else 0

    save_proxies_data(survivors, PROXIES_TXT, PROXIES_CSV, proxies_dir=PROXIES_DIR)
    if dead_nodes:
        dead_keys = [
            canonical_key(r.get("host", ""), r.get("port", 0))
            for r in dead_nodes
            if r.get("host") and safe_int(r.get("port"), 0) > 0
        ]
        newly_tombstoned = record_tombstone(dead_keys)
        log.info("[通用代理 墓地] 已登记 %d 个淘汰死节点至墓地冷却库 (新增: %d 个, 隔离期 7 天)", len(dead_keys), newly_tombstoned)
    prune_ip_cache(filepath=_ip_cache_path())

    elapsed = time.time() - t_start
    log.info("通用代理连通性质检执行完毕，总耗时 %.2f 秒 (✅ 存活: %d | 均延: %dms | ⚠️ 缓冲: %d [新增: %d, 取消恢复: %d])", elapsed, pass_count, avg_delay, buffered_fail_count, proxies_buf_new, proxies_buf_rec)

    # 若存在 tg_fetch 暂存的抓取统计，将通用代理质检结果并入其中，由后续统一卡片推送
    fetch_stats_file = os.path.join(DATA_DIR, ".fetch_stats.json")
    has_fetch_stats = os.path.isfile(fetch_stats_file)
    if has_fetch_stats:
        try:
            with open(fetch_stats_file, "r", encoding="utf-8") as f:
                stats = json.load(f)
            stats["proxies_verified"] = True
            stats["proxies_total"] = total
            stats["proxies_pass"] = pass_count
            stats["proxies_fail"] = buffered_fail_count
            stats["proxies_fail_1"] = proxies_f1
            stats["proxies_fail_2"] = proxies_f2
            stats["proxies_buf_new"] = proxies_buf_new
            stats["proxies_buf_rec"] = proxies_buf_rec
            stats["proxies_eliminated"] = eliminated
            stats["proxies_survivors"] = survivors_len
            stats["proxies_avg_delay_ms"] = avg_delay
            stats["proxies_elapsed"] = elapsed
            stats["proxies_proto_breakdown"] = survivor_proto_stats
            stats["proxies_net_stats"] = net_stats
            stats["proxies_max_fails"] = args.max_fails
            stats["proxies_http_max_fails"] = h_mf
            atomic_write_json(fetch_stats_file, stats)
            log.info("已将通用代理质检统计写入 %s (并入统一卡片)", fetch_stats_file)
        except Exception as e:
            log.warning("写入 %s 失败: %s", fetch_stats_file, e)

    if not args.no_notify and not has_fetch_stats:
        send_proxies_notification(
            total=total,
            pass_count=pass_count,
            fail_count=buffered_fail_count,
            eliminated=eliminated,
            survivors=survivors_len,
            avg_delay=avg_delay,
            proto_stats=survivor_proto_stats,
            concurrency=args.concurrency,
            max_fails=args.max_fails,
            elapsed=elapsed,
            fail_1=proxies_f1,
            fail_2=proxies_f2,
            buf_new=proxies_buf_new,
            buf_rec=proxies_buf_rec,
            net_stats=net_stats,
        )
    else:
        log.info("已并入流水线或指定了 --no-notify，跳过独立卡片推送")


async def enrich_existing_proxies_file(
    csv_path: str = PROXIES_CSV,
    txt_path: str = PROXIES_TXT,
    proxies_dir: str = PROXIES_DIR,
):
    """仅对现有 proxies.csv 执行 ASN、ISP 与网络属性全量补全与保存，跳过主动网络连通性探测"""
    if not os.path.isfile(csv_path):
        log.warning("CSV 文件不存在: %s", csv_path)
        return
    rows = []
    with open(csv_path, "r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for r in reader:
            url = (r.get("url") or "").strip()
            if not url:
                continue
            parsed = parse_proxy_url(url)
            if not parsed:
                continue
            item = dict(r)
            item.setdefault("user", parsed.get("user", ""))
            item.setdefault("pwd", parsed.get("pwd", ""))
            item["host"] = parsed["host"]
            item["port"] = parsed["port"]
            item["proto"] = parsed["proto"]
            item["fail_count"] = safe_int(r.get("fail_count"), 0)
            item["delay_ms"] = safe_int(r.get("delay_ms"), 0)
            rows.append(item)

    log.info("【全量 ASN 补全模式】从 %s 读取到 %d 个现有节点", csv_path, len(rows))
    cache_path = os.path.join(os.path.dirname(os.path.abspath(csv_path)), "ip_cache.json")
    rescued_cache, _ = await asyncio.to_thread(
        rescue_mislabeled_cloudflare_rows,
        rows,
        load_ip_cache(filepath=cache_path),
        True,
        cache_path,
    )
    net_stats = await enrich_proxies_metadata(rows, cache_path=cache_path)
    disk_final = load_ip_cache(filepath=cache_path)
    final_cache = {**(rescued_cache or {}), **(disk_final or {})}
    rows = [r for r in rows if not is_cloudflare_node(r, final_cache)]
    log.info("【全量 ASN 补全模式】完成网络属性画像打标: %s (剔除 CF 后保留 %d 个)", net_stats, len(rows))
    save_proxies_data(rows, txt_path=txt_path, csv_path=csv_path, proxies_dir=proxies_dir)
    log.info("【全量 ASN 补全模式】数据已全部保存覆写完毕！")


def main():
    global CF_CONCURRENCY
    parser = argparse.ArgumentParser(description="多协议通用代理连通性质检与淘汰引擎")
    parser.add_argument("--concurrency", type=int, default=CONCURRENCY, help=f"并发探测协程数 (默认 {CONCURRENCY})")
    parser.add_argument(
        "--cf-concurrency",
        type=int,
        default=CF_CONCURRENCY,
        help=f"Cloudflare Worker 质检专用并发线程数 (默认 {CF_CONCURRENCY})",
    )
    parser.add_argument("--max-fails", type=int, default=MAX_FAILS, help=f"连续失败淘汰阈值 (默认 {MAX_FAILS})")
    parser.add_argument(
        "--http-max-fails",
        type=int,
        default=HTTP_MAX_FAILS,
        help=f"明文 HTTP 协议专属淘汰阈值 (默认 {HTTP_MAX_FAILS}，失败即淘汰，杜绝低质僵尸节点积压占用资源)",
    )
    parser.add_argument("--strict", action="store_true", help="极致纯净模式 (只要失败 1 次立即剔除，等价于 --max-fails 1 --http-max-fails 1)")
    parser.add_argument("--timeout", type=float, default=TIMEOUT, help=f"单节点握手超时秒数 (默认 {TIMEOUT})")
    parser.add_argument("--http-timeout", type=float, default=HTTP_TIMEOUT, help=f"单节点 HTTP 穿透校验超时秒数 (默认 {HTTP_TIMEOUT})")
    parser.add_argument(
        "--http-probe-timeout",
        type=float,
        default=HTTP_PROBE_TIMEOUT,
        help=f"明文 HTTP 协议握手与穿透专属严格超时秒数 (默认 {HTTP_PROBE_TIMEOUT})",
    )
    parser.add_argument(
        "--http-max-latency",
        type=int,
        default=HTTP_MAX_LATENCY_MS,
        help=f"明文 HTTP 协议最大允许延迟毫秒数，超出直接淘汰 (默认 {HTTP_MAX_LATENCY_MS})",
    )
    parser.add_argument("--sstp-timeout", type=float, default=SSTP_TIMEOUT, help=f"SSTP 协议专属握手超时秒数 (默认 {SSTP_TIMEOUT})")
    parser.add_argument(
        "--cf-check-endpoint",
        type=str,
        default=CF_CHECK_ENDPOINT,
        help="Cloudflare Workers 代理检测端点 (用于 SSTP 真实出口与链路鉴真，默认留空不执行外部检测，需自行部署 CF-Workers-CheckSocks5)",
    )
    parser.add_argument(
        "--cf-check-token",
        type=str,
        default=CF_CHECK_TOKEN,
        help="Cloudflare Workers 代理检测端点鉴权 Token (Bearer，默认读取 CF_CHECK_TOKEN / AUTH_TOKEN)",
    )
    parser.add_argument("--no-notify", action="store_true", help="静默模式，不单独发送 Telegram 质检通知")
    parser.add_argument("--enrich-only", action="store_true", help="仅对现有 proxies.csv 补全 ASN 与网络属性打标，跳过网络连通性探测")
    args = parser.parse_args()

    # 显式将解析出的 CLI 参数同步回模块全局变量，确保各层级与直接引用处保持一致
    CF_CONCURRENCY = args.cf_concurrency

    if args.enrich_only:
        log.info("🚀 启动 --enrich-only 模式：仅补全数据画像，跳过连通性测试")
        asyncio.run(enrich_existing_proxies_file())
        return

    if args.strict:
        args.max_fails = 1
        args.http_max_fails = 1
        log.info("🔥 启用了 --strict 【极致纯净模式】，全协议淘汰阈值强制设为 1")

    try:
        asyncio.run(async_main(args))
    finally:
        shutdown_cf_check_executor(wait=True)
        shutdown_dns_executor(wait=True)


if __name__ == "__main__":
    main()
