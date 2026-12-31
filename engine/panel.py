"""
Data Maskit 控制面板 - 本地 Flask 服务

由桌面壳（Tauri）作为 sidecar 拉起，也可手动运行：
    python engine/panel.py            # 源码态
    MaskitEngine.exe                  # 打包态
浏览器访问 http://127.0.0.1:5801
管：启停本地显式代理 / 配置站点敏感词 / 实时日志 / 紧急恢复 / 装证书
"""
# Data Maskit — 本地 LLM 敏感信息脱敏代理
# Copyright (C) 2026 TMW
#
# 本程序是自由软件：你可以依据自由软件基金会发布的 GNU Affero 通用公共许可证
# （版本 3）条款重新分发和/或修改它。
# 本程序基于「希望有用」的目的分发，但不附带任何担保；亦无对适销性或特定用途
# 适用性的默示担保。详见 GNU Affero 通用公共许可证。
# 你应已随本程序收到一份 GNU AGPL 副本；若无，见 <https://www.gnu.org/licenses/>。
import os as _early_os

# OpenBLAS 线程池预分配内存收敛：onnxruntime 推理走自带 MLAS，不依赖 OpenBLAS 多线程。
# 放在最前面确保早于任何 numpy 懒加载；支持 MASKIT_OPENBLAS_THREADS 显式覆盖。
if _early_os.environ.get("MASKIT_OPENBLAS_THREADS"):
    _early_os.environ["OPENBLAS_NUM_THREADS"] = _early_os.environ["MASKIT_OPENBLAS_THREADS"]
else:
    _early_os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

__version__ = '0.25.0-beta.3'
import ipaddress
import json
import codecs
import copy
import hashlib
import onboarding
import logging
import math
import io
import tempfile
import uuid
import zipfile
import base64
import xml.etree.ElementTree as ET
import os
import platform
import re
import sys
import secrets
import atexit
import signal
import time
import socket
import shlex
import subprocess
import threading
import webbrowser
import zlib
from pathlib import Path
from collections import deque
from urllib.parse import urlparse, urlsplit, unquote
from flask import Flask, request, jsonify, make_response, send_file, g
from shield_defaults import (
    DEFAULT_DOMAINS,
    DEFAULT_PATHS,
    DEFAULT_SECRET_PREFIXES,
    DEFAULT_TTL,
    DEFAULT_UPSTREAMS,
    DEFAULT_BUILTIN_RULES,
    DEFAULT_EGRESS_PROXY,
    DEFAULT_COMMAND_BLOCK,
    SUBSCRIPTION_PORT,
    SUBSCRIPTION_RISK_ACK_VERSION,
    is_valid_subscription_risk_ack_version,
    DEFAULT_SUBSCRIPTION_PROFILES,
    DEFAULT_SUBSCRIPTION_PROXY,
    normalize_subscription_proxy_config,
    subscription_mitm_hosts,
    subscription_profile_catalog,
    BUILTIN_RULE_META,
    validate_command_regex,
    parse_egress_proxy,
    egress_proxy_url,
    is_true,
    OPENROUTER_MODELS_URL,
    PRICE_SYNC_INTERVAL_DAYS,
    MODEL_PRICES,
    extract_usage,
    SSEUsageAccumulator,
)
from credential_labels import CREDENTIAL_LABELS, is_credential, set_credential_categories
import inspection
import skill_bundle

# 资源目录（打包后随 exe 发布的只读资源：templates、transparent.py、shield_defaults.py）
# PyInstaller onefire 时为 sys._MEIPASS；开发时为脚本所在目录。
_BUNDLE_ROOT = Path(getattr(sys, "_MEIPASS", None) or Path(__file__).parent.resolve())
# 可写数据目录：config.json、events.sqlite3、logs。
# 优先 LLM_SHIELD_DATA_DIR（测试/子进程数据隔离，transparent.py/event_store.py 同源读取）；
# 打包后按平台规范落盘（见 _default_data_root）；开发时默认脚本目录。
APP_DIR_NAME = "Maskit"          # Windows / macOS 的目录名（有大小写与空格惯例）
APP_DIR_NAME_POSIX = "maskit"    # Linux 的目录名（XDG 惯例全小写）
# 更名前的旧目录名，用于一次性迁移（1.5.66 及以前叫 LLM Shield）
_LEGACY_DIR_NAMES = ("LLMShield", "llmshield")


def _default_data_root() -> Path:
    """跨平台可写数据目录（配置、事件库、日志、崩溃转储）。

    | 平台 | 路径 | 依据 |
    | --- | --- | --- |
    | Windows | `%APPDATA%\\Maskit` | 漫游用户数据的系统约定位置 |
    | macOS | `~/Library/Application Support/Maskit` | Apple File System 编程指南 |
    | Linux | `$XDG_DATA_HOME/maskit`，缺省 `~/.local/share/maskit` | XDG Base Directory |

    为什么不跟安装目录走：装到 Program Files / /Applications 时程序目录对普通
    用户只读；且换目录重装、卸载都不应波及用户配置与历史事件。
    """
    home = Path.home()
    if sys.platform == "win32":
        base = os.environ.get("APPDATA")
        return (Path(base) if base else home / "AppData" / "Roaming") / APP_DIR_NAME
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / APP_DIR_NAME
    base = os.environ.get("XDG_DATA_HOME")
    return (Path(base) if base else home / ".local" / "share") / APP_DIR_NAME_POSIX


def _migrate_legacy_data_root(target: Path) -> None:
    """把更名前的数据目录内容搬到新目录（幂等，只在新目录还没有 config.json 时执行）。

    更名 LLM Shield → Data Maskit 会换掉数据目录名，老用户升级后如果不迁移，
    表现是「配置、客户端、词库、历史统计全没了」——比不改名严重得多。

    判据用「新目录没有 config.json」而不是「新目录不存在」：Tauri 壳在拉起引擎前
    就会往新目录写 engine-stdout.log，目录必然已存在，用存在性判断会导致迁移永不触发。

    逐项 rename 而非整目录 rename：新目录可能已有壳写的日志文件；同名项一律跳过，
    保证「新的赢」，不覆盖任何已有数据。单项失败不影响其余项。
    """
    if (target / "config.json").exists():
        return
    for legacy_name in _LEGACY_DIR_NAMES:
        legacy = target.parent / legacy_name
        if not legacy.is_dir() or not (legacy / "config.json").exists():
            continue
        try:
            target.mkdir(parents=True, exist_ok=True)
            moved = 0
            for item in list(legacy.iterdir()):
                dst = target / item.name
                if dst.exists():
                    continue
                try:
                    item.rename(dst)
                    moved += 1
                except Exception:
                    # 跨盘/占用/权限：单项跳过，旧目录原件保留，可手工搬
                    pass
            if moved:
                # 留一张纸条说明数据去哪了，避免用户回头翻旧目录以为丢了
                try:
                    (legacy / "MOVED.txt").write_text(
                        f"数据已迁移到 {target}\n（更名为 Data Maskit）\n",
                        encoding="utf-8",
                    )
                except Exception:
                    pass
            return
        except Exception:
            # 迁移整体失败不阻断启动：按空目录继续，旧目录原样保留
            return


_env_data_dir = os.environ.get("LLM_SHIELD_DATA_DIR")
if _env_data_dir:
    DATA_ROOT = Path(_env_data_dir)
    DATA_ROOT.mkdir(parents=True, exist_ok=True)
elif getattr(sys, "frozen", False):
    DATA_ROOT = _default_data_root()
    _migrate_legacy_data_root(DATA_ROOT)
    DATA_ROOT.mkdir(parents=True, exist_ok=True)
else:
    DATA_ROOT = Path(__file__).parent.resolve()
os.environ.setdefault("LLM_SHIELD_DATA_DIR", str(DATA_ROOT))
from event_store import (
    DB_PATH,
    LEGACY_JSONL_PATH,
    RETENTION_DAYS as LOG_RETENTION_DAYS,
    INGRESS_VALUES,
    clear_events,
    console_decode,
    fetch_events,
    fetch_event_by_id,
    import_legacy_jsonl_once,
    init_db,
    prune_events,
    append_audit_event,
    enqueue_audit_event,
    enqueue_event,
    flush_audit_queue,
    fetch_audit_events,
    clear_audit_events,
    prune_audit_events,
    today_stats,
    stats_range,
    set_record_plaintext_words,
    fetch_restore_items,
    fetch_sibling_event,
    db_max_event_id,
    _ensure_db,
)
from event_store import (
    LOG_MODE_SUMMARY,
    LOG_MODE_DETAILED,
    set_log_mode as _es_set_log_mode,
    log_trace_state as _es_log_trace_state,
    start_log_trace as _es_start_log_trace,
    stop_log_trace as _es_stop_log_trace,
    effective_log_mode,
    fetch_events_before,
    count_events,
    clear_stats,
    request_mapping_reset as _es_request_mapping_reset,
    mapping_reset_generation as _es_mapping_reset_generation,
)
import audit_engine as audit_eng
ROOT = DATA_ROOT  # 兼容旧引用（CONFIG_PATH/PID_FILE/ENV_BACKUP_PATH 等可写文件）
CONFIG_PATH = DATA_ROOT / "config.json"
SCRIPTS_DIR = _BUNDLE_ROOT  # transparent.py / shield_defaults.py 所在目录（只读资源）
HOSTS_FILE = r"C:\Windows\System32\drivers\etc\hosts"
MARKER = "# LLM-Shield"  # 紧急恢复脚本 scripts/emergency-restore.bat 依赖此标记定位 hosts 块，改动须同步
CA_CERT = Path(os.path.expanduser("~")) / ".mitmproxy" / "mitmproxy-ca-cert.cer"


def _bootstrap_lan_access() -> bool:
    """启动期读 `config.lan_access`，决定默认绑定地址。

    绑定地址在 `app.run` 之前确定、之后无法热改（Flask 是阻塞单进程模型），所以
    这里直接读盘，而不是等 `load_config` —— 那个函数在模块后半段才定义。
    读盘失败（首次启动还没有 config.json / 文件损坏）一律按「仅本机」处理：
    安全开关的失败方向必须是关，绝不能因为配置读不出来就把控制面暴露到局域网。
    """
    try:
        raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        return False
    return isinstance(raw, dict) and bool(raw.get("lan_access"))


_LAN_IPS_CACHE = {"ts": None, "ips": []}


def _lan_ipv4_addresses():
    """本机非回环 IPv4 列表（设置页告诉用户「局域网该用哪个地址」）。

    纯本地系统调用，不出网：UDP connect 只让内核选出口地址，不发送任何数据包。
    缓存 60s——`/api/status` 每 2.5s 被轮询一次，没必要每次都解析一遍网卡。
    """
    now = time.monotonic()
    # 初值是 None 而不是 0.0：`time.monotonic()` 在 Linux 上以开机时刻为零点，
    # 开机 60 s 内启动面板时 `now - 0.0 < 60` 会命中缓存并一直返回空列表，
    # 设置页的「局域网地址」就永远不出现（自引入的边界 bug，别改回 0.0）。
    if _LAN_IPS_CACHE["ts"] is not None and now - _LAN_IPS_CACHE["ts"] < 60:
        return _LAN_IPS_CACHE["ips"]
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127."):
                ips.add(ip)
    except Exception:
        pass
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 80))  # TEST-NET-1：不可路由，仅用于选出口地址
            ip = probe.getsockname()[0]
            if ip and not ip.startswith("127."):
                ips.add(ip)
        finally:
            probe.close()
    except Exception:
        pass
    _LAN_IPS_CACHE["ts"] = now
    _LAN_IPS_CACHE["ips"] = sorted(ips)
    return _LAN_IPS_CACHE["ips"]


def _default_panel_port() -> int:
    """面板端口：默认 5801，可用环境变量 LLM_SHIELD_PANEL_PORT 覆盖（测试/冲突规避）。"""
    try:
        return int(os.environ.get("LLM_SHIELD_PANEL_PORT") or "5801")
    except ValueError:
        return 5801


PANEL_PORT = _default_panel_port()
PROXY_PORT = 5802
PID_FILE = ROOT / "shield.pid"
# mitmdump 启动就绪等待上限：冷启动要加载 transparent.py + 绑定全部 upstream 端口，
# 在弱 CPU（如 NAS/低配云主机）或多 upstream 场景下常需 20s 左右。
# 默认放宽到 60s（端口就绪即提前退出，不影响正常机型速度），并支持环境变量覆盖。
try:
    _START_READY_TIMEOUT = int(os.environ.get("MASKIT_START_READY_TIMEOUT", "60").strip() or "60")
except Exception:
    _START_READY_TIMEOUT = 60
# 订阅通道失败日志的**连续失败阈值**（2026-12-14 降噪）。
#
# 出口代理抖动时 `_subscription_watchdog` 每 5~30s 重建一次 sidecar：旧实现每次
# 失败记「不可用」、每次成功记「已恢复」，真机单日 812 行 —— 用户翻日志只能看到
# 同一句话反复刷屏，反而看不见真正的失败。连续失败到这个次数才记一行
# （配合 watchdog 的 5/10/20/30s 退避 ≈ 1 分钟内暴露），恢复只有在「曾记过失败」
# 时才记，抖动不再产生成对的噪声。
_SUB_LOG_AFTER_FAILURES = 3
ENV_BACKUP_PATH = ROOT / "shield-env-backup.json"
EVENT_LOG_PATH = LEGACY_JSONL_PATH
# 面板监听地址：默认仅本机；设置页「局域网访问」开关（config.lan_access）打开后
# 绑定 0.0.0.0，Docker/无头部署也可用 MASKIT_PANEL_HOST=0.0.0.0 显式指定（环境变量优先）。
_LAN_ACCESS = _bootstrap_lan_access()


def _resolve_bind_host(env_name: str, lan_access: bool) -> str:
    """绑定地址优先级：环境变量 > 局域网开关 > 回环。

    抽成纯函数是为了能直接钉住优先级——错了就是把控制面暴露到网段，
    或者反过来把容器里的正常部署锁死到回环。
    """
    env_val = os.environ.get(env_name, "").strip()
    if env_val:
        return env_val
    return "0.0.0.0" if lan_access else "127.0.0.1"


_DEFAULT_BIND_HOST = _resolve_bind_host("MASKIT_PANEL_HOST", _LAN_ACCESS)
PANEL_HOST = _DEFAULT_BIND_HOST
# 远程模式 = 监听地址不是回环：Host 校验放开、Origin 改为同源校验，
# X-Shield-Token 仍是唯一主防线（面板可改上游/注入头，绝不可免 token）。
REMOTE_MODE = PANEL_HOST not in {"127.0.0.1", "localhost", "::1"}
# 控制面 Origin 校验逃生舱（环境变量，容器/反代场景用）。
# EdgeOne/CDN 回源时 Origin 与源站 scheme://host 不一致会让面板 403，
# 用户连 UI 都进不去，只能靠环境变量在启动前关闭校验（UI 开关见 config.origin_check）。
# 默认关闭：宁可先排查反代透传 X-Forwarded-*，也不要整体关掉 CSRF 防线。
_DISABLE_ORIGIN_CHECK_ENV = os.environ.get("MASKIT_DISABLE_ORIGIN_CHECK", "").strip() == "1"
if _DISABLE_ORIGIN_CHECK_ENV:
    print("[panel] 警告：已设置 MASKIT_DISABLE_ORIGIN_CHECK=1，控制面 Origin 校验已关闭"
          f"（适用于受信任反向代理/CDN 场景）；API 仍受 X-Shield-Token 保护）")
# 配置级 Origin 校验开关（默认开；与 UI 开关 origin_check 同步）。与
# _DISABLE_ORIGIN_CHECK_ENV 是「或」关系：任一关闭即放行。
_origin_check_enabled = True

# ── OCR 组件默认清单地址（面板层注入，不是 ocr_runtime 库层的默认）─────
# 出站红线（AGENTS/SECURITY）：新增对外请求必须默认可控并登记出站清单。这里
# 注入的地址**只在用户干两件事时才会被访问**：设置页点「安装/检查更新」——
# ocr_runtime 的 install/check_update 全部是显式动作触发，组件装完后的识别
# 100% 本机。库层（ocr_runtime._manifest_url）保持纯 env 驱动不变：单测的
# 「无清单必须拒绝」语义不因此被破坏，也不给测试进程埋一个会联网的默认值。
# 环境变量 MASKIT_OCR_MANIFEST_URL 优先（镜像/内网自建清单场景）。
OCR_MANIFEST_DEFAULT_URL = (
    "https://github.com/xiaYuTian11/maskit/releases/download/ocr-runtime/latest-ocr.json")
os.environ.setdefault("MASKIT_OCR_MANIFEST_URL", OCR_MANIFEST_DEFAULT_URL)

# ── 浏览器扩展桥接（Browser Bridge v1）运行时状态 ──────────────────────────
# 与 _origin_check_enabled 同款模式：load_config / save_config 写盘后由
# _sync_runtime_config 原子同步，端点与 guard 不每次读盘。
# ── 扩展协议版本（与产品版本**解耦**）────────────────────────────────
#
# 【为什么不能拿 __version__ 来比】扩展自己的 manifest.version 是 1.0.0，客户端版本与扩展的发布节奏不同步，
# 两者**从来就不同步**（一个是浏览器扩展的发布节奏，一个是桌面 App 的），拿产品版本号
# 做兼容判定必然误报。真正要回答的是「两边对 /api/ext/* 的字段与语义是否一致」，
# 所以另立一个只随**接口契约**变化的整数。
#
# 改动规则：**只在 `/api/ext/*` 的请求/响应结构或语义发生变化时** +1，
# 产品发版、UI 调整、内部重构一律不动它。
# 扩展侧在 shared.js 里声明自己实现的版本（EXT_PROTOCOL_VERSION），两者不等即报警。
EXT_PROTOCOL_VERSION = 1

# ext_token 是 config.json 里第一个**长期**密钥（不随重启轮换），只对下面三个
# 精确白名单端点有效；API_TOKEN 对全部 /api/* 有效（二选一）。
# **精确白名单不用前缀**：否则扩展 token 能打到 /api/config、/api/ext/rotate-token。
_EXT_ENDPOINTS = frozenset({"/api/ext/ping", "/api/ext/mask", "/api/ext/restore", "/api/ext/mask-file", "/api/ext/mask-image", "/api/ext/warn"})

# 扩展令牌失配记录（仅统计带浏览器扩展 Origin 的 403 invalid_token，防普通网页伪造请求误触告警）。
# 扩展在令牌错误时有 5s 低速探测（AUTH_PROBE_MS），因此近 90s 内仍有新拒绝即代表「当前正在直通」；
# 用户在扩展设置里改对新 token 后，最迟 90s 自动消退，不需要手动清状态。
_EXT_TOKEN_REJECTS: list = []
_EXT_TOKEN_REJECTS_LOCK = threading.Lock()
_EXT_TOKEN_ACTIVE_WINDOW_S = 90.0


def _note_ext_token_reject(path: str) -> None:
    try:
        # 用户主动关闭扩展桥接时，请求被 403 拒绝并直通是预期行为，不算「令牌失配」，不记噪
        if not _ext_cfg_state.get("ext_bridge_enabled"):
            return
        origin = request.headers.get("Origin", "") or ""
        if not (
            origin.startswith("chrome-extension://")
            or origin.startswith("moz-extension://")
            or origin.startswith("safari-web-extension://")
        ):
            return
        now = time.time()
        with _EXT_TOKEN_REJECTS_LOCK:
            _EXT_TOKEN_REJECTS.append((now, str(path)))
            cutoff = now - 600.0
            while _EXT_TOKEN_REJECTS and _EXT_TOKEN_REJECTS[0][0] < cutoff:
                _EXT_TOKEN_REJECTS.pop(0)
            if len(_EXT_TOKEN_REJECTS) > 1000:
                del _EXT_TOKEN_REJECTS[:-500]
    except Exception:
        pass


def _ext_token_reject_summary() -> dict:
    now = time.time()
    try:
        with _EXT_TOKEN_REJECTS_LOCK:
            items = list(_EXT_TOKEN_REJECTS)
    except Exception:
        items = []
    count_10m = len(items)
    recent = [ts for ts, _p in items if now - float(ts) <= _EXT_TOKEN_ACTIVE_WINDOW_S]
    last_at = max((float(ts) for ts, _p in items), default=0.0)
    # 若用户中途主动关闭扩展桥接（直通转为用户主动选择），告警立即消退，不必等满 90s
    active = bool(recent) and bool(_ext_cfg_state.get("ext_bridge_enabled"))
    return {
        "active": active,
        "count_10m": count_10m,
        "count_recent": len(recent),
        "last_at": last_at,
    }

# 「疑似对话请求但 body 形态不受支持」的上报去重表（见 /api/ext/warn）。
# 整站漏脱敏时每一发请求都会上报，不去重会把事件页刷满、把真正要看的风险记录挤掉。
_ext_warn_seen: dict = {}
# 去重表的硬上限（**严格有界**，不能只靠时间淘汰）：见 api_ext_warn 里的淘汰逻辑。
# 该端点对已启用站点的任意页面脚本可达（path 由页面提供），不能假设调用方友善。
_EXT_WARN_MAX = 200
# `/api/ext/warn` 允许的 reason 白名单。
#
# 该端点对**已启用站点的任意页面脚本**可达（经 SW 转发，但 SW 只做站点与总开关校验），
# 所以 reason 必须是枚举而不是自由文本：不在白名单的一律归 `unknown`，
# 否则页面可以往事件库里注入任意字符串（污染筛选、伪造归因）。
# 缺省（老调用方不带 reason）保持 `unsupported_content_type` —— 那是本端点的原用途。
_EXT_WARN_REASONS = frozenset({
    "unsupported_content_type",   # body 形态打不开（页面侧 reportUnsupportedBody）
    "engine_timeout",             # 打码超时：引擎可达但没在预算内返回
    "engine_unreachable",         # 连接被拒：引擎不在
    "engine_down_window",         # 处在 (B) 直通窗口内
    "engine_unauthorized",        # 401/403：token 失效或面板把扩展桥关了
    "http_error",                 # 其它 HTTP 错误
    "unknown",
})
# 扩展上下文能出现的 Origin scheme。**扩展 ID 无法枚举**（解压加载/商店/profile 各异），
# 所以只能按 scheme 放行；详见 _origin_ok() 里的实测说明与安全影响。
_EXT_ORIGIN_SCHEMES = ("chrome-extension://", "moz-extension://", "safari-web-extension://")

# Tauri 桌面壳的来源（Linux/Windows 为 `tauri://localhost`，macOS 为 `http://tauri.localhost`）。
# 壳层与面板的通信一律走 127.0.0.1，但 Origin 是 WebView 自己带的，改不了；
# 本地面板同源放行与远程模式（局域网开关）两条分支**都必须先经过这个白名单**，
# 否则打开局域网访问会把桌面端自己锁在外面（2026-10-19 实测）。
_TAURI_ORIGINS = frozenset({"tauri://localhost", "http://tauri.localhost"})
_ext_cfg_state = {
    "ext_bridge_enabled": False,
    "ext_token": "",
    "ext_block_when_engine_down": False,
    "ext_record_events": True,
    # 旧版 Office(.doc/.xls) 转换开关，**默认关闭**（理由见下方完整默认配置里的长注释）。
    "ext_convert_legacy_office": False,
    # 图片/Office 内嵌图的多模态脱敏开关，**默认关闭**（理由见 default_config 里的长注释）。
    "multimodal_vision": False,
}


def _ext_cfg():
    """当前生效的扩展桥接运行时配置（不读盘，避免每个请求一次 config 解析）。"""
    return _ext_cfg_state


def _ext_token_ok(token):
    """校验扩展侧令牌：必须与 ext_token 精确相等（只对 _EXT_ENDPOINTS 有效）。

    ext_token 未生成（空）时恒 False —— 不允许"没设 token 就全放行"。
    compare_digest 对非 ASCII str 会抛 TypeError → 500，先转 bytes（同 API_TOKEN）。
    """
    ref = str(_ext_cfg_state.get("ext_token") or "")
    if not ref or not token:
        return False
    try:
        return secrets.compare_digest(token.encode("utf-8", "replace"),
                                      ref.encode("utf-8", "replace"))
    except Exception:
        return False


# 反代 HTTPS 终止时显式信任单跳 X-Forwarded-*。默认关闭，避免直接暴露面板时
# 客户端伪造转发头绕过 Origin 同源校验；启用者必须确保前置代理覆盖而非追加这些头。
TRUST_PROXY_ENV = "MASKIT_TRUST_PROXY"
# 反代/兜底端口监听地址：与面板同口径——默认仅本机，局域网开关或 MASKIT_LISTEN_HOST=0.0.0.0 放开
LISTEN_HOST = _resolve_bind_host("MASKIT_LISTEN_HOST", _LAN_ACCESS)
# API token 每次启动随机；远程模式下用户无法读容器内 proxy_token 文件，
# 允许 MASKIT_PANEL_TOKEN 固定（≥16 位，太短直接忽略并回退随机，宁可拒绝也不弱化）。
_MIN_PANEL_TOKEN_LEN = 16
# 环境变量 token 被拒绝的标志：仅作 /api/status 展示（Docker 无头用户翻不到
# 启动日志，必须能在面板首屏看到「我设置的 token 没生效」）。
PANEL_TOKEN_ENV_REJECTED = False
_env_token = os.environ.get("MASKIT_PANEL_TOKEN", "").strip()
# 容器 secret 场景：SECURITY.md 与 docker-compose.yml 都承诺了
# `MASKIT_PANEL_TOKEN_FILE`（把令牌放进 docker secret / 只读文件），此前**没有任何
# 消费者** —— 按文档配好 secret 的用户会被静默改用随机 token（面板首屏进不去，
# 且容器里翻不到日志）。这里补上：仅在未给环境变量时读文件。
_token_file = os.environ.get("MASKIT_PANEL_TOKEN_FILE", "").strip()
if _token_file and not _env_token:
    try:
        _env_token = Path(_token_file).read_text(encoding="utf-8").strip()
    except Exception as _e:
        _msg = (f"[panel] MASKIT_PANEL_TOKEN_FILE 读取失败（{type(_e).__name__}）："
                f"{_token_file} —— 已改用随机 token（可在面板首屏状态里看到）")
        print(_msg)
        print(_msg, file=sys.stderr, flush=True)
        PANEL_TOKEN_ENV_REJECTED = True
        _env_token = ""
if _env_token and (len(_env_token) < _MIN_PANEL_TOKEN_LEN or not _env_token.isascii()):
    msg = (f"[panel] 面板令牌无效（MASKIT_PANEL_TOKEN / _FILE，需 ≥{_MIN_PANEL_TOKEN_LEN} 位 ASCII），"
           f"已忽略并改用随机 token")
    # stdout + stderr 双写：容器日志采集器常只挂 stderr，单写 stdout 等于没写
    print(msg)
    print(msg, file=sys.stderr, flush=True)
    PANEL_TOKEN_ENV_REJECTED = True
    _env_token = ""
API_TOKEN = _env_token or secrets.token_urlsafe(24)
INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
LABEL_RE = re.compile(r"^[A-Za-z0-9_\-\u4e00-\u9fff]{1,40}$")
MAX_ITEMS = 500
MAX_WORD_LEN = 200
# 敏感词总量上限（跨所有标签）：合并正则 O(总词数×长度)，超大词表会拖慢
# 每次请求的脱敏扫描（审计 P1）。面板保存时超限截断 + 提示；引擎侧另有防御。
MAX_TOTAL_WORDS = 5000
MAX_PREFIX_LEN = 32
MIN_TTL = 10
MAX_TTL = 86400


def _safe_public_text(value, limit=0):
    """返回可展示的错误/诊断文本，避免把凭据、PII 或本机路径带出接口。

    `_scrub_text` 在本文件后部定义，但请求只会在模块初始化完成后进入 Flask；
    通过运行时查找既避免重复维护脱敏规则，也让早期启动异常有保守兜底。
    """
    try:
        scrub = globals().get("_scrub_text")
        if callable(scrub):
            return scrub(value, limit)
        text = str(value)
        if limit and len(text) > limit:
            text = text[-limit:]
        return text
    except Exception:
        return "<redacted>"

app = Flask(__name__, static_folder=None)


@app.errorhandler(Exception)
def _api_error_handler(e):
    """统一 JSON 错误响应：/api/* 路由异常不再返回 Flask 默认 HTML 500 页，
    否则前端 fetch JSON 解析失败直接白屏。"""
    try:
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return jsonify({
                "ok": False,
                "error": _safe_public_text(e.description or e.name, 300),
            }), e.code
    except Exception:
        pass
    if request.path.startswith("/api/"):
        safe_error = _safe_public_text(e, 300)
        _emit_log(f"[panel] API 异常: {safe_error}")
        return jsonify({"ok": False, "error": safe_error}), 500
    return e


def _host_allowed(raw):
    """Host 头是否属于本机回环白名单（纯函数，不碰 request，便于单测）。

    IPv6 字面量在 Host 头里是带方括号的：`[::1]:5801`。直接 `split(":", 1)`
    会得到 `[`，于是用 `http://[::1]:5801` 访问面板的请求全部 403
    （用户视角就是「IPv6 回环打不开，IPv4 正常」）。
    只放行 `::1`（与 127.0.0.1 等价的回环），不扩大白名单。
    """
    host = (raw or "").strip().lower()
    if host.startswith("["):
        end = host.find("]")
        if end < 0:
            return False
        # 方括号后只允许空或 `:port`：`[::1]extra` 这种拼接不是合法 Host，
        # 若只取方括号内会被截成 `::1` 而误放行。
        rest = host[end + 1:]
        if rest and not rest.startswith(":"):
            return False
        host = host[1:end]
    else:
        host = host.split(":", 1)[0]
    return host in {"127.0.0.1", "localhost", "::1"}


def _host_ok():
    # 远程模式（Docker）下 Host 是服务器 IP/域名，无法枚举白名单，交给 token 把关
    if REMOTE_MODE:
        return True
    return _host_allowed(request.host)


def _trust_proxy_enabled():
    """是否由部署者明确授权读取单跳 X-Forwarded-* 头。"""
    return os.environ.get(TRUST_PROXY_ENV, "").strip() == "1"


def _forwarded_single_value(name):
    """读取一个严格的单跳转发头；缺失、空值或多值一律返回 None。"""
    raw = request.headers.get(name, "").strip()
    if not raw or "," in raw:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        return None
    return raw


def _valid_forwarded_host(value):
    """验证 X-Forwarded-Host 只包含一个 host[:port]，不含 userinfo/path。"""
    if not value:
        return False
    try:
        parsed = urlsplit("//" + value)
        if parsed.username or parsed.password or parsed.path not in ("", "/"):
            return False
        if parsed.query or parsed.fragment or not parsed.hostname:
            return False
        parsed.port  # 触发非法端口 ValueError
        return True
    except (TypeError, ValueError):
        return False


def _effective_request_origin():
    """返回当前请求对外可见的 scheme/host（默认使用 Flask 原值）。"""
    scheme = (request.scheme or "http").lower()
    host = request.host
    if not _trust_proxy_enabled():
        return scheme, host
    forwarded_proto = _forwarded_single_value("X-Forwarded-Proto")
    forwarded_host = _forwarded_single_value("X-Forwarded-Host")
    if forwarded_proto and forwarded_proto.lower() in {"http", "https"}:
        scheme = forwarded_proto.lower()
    if forwarded_host and _valid_forwarded_host(forwarded_host):
        host = forwarded_host
    return scheme, host


def _normalize_origin(value):
    """规范化 Origin，拒绝路径/query/userinfo，并折叠默认端口。"""
    try:
        parsed = urlsplit(str(value or "").strip())
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or parsed.username or parsed.password:
            return None
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment or not parsed.hostname:
            return None
        port = parsed.port
        if port is None:
            port = 80 if scheme == "http" else 443
        return scheme, parsed.hostname.lower(), port
    except (TypeError, ValueError):
        return None


def _origin_ok():
    # 逃生舱/配置开关：任一关闭即放行（仅作 CSRF 纵深防御；API 主防线仍是 X-Shield-Token）。
    if _DISABLE_ORIGIN_CHECK_ENV or not _origin_check_enabled:
        return True
    origin = request.headers.get("Origin")
    if not origin:
        return True
    # 扩展端点：合法调用方是浏览器扩展上下文，其 Origin 是 `chrome-extension://<扩展ID>`。
    # **扩展 ID 随安装方式（解压加载 / 商店）与浏览器 profile 变化，引擎无从枚举**，
    # 只能按 scheme 放行，再往下就只能靠 ext_token 这一道了（compare_digest 24 字符）。
    #
    # 实测修正（2026-09-15，真 Chrome + 扩展 + Playwright）：扩展 SW 的 **POST 确实带
    # Origin**（值为 `chrome-extension://<id>` 且 host 权限已授予）。SPEC §3.2 注释里
    # 「SW 的 fetch 不带 Origin（实测 C1）」只在 **GET/HEAD** 上成立——按 Fetch 规范，
    # 非 GET/HEAD 请求一律附加 Origin。不加这条放行，全部 mask/restore 都会被
    # `origin_rejected` 403 打回，而扩展侧把 403 当 (B) 直通 → **全站静默未脱敏**
    # （页面看起来完全正常，这是最危险的一种失败）。
    #
    # 安全影响：Web 页面的 Origin 仍然被拒——万一 token 外泄，跨源页面也用不上这个端点。
    #
    # **不放行 `Origin: null`（2026-09-15 收紧）**：早期这里额外放行了 `origin == "null"`
    # 以求稳（"万一某个 Chrome 版本把扩展 Origin 序列化成 null"），但按 Fetch 规范，
    # `null` 只来自沙箱 iframe / `data:` / `file://` 这类**无来源**上下文，扩展上下文
    # 恒有 `chrome-extension://<id>` 来源（真机 e2e 实测确认）。放行 null 等于给
    # 「任意本地 HTML 文件 + 已知 token」多开一道门，而它没有任何合法调用方 ——
    # 收益为零、风险为正，删掉。真出现 null 的现场，宁可先 403 留痕（可归因），
    # 也不要静默放行。
    if request.path in _EXT_ENDPOINTS and origin.lower().startswith(_EXT_ORIGIN_SCHEMES):
        return True
    # Tauri 桌面壳的来源必须**先于**远程模式分支放行。
    #
    # 壳层的 fetch 经 Rust reqwest 代发，WebView2 自动附带 `Origin: tauri://localhost`
    # （Request 构造时带入，JS 无法覆盖）。而桌面端开局域网访问（config.lan_access）
    # 会把 REMOTE_MODE 置真，下面的同源校验拿它去比 `http://127.0.0.1:5801`，
    # **必然不等**——用户只是打开了一个网络开关，桌面端界面却当场全部 403
    # （2026-10-19 实测复现）。这不是放宽安全边界：壳层来源不是网页能伪造的
    # （浏览器禁止 JS 设置 Origin），而 X-Shield-Token 仍是主防线。
    if origin.lower() in _TAURI_ORIGINS:
        return True
    # 远程模式：SPA 与 API 同源托管，Origin 必须等于本次请求的 scheme://host，
    # 拒绝任何外站页面借用户浏览器发起的跨源调用（token 在内存里，但 CSRF 面仍要关死）。
    if REMOTE_MODE:
        scheme, host = _effective_request_origin()
        return _normalize_origin(origin) == _normalize_origin(f"{scheme}://{host}")
    # 本地面板同源白名单（Tauri 壳已在上面统一放行）。
    return origin.lower() in {f"http://127.0.0.1:{PANEL_PORT}", f"http://localhost:{PANEL_PORT}"}


# 控制面拒绝日志的降噪窗口（秒）。
#
# 真机背景（2026-12-14）：engine.log 单日 2158 行里 714 行是
# `拒绝 GET /api/... invalid_token` —— Tauri 壳启动早于 `proxy_token` 就绪时，
# 前端会带着空 token 轮询面板，每次都被 403 记一行。那不是攻击信号，是启动竞态；
# 一行一条只会把真正的安全拒绝淹掉。
#
# 只对 `invalid_token` 降噪：`host_rejected` / `origin_rejected` 是可疑来源的
# 直接证据，出现频率本就极低，全量保留。窗口内被抑制的条数累加到下一条日志，
# 所以「一共拒了多少次」仍然可查（与事件层 SCAN_WARN/EGRESS 同一纪律）。
_REJECT_LOG_WINDOW_S = 300
_REJECT_LOG_THROTTLED = frozenset({"invalid_token"})
_REJECT_LOG_SEEN = {}
_REJECT_LOG_SEEN_MAX = 256


def _guard_reject(reason, resp, status=403):
    """拒绝控制面请求时留一条**结构化**日志。

    关掉 werkzeug 访问日志后（见 run_panel 末尾），这里就是「谁被拒了、为什么」
    的唯一现场。只记方法/路径/原因/来源 Host 与 Origin —— 绝不记 token，
    连长度都不记（长度也是信息）。
    """
    try:
        _path = request.path
        _line = (f"[panel] 拒绝 {request.method} {_path} reason={reason} "
                 f"host={request.headers.get('Host', '')} origin={request.headers.get('Origin', '')}")
        if reason not in _REJECT_LOG_THROTTLED:
            _emit_log(_line)
            return resp, status
        now = time.time()
        key = (str(reason), str(request.method), str(_path))
        prev = _REJECT_LOG_SEEN.get(key)
        if prev and (now - float(prev[0] or 0)) < _REJECT_LOG_WINDOW_S:
            _REJECT_LOG_SEEN[key] = (float(prev[0] or 0), int(prev[1] or 0) + 1)
            return resp, status
        _suppressed = int(prev[1] or 0) if prev else 0
        if len(_REJECT_LOG_SEEN) >= _REJECT_LOG_SEEN_MAX:
            _cutoff = now - _REJECT_LOG_WINDOW_S
            for _k, _v in list(_REJECT_LOG_SEEN.items()):
                if float(_v[0] or 0) < _cutoff:
                    del _REJECT_LOG_SEEN[_k]
            if len(_REJECT_LOG_SEEN) >= _REJECT_LOG_SEEN_MAX:
                _REJECT_LOG_SEEN.clear()
        _REJECT_LOG_SEEN[key] = (now, 0)
        if _suppressed:
            _line += f" suppressed={_suppressed}"
        _emit_log(_line)
    except Exception:
        pass
    return resp, status


# 文件下载 nonce 豁免路径（G747）：仅精确匹配单个任务的 download，绝不按 /api/files/
# 前缀放行（那会让整个文件接口绕过 token）。job_id 形如 fj_<hex>。
_FILE_DOWNLOAD_RX = re.compile(r"^/api/files/(?:jobs/[A-Za-z0-9_]+|exports/fx_[0-9a-f]{32})/download$")


@app.before_request
def api_guard():
    # 存活探针：不需要 token（Docker HEALTHCHECK 拿不到随机 token），只回 ok，不泄露任何状态
    if request.path == "/healthz":
        return jsonify({"ok": True})
    # 静态托管资源（SPA HTML、JS/CSS assets/*、favicon 等由 serve_spa 托管）：
    # 纯静态文件无状态且无副作用，生产 bundle 不含 token。现代浏览器在加载
    # <script type="module" crossorigin> 静态资源时规范强制附带 Origin 头；
    # 若在反向代理（Nginx/EdgeOne 等）HTTPS 终止环境下对其做 Origin/Host 校验，
    # 会因协议/回源域名不一致误判 403 导致 JS 被拦、页面一片死白（实测事故）。
    # 因此静态资源直接放行，仅 /api/* 控制面接口进入安全防线。
    if not request.path.startswith("/api/"):
        return None
    if not _host_ok():
        return _guard_reject("host_rejected",
                             jsonify({"ok": False, "error": "host_rejected",
                                      "message": "非法请求来源 Host"}))

    # 文件下载 nonce 豁免（G747）：仅精确匹配 GET .../download，token 由路由内一次性
    # nonce 替代（导航式下载带不了自定义头）。Host 已在上面校验，Origin 仍校验。
    if request.method == "GET" and _FILE_DOWNLOAD_RX.match(request.path):
        if not _origin_ok():
            return _guard_reject("origin_rejected",
                                 jsonify({"ok": False, "error": "origin_rejected",
                                          "message": "Origin 校验未通过"}))
        return None

    # API 令牌校验（主防线）：任何外部未授权请求在第一道防线直接阻断
    token = request.headers.get("X-Shield-Token", "")
    # compare_digest 对非 ASCII str 会抛 TypeError → 500，先转 bytes
    if request.path in _EXT_ENDPOINTS:
        # 扩展端点：ext_token 或 API_TOKEN 二选一。ext_token **不得**用于其他
        # /api/*（精确白名单而非前缀，否则 rotate-token 会被扩展 token 打到）。
        if not (_ext_token_ok(token)
                or secrets.compare_digest(token.encode("utf-8", "replace"), API_TOKEN.encode("utf-8"))):
            _note_ext_token_reject(request.path)
            return _guard_reject("invalid_token",
                                 jsonify({"ok": False, "error": "invalid_token",
                                          "message": "无效请求令牌"}))
        # 用户关掉总开关的语义是「我要直连」，不是「我要断网」：回 403 且**不带
        # blocking**，扩展侧按 (B) 默认桶直通（红线 2）。带 blocking 等于让
        # 「面板关开关」变成「网页 AI 全站不可用」。
        if not _ext_cfg_state.get("ext_bridge_enabled"):
            return _guard_reject("ext_bridge_disabled",
                                 jsonify({"ok": False, "error": "ext_bridge_disabled",
                                          "message": "浏览器扩展桥接未启用"}))
    elif not secrets.compare_digest(token.encode("utf-8", "replace"), API_TOKEN.encode("utf-8")):
        return _guard_reject("invalid_token",
                             jsonify({"ok": False, "error": "invalid_token",
                                      "message": "无效请求令牌"}))

    if not _origin_ok():
        # 管理员紧急自救放行：
        # 若操作者已持有经过强密码校验合法的 X-Shield-Token，且本次请求是关闭 Origin 校验的自救操作，
        # 允许放行，杜绝反代 Origin 配置错误导致设置页陷入无法自救的死锁。
        if request.method == "POST" and (
            request.path == "/api/config/disable_origin_check"
            or (request.path == "/api/config" and isinstance(request.get_json(silent=True), dict) and request.get_json(silent=True).get("origin_check") is False)
        ):
            return None
        origin = request.headers.get("Origin", "")
        scheme, host = _effective_request_origin() if REMOTE_MODE else ("http", f"127.0.0.1:{PANEL_PORT}")
        return _guard_reject("origin_rejected", jsonify({
            "ok": False,
            "error": "origin_rejected",
            "message": "Origin 校验未通过",
            "current_origin": origin,
            "expected_origin": f"{scheme}://{host}",
        }))

    return None


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    # script-src 只给 'self'：SPA 的脚本全部来自同源 /assets/*，无需 nonce，
    # 也不需要 'unsafe-inline'（模板内联事件属性已清零，审计 P2-2 收口）。
    # style-src 保留 'unsafe-inline'：页面有大量 <style> 块与 style 属性，
    # 收紧会禁掉整页样式，收益与风险不成比例。
    #
    # connect-src 必须放行 api.github.com：这里原先是纯 'self'，把「检查更新」与
    # 「更新日志」两条浏览器直连 GitHub 的 fetch 一起挡掉了。CSP 拦截在 Firefox 里
    # 抛的正是 `TypeError: NetworkError when attempting to fetch resource.` ——
    # 看起来像「网络不通」，实际请求根本没发出去，所以「浏览器明明能打开 GitHub
    # 网页」和「面板里检查更新报 NetworkError」会同时成立。只放行这一个源：
    # 它是 GitHub 官方 API（CORS 为 `*`），且是更新检查的唯一外部依赖。
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://api.github.com; frame-ancestors 'none'",
    )
    return resp

# ========== 状态 ==========
state = {
    "proxy_running": False,
    "proxy_starting": False,
    "proxy_stopping": False,
    "proxy_pid": None,
    "passthrough": False,        # 透传兜底中（未启动 mitmdump，端口仍转发但不脱敏）
    "fallback_mode": "",         # 当前兜底形态：""=无 / "passthrough"=明文直连 / "error"=503 占位
    "upstream": "",
    "capture_mode": "reverse",
    "started_at": 0,
    "stop_requested": False,   # 主动停止标记，区分"用户点了停止"与"进程崩了"
    "last_error": "",          # 最近一次自动恢复失败原因，供面板展示
    "generation": 0,           # 每次启停递增，隔离旧 watchdog，避免干扰新进程
    "port_down_rounds": 0,     # watchdog 连续检测到端口缺失的轮数（连续 N 轮才重启，防抖）
    "proxy_requested": False,
    "subscription_enabled": False,
    "subscription_egress_mode": "auto",
    "subscription_egress": "",
    "subscription_egress_cfg_snapshot": {},
}

# mitmdump 异常退出后的自动重启上限（连续失败超过此数即降频，避免无意义刷日志）
_WATCHDOG_MAX_RESTARTS = 5
# 超过上限后转入的慢速重试间隔（秒）。不是放弃：占端口的第三方进程退出、
# mitmdump 重新装好等外部条件恢复后，能自己救回来，不必等用户手动点启动。
_WATCHDOG_IDLE_RETRY = 120
# watchdog 连续多少轮（每轮 5s）检测到 upstream 端口未监听才触发重启。
# 取 2 = 约 10s：单轮可能是 netstat 偶发空结果或端口重绑瞬间，不足以判定故障。
_PORT_DOWN_RESTART_ROUNDS = 2
# 外部命令超时（秒）：certutil/taskkill/ipconfig 卡住会把 Flask 请求线程永久挂死
_CMD_TIMEOUT = 20

# 导出单次上限。比 fetch_events 给轮询用的 1000 大——导出是用户显式点一次的动作，
# 响应大一点无所谓；轮询是 3 秒一次，必须小。超出时导出结果里带 truncated=True。
EXPORT_MAX = 5000


def _no_window():
    """子进程不弹黑窗（CREATE_NO_WINDOW）。netstat/taskkill/ipconfig 被高频调用，
    没这个 flag 会每次闪一个 cmd 黑窗（api_status 每 2.5s 轮询一次就弹一次）。"""
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _run_console(argv, timeout=None):
    """跑系统控制台命令，返回 (returncode, stdout+stderr 文本)。

    不能用 subprocess 的 text=True：Windows 下 netstat/tasklist/taskkill 按系统
    代码页输出（中文为 GBK），而 PYTHONUTF8=1 会把 text 模式默认编码定成
    utf-8 导致解码异常；故取原始字节，交 console_decode 跨平台安全解码。

    超时/启动失败按调用方既有语义抛出，由各调用点的 except 处理。
    """
    kwargs = {
        "capture_output": True,
        "timeout": _CMD_TIMEOUT if timeout is None else timeout,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = _no_window()
    proc = subprocess.run(argv, **kwargs)
    return proc.returncode, console_decode((proc.stdout or b"") + (proc.stderr or b""))


def is_admin():
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

log_buf = deque(maxlen=800)      # 原始日志行
events = deque(maxlen=800)       # 解析后事件 {seq, ts, type, ...}
seq_lock = threading.Lock()
buf_lock = threading.Lock()      # 保护 log_buf/events 的 append 与遍历
_seq = [0]
_last_log_prune = [0.0]
proc = {"p": None}
# The top-bar switch owns both processes; faults and restarts remain channel-local.
_subscription_lock = threading.RLock()
_subscription_sync_lock = threading.Lock()
_subscription_sync_job = {"cfg": None, "running": False}
_subscription_sync_idle = threading.Event()
_subscription_sync_idle.set()
_subscription = {"p": None, "generation": 0, "signature": None,
                 "runtime_signature": None, "runtime_egress": "", "egress_source": "",
                 "port": SUBSCRIPTION_PORT, "standby": None,
                 "last_error": "", "restarts": 0, "egress_degraded": False}
lock = threading.Lock()
# 保护配置的「读-改-写」整体：Flask 默认多线程，/api/config 保存与 load_config
# 里的迁移写入可能并发。单独的原子写只保证文件不半截，挡不住丢更新
# （两个线程各自读到旧配置、各改一处、后写的覆盖先写的）。可重入：
# load_config 内部会调 save_config 落迁移标记。
cfg_lock = threading.RLock()
shutdown_lock = threading.Lock()
shutdown_done = False
_console_handler_ref = None


def _next_seq():
    with seq_lock:
        _seq[0] += 1
        return _seq[0]


# mitmproxy 内核的连接噪音行：每 2.5s 状态轮询的端口探测/客户端握手都会刷一行，
# 800 行环形缓冲几分钟就被占满，崩溃现场的 Traceback 全被冲掉。一律不进 log_buf。
_CONN_NOISE_RE = re.compile(r"client (connect|disconnect|tls|handshake)|server (connect|disconnect)|\d+\.\d+\.\d+\.\d+:\d+: client")

# 面板自身诊断行的落盘通道（engine.log）。
#
# 为什么需要：_emit_log 只进 800 行内存环形缓冲，而引擎进程是被壳层
# `taskkill /F /T` 强杀的（src-tauri/src/lib.rs 的 terminate_process_tree），
# 没有 flush 机会 —— 启动失败、上游端口未监听、代理自启异常这些最需要事后归因的
# 行，会在进程被杀的瞬间整片消失（issue #41 报障时没有任何日志可交，就是这么来的）。
#
# **只落 [panel]/[engine]/[proxy] 前缀的诊断行**：SHIELD 事件行携带 req_preview /
# original 等明文，落盘会把「原文只进详情弹窗」的约束打穿，而诊断包会带走这个文件。
_DIAG_LOG_MAX = 2 * 1024 * 1024
_DIAG_PREFIXES = ("[panel]", "[engine]", "[proxy]")
# 默认只在打包态（PyInstaller 冻结）开启：它解决的是「壳层 taskkill /F 导致内存日志
# 整片消失」，而源码态有控制台可看、测试会把诊断行写进用户真实数据目录。
# 需要排查时用 MASKIT_DIAG_LOG=1 强制打开。
_DIAG_LOG_ENABLED = bool(getattr(sys, "frozen", False)) or (
    os.environ.get("MASKIT_DIAG_LOG", "").strip().lower() in ("1", "true", "yes")
)
_diag_log_lock = threading.Lock()


def _persist_diag_line(line):
    r"""把面板自身诊断行追加到 DATA_ROOT/engine.log（超 2MB 轮转一份 .1）。

    失败绝不抛出：日志落盘是排障增强，不能反过来影响脱敏主链路。
    路径在调用时解析（不是模块级常量）：测试会 patch `panel.DATA_ROOT` 做隔离，
    提前绑死就会绕过隔离、写进用户真实的 `%APPDATA%\Maskit`。
    """
    try:
        path = DATA_ROOT / "engine.log"
        rotated = DATA_ROOT / "engine.log.1"
        with _diag_log_lock:
            try:
                if path.exists() and path.stat().st_size > _DIAG_LOG_MAX:
                    os.replace(path, rotated)
            except Exception:
                pass
            with open(path, "a", encoding="utf-8") as f:
                # 时间戳必须写在落盘行首：这条日志是「隔几天回来查发生了什么」的
                # 唯一现场，而此前只有内容没有时刻（实测 12KB 日志无法定位到分钟）。
                # 只加在文件层，内存 `log_buf` / `/api/logs` 的响应不变，
                # 前端解析与 tail 通道都不受影响。
                f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), line))
    except Exception:
        pass


def _emit_log(line: str):
    line = line.rstrip("\r\n")
    if not line:
        return
    ev = None
    if line.startswith("SHIELD\t"):
        parts = line.split("\t", 2)
        typ = parts[1] if len(parts) > 1 else "?"
        try:
            data = json.loads(parts[2]) if len(parts) > 2 and parts[2] else {}
        except Exception:
            data = {"raw": parts[2] if len(parts) > 2 else ""}
        ev = {"seq": _next_seq(), "ts": time.time(), "type": typ, **data}
    with buf_lock:
        if not ev and _CONN_NOISE_RE.search(line):
            return  # 连接噪音不进日志缓冲（避免刷掉崩溃现场）
        log_buf.append(line)
        if ev:
            events.append(ev)
    # 落盘放在锁外：文件 IO 不能占着 buf_lock（2.5s 轮询的 /api/logs 会等这把锁）。
    if _DIAG_LOG_ENABLED and line.startswith(_DIAG_PREFIXES):
        _persist_diag_line(line)


# tail 通道脱敏白名单：log_buf 保留 SHIELD 行原文供本地排障
# （800 行环形缓冲不外传），但 /api/logs 会把 tail 回传给前端直接 textContent
# 展示——original/dialog/req_preview 等明文不能经此通道泄漏（与「明文只进详情
# 弹窗」约束一致）。白名单外字段一律剔除；非 SHIELD 行（mitmdump 连接日志、
# [panel] 行）原样返回。
_TAIL_KEEP_FIELDS = {
    "seq", "ts", "type", "host", "path", "method", "status",
    "count", "restored", "http_status", "model", "upstream", "sid", "reason", "msg",
    # ingress（proxy/ext）与 client_app 都是**非敏感的结构性字段**：
    #   · ingress：入口维度。事件页早就能看见它，tail 通道不收的话两个视图口径不一致；
    #   · client_app：tail 通道的「上游」列取的正是 upstream || client_app，
    #     原本没收它 —— 于是 tail 里那一列**一直是空的**，排查时分不清是谁发的。
    #     顺手一起补，二者都不含正文/占位符/原文。
    "ingress", "client_app", "transport",
    "failure_phase", "upstream_may_have_executed",
    "ner_init_ms", "ner_infer_ms", "ner_budget_wait_ms", "ner_calls", "ner_windows", "ner_cache_hits", "ner_cache_misses",
    "ner_global_throttled", "ner_sem_wait_ms", "ner_batch_fallback",
    # WebSocket（Responses 逐帧链路）的轮次与丢帧记账：结构性计数，不含正文。
    # 漏登记的后果与 client_app 同款 —— tail 里看得见「这条是 WS」却看不出
    # 「第几轮 / 什么状态 / 丢了几个半截片段」，排查时只能猜。
    "ws_turn", "ws_status", "dropped_fragments", "ws_dropped_frames", "ws_scope",
}
# tail 通道的双上限（P1，修面板 MemoryError）。
# 为什么要限：`/api/logs` 是前端**轮询**接口（日志页与首页都调），而 tail 是
# log_buf 里的**原文行** —— 一条超大 `msg`（异常串、上游回包片段）就能把单行
# 撑到几十 KB，200 行叠上去就是十几 MB 的瞬时分配，而实测面板进程确实报过
# werkzeug `MemoryError`（见 engine-stdout.log）。这是列表瘦化之外唯一没设上界的出口。
# 600 与诊断包 `_scrub_text(x, 600)` 同口径；80 行足以覆盖崩溃现场（连接噪音
# 已被 `_CONN_NOISE_RE` 挡在 log_buf 之外，缓冲不会几分钟就被刷满）。
_TAIL_MAX_LINES = 80
_TAIL_MAX_VALUE_CHARS = 600
_TAIL_MAX_ITEMS = 12


def _project_transport(raw):
    """Bounded metadata only: never export raw connection objects or endpoints."""
    if not isinstance(raw, dict):
        return {}
    out = {}
    for key in ("phase", "reason", "server_conn_id", "protocol", "evidence"):
        value = raw.get(key)
        if isinstance(value, str):
            out[key] = _scrub_text(value, 160)
        elif key in raw and value is None:
            out[key] = None
    for key in ("reused", "via_proxy", "evidence_complete", "request_written",
                "cancelled_after_complete"):
        if key in raw and (raw[key] is None or isinstance(raw[key], bool)):
            out[key] = raw[key]
    for key in ("idle_s", "connect_ms", "tls_ms"):
        value = raw.get(key)
        if key in raw and (value is None or (type(value) in (int, float) and math.isfinite(value) and value >= 0)):
            out[key] = value
    return out


def _tail_line_sanitize(line: str) -> str:
    """把 SHIELD 事件行裁剪为仅含展示安全字段的行；其余行原样返回。"""
    line = line.rstrip("\r\n")
    if not line.startswith("SHIELD\t"):
        return line
    parts = line.split("\t", 2)
    if len(parts) < 3:
        return line
    try:
        data = json.loads(parts[2])
    except Exception:
        return line
    if not isinstance(data, dict):
        return line
    keep = {}
    for k, v in data.items():
        if k not in _TAIL_KEEP_FIELDS:
            continue
        # 单值长度上限：这个通道是轮询的，一条超大 msg 就是一次无上限分配。
        if isinstance(v, str) and len(v) > _TAIL_MAX_VALUE_CHARS:
            v = v[:_TAIL_MAX_VALUE_CHARS] + "…"
        keep[k] = _project_transport(v) if k == "transport" else v
    its = data.get("items")
    if isinstance(its, list):
        keep["items"] = [
            {"label": str(i.get("label") or "")[:80],
             "preview": str(i.get("preview") or "")[:_TAIL_MAX_VALUE_CHARS]}
            for i in its[:_TAIL_MAX_ITEMS] if isinstance(i, dict)
        ]
    return "SHIELD\t" + parts[1] + "\t" + json.dumps(keep, ensure_ascii=False)


def prune_event_log(now=None, retention_days=None):
    """Keep structured event logs bounded. retention_days 默认读配置 log_retention_days。"""
    try:
        if retention_days is None:
            try:
                retention_days = _normalize_retention(load_config().get("log_retention_days", LOG_RETENTION_DAYS))
            except Exception:
                retention_days = LOG_RETENTION_DAYS
        result = prune_events(now=now, retention_days=retention_days)
        # 审计表同样受保留策略约束（曾漏掉：audit_events 只增不删，磁盘无限膨胀）
        try:
            from event_store import prune_audit_events
            prune_audit_events(now=now, retention_days=retention_days)
        except Exception:
            pass
        # 删了行不等于文件变小（SQLite 只把页放进 freelist）：达到阈值时压一次，
        # 阈值与失败退避都在 event_store.reclaim_space 里（拿不到写锁就放弃，下轮再来）。
        try:
            from event_store import reclaim_space
            _reclaim = reclaim_space()
            if _reclaim.get("vacuumed") or not _reclaim.get("ok"):
                result = dict(result or {}, reclaim=_reclaim)
        except Exception:
            pass
        return result
    except Exception as e:
        return {"ok": False, "error": _safe_public_text(e, 240), "removed": 0}


def preload_events(limit=800):
    """Import legacy JSONL once; SQLite is queried directly by /api/logs."""
    try:
        result = import_legacy_jsonl_once()
        return {"ok": bool(result.get("ok")), "loaded": int(result.get("imported", 0) or 0)}
    except Exception as e:
        return {"ok": False, "error": _safe_public_text(e, 240), "loaded": 0}


def clear_logs():
    with buf_lock:
        log_buf.clear()
        events.clear()
    try:
        return clear_events()
    except Exception as e:
        return {"ok": False, "error": _safe_public_text(e, 240)}


# ========== 命令行客户端环境变量 + Windows 当前用户系统代理 ==========
CLIENT_ENV = {
    "HTTP_PROXY": f"http://127.0.0.1:{PROXY_PORT}",
    "HTTPS_PROXY": f"http://127.0.0.1:{PROXY_PORT}",
    "http_proxy": f"http://127.0.0.1:{PROXY_PORT}",
    "https_proxy": f"http://127.0.0.1:{PROXY_PORT}",
    "NO_PROXY": "localhost,127.0.0.1,::1",
    "no_proxy": "localhost,127.0.0.1,::1",
    "NODE_EXTRA_CA_CERTS": str(CA_CERT),
}
SYSTEM_PROXY = {
    "ProxyEnable": (1, "REG_DWORD"),
    "ProxyServer": (f"http=127.0.0.1:{PROXY_PORT};https=127.0.0.1:{PROXY_PORT}", "REG_SZ"),
    "ProxyOverride": ("localhost;127.0.0.1;::1;<local>", "REG_SZ"),
}


def _read_user_env(name):
    if sys.platform != "win32":
        return False, ""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return True, value
    except Exception:
        return False, ""


def _write_user_env(name, value):
    if sys.platform != "win32":
        return
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
            if value is None:
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
            else:
                winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(value))
    except Exception:
        pass


def _read_system_proxy_value(name):
    if sys.platform != "win32":
        return False, "", 0
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_READ) as key:
            value, value_type = winreg.QueryValueEx(key, name)
            return True, value, value_type
    except Exception:
        return False, "", 0


def _write_system_proxy_value(name, value, value_type=None):
    if sys.platform != "win32":
        return
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE) as key:
            if value is None:
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
            else:
                if value_type is None:
                    value_type = winreg.REG_DWORD if name == "ProxyEnable" else winreg.REG_SZ
                winreg.SetValueEx(key, name, 0, value_type, value)
    except Exception:
        pass


def _broadcast_env_change():
    try:
        import ctypes
        result = ctypes.c_ulong()
        ctypes.windll.user32.SendMessageTimeoutW(
            0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(result)
        )
    except Exception:
        pass


def _broadcast_proxy_change():
    try:
        import ctypes
        ctypes.windll.Wininet.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        ctypes.windll.Wininet.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
    except Exception:
        pass


def _backup_values():
    return {
        "pid": os.getpid(),
        "created_at": time.time(),
        "env": {
            name: {"exists": exists, "value": value}
            for name in CLIENT_ENV
            for exists, value in [_read_user_env(name)]
        },
        "system_proxy": {
            name: {"exists": exists, "value": value, "type": value_type}
            for name in SYSTEM_PROXY
            for exists, value, value_type in [_read_system_proxy_value(name)]
        },
    }


def apply_client_env():
    """把命令行/系统代理环境变量指向本地代理（Windows）。

    ⚠️ 当前**没有生产调用点**（仅 `tests/test_shield.py` 引用）：这个「自动改用户
    环境变量」的能力还没有 UI 入口，接线与否属产品决定，所以先留着而不是删掉。
    配套的 `restore_client_env()` 在生产路径上是活的（退出、`/api/restore` 紧急
    恢复都要还原用户环境，包括清理更早版本写下的备份），删掉本函数会让那套还原
    逻辑失去写入方、无从验证。
    """
    if os.environ.get("LLM_SHIELD_AUTO_ENV", "1") == "0":
        return
    if os.name != "nt" and ENV_BACKUP_PATH.name == "env_backup.json":
        return
    try:
        if not ENV_BACKUP_PATH.exists():
            backup = _backup_values()
            server = (backup.get("system_proxy", {}).get("ProxyServer", {}) or {}).get("value", "")
            enabled = (backup.get("system_proxy", {}).get("ProxyEnable", {}) or {}).get("value", 0)
            old_upstream = parse_system_proxy(server) if enabled else ""
            if old_upstream:
                backup["old_upstream"] = old_upstream
                os.environ["LLM_SHIELD_UPSTREAM"] = old_upstream
            ENV_BACKUP_PATH.write_text(json.dumps(backup, ensure_ascii=False, indent=2), encoding="utf-8")
        for name, value in CLIENT_ENV.items():
            _write_user_env(name, value)
        for name, (value, value_type_name) in SYSTEM_PROXY.items():
            value_type = 4 if value_type_name == "REG_DWORD" else 1
            _write_system_proxy_value(name, value, value_type)
        _broadcast_env_change()
        _broadcast_proxy_change()
        _emit_log("[panel] 已设置命令行代理环境变量和 Windows 当前用户系统代理")
    except Exception as e:
        _emit_log(f"[panel] 设置客户端代理失败: {e}")


def restore_client_env():
    if os.environ.get("LLM_SHIELD_AUTO_ENV", "1") == "0":
        return
    if os.name != "nt" and ENV_BACKUP_PATH.name == "env_backup.json":
        return
    try:
        if ENV_BACKUP_PATH.exists():
            backup = json.loads(ENV_BACKUP_PATH.read_text(encoding="utf-8"))
            values = backup.get("env") or backup.get("values") or {}
            for name in CLIENT_ENV:
                old = values.get(name, {"exists": False, "value": ""})
                _write_user_env(name, old.get("value", "") if old.get("exists") else None)
            system_proxy = backup.get("system_proxy") or {}
            for name in SYSTEM_PROXY:
                old = system_proxy.get(name, {"exists": False, "value": "", "type": 0})
                _write_system_proxy_value(
                    name,
                    old.get("value", "") if old.get("exists") else None,
                    old.get("type") or None,
                )
            ENV_BACKUP_PATH.unlink(missing_ok=True)
        else:
            # 无备份时清空所有 Shield 管理的环境变量。属于「紧急恢复」语义——
            # 可能会连带删掉用户自己原有的 HTTP_PROXY 等（不是 Shield 设的）。
            # 记日志提示用户（审计第三批 P3：值得提示）。
            _emit_log("[panel] 无环境备份，清空所有代理环境变量（注意：可能包含用户原有变量）")
            for name in CLIENT_ENV:
                _write_user_env(name, None)
            for name in SYSTEM_PROXY:
                _write_system_proxy_value(name, None)
        _broadcast_env_change()
        _broadcast_proxy_change()
        _emit_log("[panel] 已恢复命令行代理环境变量和 Windows 当前用户系统代理")
    except Exception as e:
        _emit_log(f"[panel] 恢复客户端代理失败: {e}")


# ========== 旧版 hosts marker 清理 ==========
def hosts_restore():
    """只清理本工具 marker 行，避免覆盖用户在 hosts 中的其他修改。"""
    if not is_admin():
        return False, "需管理员权限"
    lines = Path(HOSTS_FILE).read_text(encoding="utf-8", errors="replace").splitlines()
    new_lines = [l for l in lines if MARKER not in l]
    if new_lines != lines:
        Path(HOSTS_FILE).write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        _flushdns()
        return True, None
    _flushdns()
    return True, None


def _flushdns():
    # 加超时：ipconfig 偶发卡住会把调用它的 Flask 请求线程一起挂死
    try:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=_CMD_TIMEOUT,
                       creationflags=_no_window())
    except Exception:
        pass


# ========== 透传层（不脱敏直连） ==========
# 用户核心诉求：打开软件=客户端可用；启动代理=脱敏。
# 未启动 mitmdump 时，面板直接监听 upstream 端口并原样转发到上游（透传不脱敏），
# 端口永远有人监听，客户端不会「连接被拒」。启动代理时透传让位，mitmdump 接管。
import http.server
import http.client
import selectors
import shutil

_passthrough = {"servers": {}, "tunnels": set(), "lock": threading.Lock(), "mode": "", "stop_event": None}
_sub_fs_lock = threading.Lock()


def _read_chunked_body(rfile, limit=64 * 1024 * 1024, keep=None):
    """读取 Transfer-Encoding: chunked 请求体并解码（BaseHTTPRequestHandler 不自动解）。

    必须先判后读：chunk 头里的 `size` 由客户端完全控制，`rfile.read(size)` 会按它
    分配并阻塞读取。以前是「先读后判」（读完再比 limit），一个 `FFFFFFFF` 的 chunk
    头就能让进程分配几个 GB 或长时间挂住。透传层在 Docker 下会监听
    0.0.0.0（MASKIT_LISTEN_HOST），是网络可达的，所以这条要按不可信输入处理。

    畸形 chunk 头（非十六进制）/ 中途 EOF 一律 raise：曾静默 break 返回半截 body，
    截断的 JSON 被转发上游报 400——错误被移花接木，排障困难（审计 P2）。

    keep：只保留前 keep 字节（其余照旧读掉）。503 占位层只需要从 body 里读出
    `model` 做事件归因，却被迫把整个 64MB 请求体攒在内存里——重试风暴下这是
    纯浪费（A-8）。**注意 limit 仍然约束"读掉的总字节"**，不是"保留的字节"。
    """
    body = b""
    seen = 0
    while True:
        try:
            line = rfile.readline()
        except Exception:
            raise ValueError("chunked_read_error")
        if not line:
            raise ValueError("chunked_body_truncated")  # 客户端中途断连，body 不完整
        try:
            size = int(line.split(b";", 1)[0].strip(), 16)
        except ValueError:
            raise ValueError("malformed_chunk_header")
        if size == 0:
            # 吃掉 trailing headers 到空行
            while True:
                try:
                    t = rfile.readline()
                except Exception:
                    break
                if t in (b"\r\n", b"\n", b""):
                    break
            break
        if size < 0 or seen + size > limit:
            raise ValueError("request body too large")
        chunk = rfile.read(size)
        if len(chunk) < size:
            raise ValueError("chunked_body_truncated")
        seen += size
        if keep is None or len(body) < keep:
            body += chunk
            # keep 是**硬上限**：整块追加可能溢出一个 chunk（实测 100 字节的窗口
            # 返回过 112 字节）。调用方按这个上限定过内存预算，不能"大概齐"。
            if keep is not None and len(body) > keep:
                body = body[:keep]
        rfile.read(2)  # 块尾 CRLF
    return body


# ===== 透传模式的占位符还原（stop_mode=passthrough 的体验闭环）=====
# 背景：脱敏管线（mitmdump）停掉后，客户端对话历史里的占位符随请求原样上行
# （这是特性：上游本来看到的就是占位符），但模型回复里复述的占位符此前会
# 原样落到客户端——agent 拿占位符当真值执行命令直接失败，且无任何事件可归因。
#
# 数据源：事件库 MASK 事件的 items（与引擎侧 _warmup_recent_from_db 同款、同过滤）。
# 凭据类在库里只有 digest + preview、没有 original，天然不会被还原——
# 「凭据原文永不落盘」红线不动，凭据占位符在透传模式维持不还原（可见性靠
# PASS 事件里的 unresolved 计数）。
_PT_RESTORE_TTL = 60.0        # 映射缓存刷新周期：透传期间引擎仍在写 MASK 事件
_PT_RESTORE_MAX_EVENTS = 5000  # 与引擎侧 _WARMUP_MAX_EVENTS 对齐
_PT_RESTORE = {"map": {}, "loaded_at": 0.0, "lock": threading.Lock()}
# 只认严格形态：兜底路径不做标签改写容错（IP_PUBLIC/全小写等变体留给脱敏管线）。
# 标签字符类含 CJK：自定义词库的中文分类名会直接进 token（`{{人名_bcdfgh}}`），
# 不认就会在透传阶段漏还原——而透传阶段恰好是引擎停机时的唯一兜底。
_PT_TOKEN_RX = re.compile(r"\{\{[A-Z0-9\u4e00-\u9fff]{1,12}_[a-z0-9]{6}\}\}")
# 尾部疑似被 TCP 边界切开的半截占位符（"{{IPPR" / "{{IPPUBLIC_qz"）：
# 先扣住等下一块，流末（final=True）再处理
_PT_PARTIAL_RX = re.compile(r"\{\{[A-Za-z0-9_\u4e00-\u9fff]{1,18}$")
# 缓冲硬顶：上游持续推送无帧边界的巨型数据时防无界累积，超限强制按 final 清空
_PT_BUF_MAX = 4 << 20


def _pt_should_restore(ct_lower, encoding):
    """PT 还原启用判据：JSON/SSE/NDJSON 且响应编码可还原。

    gzip/deflate 由调用方配 zlib 流式解压器后再进还原链路（请求侧已恢复
    透传 accept-encoding，不再强制全站非压缩）；brotli 等 stdlib 解不了的
    编码返回 False——压缩字节流不是 UTF-8 文本，errors="replace" 解码再
    回写会把整条响应损坏（脱敏路径 transparent 的 responseheaders 有同款守卫）。
    """
    if "json" not in ct_lower and "text/event-stream" not in ct_lower:
        return False
    enc = (encoding or "").lower().strip()
    return not enc or enc in ("identity", "gzip", "deflate")


def _pt_restore_map():
    """token -> original 映射（只读事件库，60s 缓存；失败返回旧值并留日志）。

    与引擎侧预热同款口径：48h 窗口、凭据类剔除、原文是占位符的剔除。
    事件按 id 倒序（最新在前），setdefault 保证同一 token 以最新事件为准。
    空映射同样吃满 60s 缓存：无 MASK 事件的实例若每次都查库，透传期间
    每请求一次 SELECT 纯属浪费（曾因条件写成 `_PT_RESTORE["map"] and ...`
    而空表永不缓存）。
    """
    with _PT_RESTORE["lock"]:
        now = time.time()
        if _PT_RESTORE["loaded_at"] and now - _PT_RESTORE["loaded_at"] < _PT_RESTORE_TTL:
            return _PT_RESTORE["map"]
        m = {}
        try:
            import sqlite3
            # 数据目录只认一处，不做候选回落：回落等于隔离环境读生产库
            env_dir = os.environ.get("LLM_SHIELD_DATA_DIR")
            if env_dir:
                db_path = os.path.join(env_dir, "shield-events.sqlite3")
            else:
                appdata = os.environ.get("APPDATA")
                db_path = (os.path.join(appdata, "Maskit", "shield-events.sqlite3")
                           if appdata else "shield-events.sqlite3")
            if os.path.isfile(db_path):
                cutoff = now - 48 * 3600
                # 注意：sqlite3 的 with 只管事务不关连接，Windows 下句柄不释放
                # 会锁住数据目录（隔离测试实例 cleanup 直接 PermissionError）。
                conn = sqlite3.connect(db_path, timeout=5)
                try:
                    rows = conn.execute(
                        "SELECT payload FROM events WHERE ts >= ? AND type = 'MASK' "
                        "ORDER BY id DESC LIMIT ?",
                        (cutoff, _PT_RESTORE_MAX_EVENTS),
                    ).fetchall()
                finally:
                    conn.close()
                for (payload_str,) in rows:
                    try:
                        p = json.loads(payload_str)
                        for it in p.get("items", []) or []:
                            tok = it.get("tok")
                            orig = it.get("original")
                            label = it.get("label") or ""
                            if not tok or not orig or not _PT_TOKEN_RX.fullmatch(tok):
                                continue
                            if is_credential(label) or _PT_TOKEN_RX.fullmatch(orig):
                                continue
                            m.setdefault(tok, orig)
                    except Exception:
                        pass
            # 成功才刷新缓存内容；失败保留旧映射。loaded_at 两种情况都刷新：
            # 失败若不刷新，DB 持续故障时每个透传请求都重查一次库 + 刷一条日志。
            _PT_RESTORE["map"] = m
            _PT_RESTORE["loaded_at"] = now
        except Exception as e:
            _PT_RESTORE["loaded_at"] = now
            _emit_log(f"[panel] 透传还原映射加载失败(继续用旧值): {e}")
        return _PT_RESTORE["map"]


def _pt_restore_text(text, rmap, stats):
    """占位符还原（尽力而为）：查不到的计入 unresolved 并原样放行。

    替换值按 JSON 字符串转义（json.dumps 去引号）：LLM 响应里占位符出现在
    JSON 字符串值内，原文含引号/换行时必须转义，否则客户端 JSON 解析直接
    报错。纯文本上下文里遇到含引号的原文会多出 \\\" —— 透传兜底可接受的
    残余风险（PII 原文极少含引号）。
    """
    def _sub(m):
        tok = m.group(0)
        orig = rmap.get(tok)
        if orig is None:
            stats.setdefault("unresolved", set()).add(tok)
            return tok
        stats["restored"] = stats.get("restored", 0) + 1
        return json.dumps(orig, ensure_ascii=False)[1:-1]
    return _PT_TOKEN_RX.sub(_sub, text)


def _pt_restore_frames(buf, delim, rmap, stats, final):
    """按帧边界（delim，如 "\\n\\n"/"\\n"）还原 buf 中的完整帧，返回 (输出, 剩余缓冲)。

    delim=None（整包 JSON）：无帧边界可依，靠尾部「疑似半截占位符」扣留
    （_PT_PARTIAL_RX）保证跨 64KB read1 边界切开的占位符等到下一块再还原——
    曾整段直接吐出，占位符跨读边界时既不还原也不计 unresolved。
    剩余缓冲只在非 final 时保留，流末（final=True）全量处理。
    """
    if delim is None:
        if final:
            return _pt_restore_text(buf, rmap, stats), ""
        m = _PT_PARTIAL_RX.search(buf)
        if m:
            return _pt_restore_text(buf[: m.start()], rmap, stats), buf[m.start():]
        return _pt_restore_text(buf, rmap, stats), ""
    out = []
    while True:
        idx = buf.find(delim)
        if idx < 0:
            break
        frame, buf = buf[:idx], buf[idx + len(delim):]
        # 分隔符必须随帧回填，否则 SSE 事件边界（\n\n）被吞、相邻事件粘连
        out.append(_pt_restore_text(frame, rmap, stats) + delim)
    if final:
        if buf:
            out.append(_pt_restore_text(buf, rmap, stats))
        return "".join(out), ""
    # 尾部疑似半截占位符：扣住等下一块，其余照常下发
    m = _PT_PARTIAL_RX.search(buf)
    if m:
        out.append(buf[: m.start()])
        return "".join(out), buf[m.start():]
    return "".join(out), buf


def _pt_restore_chunk(state, data, rmap, stats, final):
    """PT 流式回调的增量入口：state 是调用方持有的 {decoder, buf, delim}。"""
    text = state["decoder"].decode(data, final=final)
    state["buf"] += text
    if state["delim"] == "\n\n":
        # SSE 允许 CRLF；统一成 LF 再切帧（与脱敏管线同款归一化）
        state["buf"] = state["buf"].replace("\r\n", "\n")
    if len(state["buf"]) > _PT_BUF_MAX:
        # 无帧边界的巨型数据：强制按 final 清空，防止缓冲无界增长
        out, state["buf"] = _pt_restore_frames(state["buf"], state["delim"], rmap, stats, True)
        return out
    out, state["buf"] = _pt_restore_frames(state["buf"], state["delim"], rmap, stats, final)
    return out


# PT 上游空闲读超时（秒）：socket timeout 是「单次 recv 的上限」而非总时长，
# 900s 意味着上游静默挂死时客户端要干等 15 分钟才拿 502。SSE 正常事件间隔是
# 秒级，300s 静默基本等于挂死；真有超长思考的模型用户可在上游侧配心跳。
_PT_UPSTREAM_TIMEOUT = 300


def _pt_connect_via_proxy(proxy_host, proxy_port, proxy_is_tls, host, port, timeout, target_tls):
    """经出口代理建到目标 host:port 的连接（CONNECT 隧道）。

    http 代理：http.client 自带 set_tunnel 即可；https 代理（与代理本身先 TLS
    握手再发 CONNECT）http.client 不支持双层 TLS，必须手工编排 socket：
    TCP 连代理 → TLS(代理) → 发 CONNECT → 读 2xx → 目标是 https 再套一层 TLS。
    此前 https:// 出口代理被当明文 TCP 对待，代理期待 TLS 握手却收到明文
    CONNECT，必握手失败（与 mitmproxy via 行为分叉，审计 P1）。
    返回已就绪的 http.client 连接（sock 已注入）；CONNECT 被拒抛 OSError。
    """
    if not proxy_is_tls:
        # https 目标必须用 HTTPSConnection：connect() 在 _tunnel() 后对目标
        # wrap TLS（SNI=目标）；HTTPConnection 的隧道内是明文 HTTP，https 上游
        # 期待 TLS 握手却收到明文，全部请求失败（复审 #1——此前回归于此）
        conn_cls = http.client.HTTPSConnection if target_tls else http.client.HTTPConnection
        conn = conn_cls(proxy_host, proxy_port, timeout=timeout)
        conn.set_tunnel(host, port)
        return conn
    import socket as _socket
    import ssl as _ssl
    raw = _socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    sock = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT).wrap_socket(raw, server_hostname=proxy_host)  # 与代理本身的 TLS 层
    try:
        sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode("ascii"))
        # 响应行 + 头部读完为止（只要状态行就够判断，头部按行吃到空行丢弃）
        status_line = b""
        while b"\r\n" not in status_line:
            b_ = sock.recv(1)
            if not b_:
                raise OSError("egress proxy closed connection during CONNECT")
            status_line += b_
        try:
            status_code = int(status_line.split()[1])
        except (IndexError, ValueError):
            status_code = 0
        if status_code < 200 or status_code >= 300:
            raise OSError(f"egress proxy CONNECT rejected: {status_line.decode('latin-1', 'replace').strip()}")
        while True:  # 吃掉剩余响应头直到空行
            line = b""
            while b"\r\n" not in line:
                b_ = sock.recv(1)
                if not b_:
                    break
                line += b_
            if line in (b"\r\n", b"\n", b""):
                break
        if target_tls:
            sock = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT).wrap_socket(sock, server_hostname=host)  # 隧道内目标 TLS 层
        # 连接类按目标协议选（wrap 后的 sock 是 TLS/明文都与目标匹配）；
        # 必须补 set_tunnel：sock 已注入时 connect() 被跳过、不会重发 CONNECT，
        # 但 putrequest 生成 Host 头读的是 _tunnel_host——漏了它目标会收到
        # 「Host: 代理地址」，按 Host 路由的 CDN（Cloudflare 等）直接 403/421
        conn_cls = http.client.HTTPSConnection if target_tls else http.client.HTTPConnection
        conn = conn_cls(proxy_host, proxy_port, timeout=timeout)
        conn.set_tunnel(host, port)
        conn.sock = sock  # 注入手工建好的连接，后续 request() 直接复用
        return conn
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _make_passthrough_handler(target, proxy_url=None, upstream_name=None):
    parsed = urlparse(target)
    use_https = parsed.scheme == "https"
    host = parsed.hostname
    port = parsed.port or (443 if use_https else 80)
    path_prefix = parsed.path.rstrip("/")
    target_query = parsed.query or ""

    proxy_parsed = urlparse(proxy_url) if proxy_url else None
    proxy_host = proxy_parsed.hostname if proxy_parsed else None
    proxy_port = proxy_parsed.port or (443 if proxy_parsed.scheme == "https" else 80) if proxy_parsed else None
    # 事件库里的 upstream 会出现在日志/诊断导出；不要把配置 URL 的 userinfo/query
    # 当作展示值写进去（实际连接仍使用上面的 parsed target）。
    up_val = _safe_upstream_display(upstream_name) or _safe_target(target)

    class PT(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        # socket 读超时：半开连接（断电/无 FIN）会永久阻塞 handler 线程，
        # ThreadingHTTPServer 线程按连接无上限 → 线程/内存缓慢泄漏（审计 P2）。
        timeout = 300
        # 小块 SSE 立刻下发：Nagle 攒包会把首字节延迟放大几十毫秒
        disable_nagle_algorithm = True

        def log_message(self, *a):
            pass

        def _drain_request_body(self, max_bytes=1 << 20):
            """回错误前尽量读掉请求体：Windows 上关闭带未读数据的 socket 发 RST，
            客户端可能看不到 413/503 响应而是连接重置（注释里描述过的老坑）。"""
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                return
            remaining = min(length, max_bytes)
            try:
                while remaining > 0:
                    got = self.rfile.read(min(remaining, 65536))
                    if not got:
                        break
                    remaining -= len(got)
            except Exception:
                pass

        def _do_forward(self, head=False):
            _fwd_t0 = time.perf_counter()
            _first_byte_ms = None
            headers_sent = False  # mid-stream 失败时禁止再 send_error（会叠状态行损坏响应）
            # Content-Length 缺失/畸形/为 0（GET、无 body POST）→ 空 body；
            # chunked 请求手动解码后按完整 body 转发（http.client 不支持直接透传 chunk 帧）
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except (ValueError, TypeError):
                length = -1
            # 请求体上限：防声明超大正文占满线程/内存（审计性能观察项）
            if length > _MAX_PASSTHROUGH_BODY:
                self._drain_request_body()
                self.send_error(413, "Request body too large")
                return
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                try:
                    body = _read_chunked_body(self.rfile)
                    if len(body) > _MAX_PASSTHROUGH_BODY:
                        self._drain_request_body()
                        self.send_error(413, "Request body too large")
                        return
                    length = len(body)
                except Exception:
                    self.send_error(400)
                    return
            elif length <= 0:
                body = b""
            else:
                body = self.rfile.read(length)

            # 尝试从请求体提取模型名与流式标识（与透明代理 MASK/RESTORE 保持一致）
            req_model = ""
            req_stream = None
            if body:
                try:
                    b_json = json.loads(body.decode("utf-8", errors="ignore"))
                    if isinstance(b_json, dict):
                        req_model = str(b_json.get("model") or "")[:120]
                        if "stream" in b_json:
                            req_stream = "stream" if b_json["stream"] is True else "non_stream"
                except Exception:
                    pass

            client_host = self.client_address[0] if self.client_address else ""
            client_port = self.client_address[1] if self.client_address and len(self.client_address) > 1 else None
            client_str = f"{client_host}:{client_port}" if client_host and client_port else client_host

            # 原样转发客户端头，UA 必须保留（Cloudflare 会按 UA 拦 Python-urllib）。
            # 同名多值头不再互相覆盖：dict 只留最后一个会丢多值语义（mitmproxy
            # 模式保留多值，兜底层丢，两模式行为分叉）。HTTP/1.1 头语义下 ", "
            # 合并等价于逐条发送；Cookie 例外——RFC 6265 的分隔符是 "; "，
            # 用 ", " 合并会让上游把 'sid=1,' 当畸形 cookie，会话静默失效。
            headers = {}
            for k, v in self.headers.items():
                lk = k.lower()
                if lk in ("host", "content-length", "transfer-encoding", "connection", "proxy-connection"):
                    continue
                if k in headers:
                    headers[k] = headers[k] + ("; " if lk == "cookie" else ", ") + v
                else:
                    headers[k] = v
            headers.setdefault("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
            # 还原映射非空时把 accept-encoding 限定到可解编码（gzip/deflate/identity）：
            # 上游若选 br/zstd，压缩字节流 stdlib 解不了，占位符会原样透传给用户
            # 且无任何事件留痕，换回 gzip 又正常——完全无法归因。透传期无还原
            # 期望（映射为空）时不改写，保留完整压缩协商。
            try:
                _may_restore = bool(_pt_restore_map())
            except Exception:
                _may_restore = False
            if _may_restore:
                _ae_key = next((k for k in headers if k.lower() == "accept-encoding"), None)
                if _ae_key:
                    _tokens = [t.strip() for t in headers[_ae_key].split(",") if t.strip()]
                    _ok = ("gzip", "deflate", "identity", "x-gzip")
                    if any(t.split(";")[0].strip() not in _ok for t in _tokens):
                        headers[_ae_key] = "gzip, deflate"
            try:
                if proxy_host and proxy_port:
                    # 走出口代理 CONNECT 隧道（境内中转直连，境外官方 API 走代理）；
                    # https 代理（与代理先 TLS）由 _pt_connect_via_proxy 手工编排
                    conn = _pt_connect_via_proxy(
                        proxy_host, proxy_port,
                        (proxy_parsed.scheme or "http").lower() == "https",
                        host, port, _PT_UPSTREAM_TIMEOUT, use_https)
                else:
                    conn = (http.client.HTTPSConnection(host, port, timeout=_PT_UPSTREAM_TIMEOUT)
                            if use_https else http.client.HTTPConnection(host, port, timeout=_PT_UPSTREAM_TIMEOUT))
            except Exception as e:
                # 建链失败（代理拒绝/不可达）：与转发失败同款 502 + ERR 落库
                try:
                    enqueue_event({
                        "ts": time.time(), "type": "ERR", "host": host, "method": self.command,
                        "path": self.path.split("?")[0], "status": 502, "http_status": 502,
                        "upstream": up_val, "model": req_model or None,
                        "client": client_str, "client_host": client_host, "client_port": client_port,
                        "msg": f"passthrough-connect: {type(e).__name__}: {_safe_public_text(e, 120)}",
                        "upstream_ms": round((time.perf_counter() - _fwd_t0) * 1000, 1),
                        "passthrough": True,
                    })
                except Exception:
                    pass
                # 此处不得 _drain_request_body()：请求体在上方已全量读入内存，
                # rfile 已排空，再按 Content-Length 读会阻塞到 socket 超时
                # （300s）——代理宕机期间每个带 body 的 POST 都白等 5 分钟
                try:
                    self.send_error(502, "透传连接失败，请查看面板日志")
                except Exception:
                    pass
                return
            try:
                # 合并 Target 与客户端请求的 Query 参数，绝不丢失 api-version 等必要参数
                if "?" in self.path:
                    client_pure, client_q = self.path.split("?", 1)
                else:
                    client_pure, client_q = self.path, ""
                merged_path = (path_prefix + client_pure) if path_prefix else client_pure
                queries = [q for q in (target_query, client_q) if q]
                upstream_path = merged_path + ("?" + "&".join(queries) if queries else "")
                conn.request(self.command, upstream_path, body=body, headers=headers)
                resp = conn.getresponse()
                ct_lower = (resp.getheader("Content-Type") or "").lower()
                # 占位符还原（透传体验闭环）：JSON / SSE / NDJSON 且映射非空时启用。
                # 失败兜底：还原链路任何异常都退回原样透传，绝不搞断连接。
                # gzip/deflate 由下面的解压器处理（请求侧已恢复透传 accept-encoding，
                # 不再为了还原把全站响应都打成非压缩——大响应透传变慢，审计 P2）。
                # 解压器只在还原激活（映射非空）时创建：纯解压透传没有任何收益，
                # 却强制剥 Content-Length 改 EOF 定界，把 keep-alive 也一起打断。
                resp_encoding = (resp.getheader("Content-Encoding") or "").lower().strip()
                rmap = _pt_restore_map() if _pt_should_restore(ct_lower, resp_encoding) else {}
                gzip_decomp = None
                if rmap and resp_encoding in ("gzip", "deflate"):
                    gzip_decomp = (zlib.decompressobj(16 + zlib.MAX_WBITS)
                                   if resp_encoding == "gzip"
                                   else zlib.decompressobj())
                pt_state = None
                pt_stats = {}
                if rmap:
                    if "text/event-stream" in ct_lower:
                        _delim = "\n\n"  # SSE 事件以空行分隔
                    elif any(t in ct_lower for t in ("x-ndjson", "ndjson", "jsonl", "jsonlines")):
                        _delim = "\n"    # NDJSON 一行一帧
                    else:
                        _delim = None    # 整包 JSON：无帧边界，靠半截占位符扣留
                    pt_state = {
                        "decoder": codecs.getincrementaldecoder("utf-8")(errors="replace"),
                        "buf": "", "delim": _delim,
                    }
                    pt_stats = {"restored": 0}
                self.send_response(resp.status)
                # 响应定界策略：上游给了 Content-Length（非流式）→ 原样保留，
                # 客户端可 keep-alive 复用连接；SSE/chunked/无长度 → 剥 TE 头 +
                # Connection: close 以 EOF 定界（http.client 已解 chunked 成纯 body）。
                is_streaming = resp.getheader("Transfer-Encoding", "").lower() == "chunked" or \
                    "text/event-stream" in ct_lower or \
                    not resp.getheader("Content-Length")
                if pt_state is not None or gzip_decomp is not None:
                    # 还原/解压会改变 body 字节与长度：必须剥原 Content-Length 改 EOF 定界
                    is_streaming = True
                for k, v in resp.getheaders():
                    lk = k.lower()
                    if lk == "transfer-encoding" or lk == "connection":
                        continue
                    if lk == "content-length" and is_streaming:
                        continue
                    if lk == "content-encoding" and gzip_decomp is not None:
                        continue  # 解压后不再是 gzip，转发该头会让客户端二次解压出错
                    self.send_header(k, v)
                # 客户端请求 Connection: close 时响应必须同款 close，否则客户端
                # 按头等 EOF 永远等不到（BaseHTTPRequestHandler 已解析进
                # self.close_connection，但响应头的 Connection 是这里手发的）。
                client_wants_close = bool(getattr(self, "close_connection", False))
                self.send_header("Connection",
                                 "close" if (is_streaming or client_wants_close) else "keep-alive")
                self.end_headers()
                headers_sent = True  # mid-stream 失败只能断流，不得再 send_error 叠加状态行
                # 流式逐块回传（SSE 兼容：不缓存整段）。
                # 必须用 read1()：read(n) 会攒满 n 字节才返回，LLM SSE 单事件只有
                # 几十~几百字节永远攒不满 64KB → 客户端等整个生成结束才见首字节
                # （实测 read=2.0s 一次性返回 vs read1=0s 逐块返回）。
                sent = 0
                chunks_read = 0
                usage_stream = (SSEUsageAccumulator()
                                if "text/event-stream" in ct_lower
                                else None)
                resp_tail_chunks = []
                tail_len = 0
                raw_deflate_tried = False  # deflate 有 zlib 包装/raw 两种流（HTTP 歧义）
                while True:
                    chunk = resp.read1(65536)
                    chunks_read += 1
                    if not chunk:
                        break
                    if _first_byte_ms is None:
                        _first_byte_ms = (time.perf_counter() - _fwd_t0) * 1000
                    if gzip_decomp is not None:
                        # gzip/deflate 增量解压：解出的明文进还原/下发链路。
                        # deflate 首块解压失败（zlib.error）时回退 raw 解压器重试
                        # 一次——IIS 等服务器常发非合规 raw deflate，硬抛会让
                        # 客户端收到 200 + 空 body 的静默损坏响应
                        raw_chunk = chunk
                        try:
                            chunk = gzip_decomp.decompress(raw_chunk)
                        except zlib.error:
                            if resp_encoding == "deflate" and not raw_deflate_tried:
                                raw_deflate_tried = True
                                gzip_decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                                chunk = gzip_decomp.decompress(raw_chunk)
                            elif chunks_read == 1:
                                # 首块就解压失败 → 上游/反代谎报 Content-Encoding（正文其实是明文）：
                                # 响应头此刻已经发出、Content-Encoding 也已被剥，抛异常只会让客户端拿到
                                # 「200 + 静默截断的 body」。改为放弃解压与还原、把字节原样透传 —— 谎报
                                # 场景下正文本就是明文，原样下发正是客户端要的东西。非首块失败不在此列：
                                # 那是真压缩流中途损坏，只能按原逻辑断流。
                                gzip_decomp = None
                                pt_state = None
                                chunk = raw_chunk
                            else:
                                raise
                        if not chunk:
                            continue  # zlib 内部攒头部/字典时可能整块吃掉不出货
                    if pt_state is not None:
                        # 还原后可能为空串（帧不完整/半截占位符被扣留），跳过写入
                        try:
                            chunk = _pt_restore_chunk(pt_state, chunk, rmap, pt_stats, final=False).encode("utf-8")
                        except Exception:
                            # 还原失败退回原样透传：先吐出已扣住的缓冲（半截帧/占位符
                            # 残片，不吐就丢字），本块再原样下发；后续块不再尝试还原
                            held = (pt_state.get("buf") or "").encode("utf-8", errors="replace")
                            pt_state = None
                            if held:
                                sent += len(held)
                                self.wfile.write(held)
                                self.wfile.flush()
                    if not chunk:
                        continue
                    sent += len(chunk)
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    if usage_stream is not None:
                        # 用量逐行累计，避免长流把 message_start 的输入计数挤出尾部。
                        try:
                            usage_stream.feed(chunk)
                        except Exception:
                            pass  # 计费解析失败不影响原样转发
                    else:
                        # 非 SSE 响应仍只留存尾部，最大 64KB。
                        resp_tail_chunks.append(chunk)
                        tail_len += len(chunk)
                        while tail_len > 65536 and resp_tail_chunks:
                            tail_len -= len(resp_tail_chunks.pop(0))
                # 流末收尾：扣住的不完整帧 / 半截占位符全部按 final 吐出，
                # 否则客户端丢最后几个字（占位符永不闭合时原样放行并计入 unresolved）
                if pt_state is not None:
                    try:
                        tail = _pt_restore_chunk(pt_state, b"", rmap, pt_stats, final=True).encode("utf-8")
                    except Exception:
                        tail = b""
                    if tail:
                        sent += len(tail)
                        self.wfile.write(tail)
                        self.wfile.flush()
                        if usage_stream is None:
                            resp_tail_chunks.append(tail)
                            tail_len += len(tail)
                self.wfile.flush()
                # SSE 保留独立的累计用量；兼容末行没有换行的上游。
                resp_usage = usage_stream.usage if usage_stream is not None else {}
                try:
                    if usage_stream is not None:
                        resp_usage = usage_stream.feed(b"", final=True)
                    elif resp_tail_chunks:
                        tail_text = b"".join(resp_tail_chunks).decode("utf-8", errors="replace")
                        resp_usage = extract_usage(tail_text)
                except Exception:
                    pass
                # 透传期间记 PASS 事件：不脱敏时段的流量也要留痕
                # （此前透传完全不记日志，用户无法确认流量经过了自己）
                try:
                    ev = {
                        "ts": time.time(), "type": "PASS", "host": host, "method": self.command,
                        "path": self.path.split("?")[0], "status": resp.status,
                        "http_status": resp.status,
                        "bytes": sent, "passthrough": True, "upstream": up_val,
                        "model": req_model or None,
                        "stream_mode": req_stream,
                        "stream_actual": "stream" if is_streaming else ("whole" if req_stream == "stream" else None),
                        "usage": resp_usage or None,
                        "client": client_str,
                        "client_host": client_host,
                        "client_port": client_port,
                        # 透传耗时（毫秒）：upstream_ms=总耗时；first_byte_ms=首字节
                        "upstream_ms": round((time.perf_counter() - _fwd_t0) * 1000, 1),
                        "first_byte_ms": round(_first_byte_ms or 0, 1),
                    }
                    # 占位符还原计数（并入 PASS 而不是另发 RESTORE：usage 统计收
                    # RESTORE 与带 usage 的 PASS 各一次，两发会把 token 用量双计）。
                    # unresolved>0 时用户能从日志看出「回复里有占位符没还原」。
                    if pt_stats:
                        ev["restored"] = pt_stats.get("restored", 0)
                        ev["unresolved"] = len(pt_stats.get("unresolved") or ())
                    enqueue_event(ev)
                except Exception:
                    pass
            except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
                # 客户端主动断连（如 Chat 生成中点停止），属正常取消，记 CANCEL 事件，不作为 ERR 告警
                try:
                    enqueue_event({
                        "ts": time.time(), "type": "CANCEL", "host": host, "method": self.command,
                        "path": self.path.split("?")[0], "status": 499, "http_status": 499,
                        "upstream": up_val, "model": req_model or None,
                        "client": client_str, "client_host": client_host, "client_port": client_port,
                        "msg": "客户端主动断连",
                        "upstream_ms": round((time.perf_counter() - _fwd_t0) * 1000, 1),
                        "passthrough": True,
                    })
                except Exception:
                    pass
            except Exception as e:
                # 透传失败记 ERR 事件（曾只发 502 不落库，面板「像没坏」无法排障）。
                # 只记元数据（host/耗时/异常类），不记 body/密钥。
                try:
                    enqueue_event({
                        "ts": time.time(), "type": "ERR", "host": host, "method": self.command,
                        "path": self.path.split("?")[0], "status": 502, "http_status": 502,
                        "upstream": up_val, "model": req_model or None,
                        "client": client_str, "client_host": client_host, "client_port": client_port,
                        "msg": f"passthrough: {type(e).__name__}: {_safe_public_text(e, 120)}",
                        "upstream_ms": round((time.perf_counter() - _fwd_t0) * 1000, 1),
                        "passthrough": True,
                    })
                except Exception:
                    pass
                # headers 已发出时（mid-stream 上游挂死/超时）只能断流：send_error 会
                # 往已发 200 头的流里再写一个 502 状态行，客户端看到的是损坏响应。
                # 必须显式置 close_connection：非流式路径已发 Connection: keep-alive，
                # 不置的话 handler 返回后还在等下一个请求，客户端却在等剩余 body，
                # 双方互等到客户端自身超时（表现为无限转圈而非快速失败）
                try:
                    if not headers_sent:
                        self.send_error(502, "透传转发失败，请查看面板日志")
                    else:
                        self.close_connection = True
                except Exception:
                    pass
            finally:
                conn.close()

        do_GET = _do_forward
        do_POST = _do_forward
        do_PUT = _do_forward
        do_PATCH = _do_forward
        do_DELETE = _do_forward
        # CORS 预检直接转发上游（此前落 BaseHTTPRequestHandler 默认 501，
        # 兜底模式反而制造新故障形态——浏览器客户端在兜底期间预检全挂）
        do_OPTIONS = _do_forward

        def do_HEAD(self):
            # 健康检查：响应头原样转发、不带 body（上游对 HEAD 本就不回 body，
            # read1 循环自然为空）；此前落默认 501，探活全部误报。
            self._do_forward(head=True)

    return PT


# 兜底层并发上限（A-8）：重试风暴下「一连接一线程」会瞬间堆出成百上千线程，
# 每个都在做「转发」或「回 503」这种轻活，线程与内存却按连接数线性上涨。
# 取 128：正常开发（几个 IDE / 几个标签页）永远够，异常风暴时把压力挡在
# 监听队列里（客户端表现为「慢」而不是「连接被拒」），超过 5s 仍抢不到槽位
# 的连接才关掉——**先背压、后丢弃**，避免把用户的日常网络调用误伤成随机失败。
_PASSTHROUGH_CONCURRENCY = max(8, int(os.environ.get("MASKIT_PASSTHROUGH_CONCURRENCY", "128") or 128))
_PASSTHROUGH_SLOT_WAIT_S = float(os.environ.get("MASKIT_PASSTHROUGH_SLOT_WAIT", "5") or 5)


class _PassthroughHTTPServer(http.server.ThreadingHTTPServer):
    """透传 HTTP 服务：handler 线程设 daemon + 读超时，避免面板退出被挂起连接卡住。"""

    daemon_threads = True

    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(_PASSTHROUGH_CONCURRENCY)
        self.overloaded = 0     # 抢不到槽位被关掉的连接数（只用于日志/自检）
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._slots.acquire(timeout=_PASSTHROUGH_SLOT_WAIT_S):
            self.overloaded += 1
            try:
                request.close()
            except Exception:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            try:
                self._slots.release()
            except ValueError:
                pass

    def handle_error(self, request, client_address):
        pass  # 客户端半途断开等错误不刷日志


# 透传层请求体上限（64MB，审计性能观察项）：超大正文会占满线程与内存
_MAX_PASSTHROUGH_BODY = 64 * 1024 * 1024

# 503 占位层只需要从请求体里取一个 model 字段做事件归因（A-8）：
# 截断后的 body 本来就解不出合法 JSON，用正则从头部嗅探即可。
_REJECT_MODEL_SNIFF = 64 * 1024
_REJECT_MODEL_RX = re.compile(rb'"model"[ \t]*:[ \t]*"([^"]{1,120})"')


def _sniff_model(body):
    """从（可能被截断的）请求体头部嗅出 model 字面量；取不到就返回空串。"""
    if not body:
        return ""
    try:
        m = _REJECT_MODEL_RX.search(body)
        return m.group(1).decode("utf-8", errors="ignore") if m else ""
    except Exception:
        return ""


def _stop_mode():
    """代理不可用时的兜底形态。默认 passthrough。

    - passthrough（默认）：透传直连，不脱敏。可用性优先，软件运行未启动代理时
      也能正常转发，客户端请求不中断；启动代理后开启脱敏。
    - error：端口继续监听，任何请求立刻回 503 + shield_unavailable。
      既不明文外传（与 fail-closed 的安全初衷一致），又让客户端拿到明确错误。
    - block：端口完全不监听，客户端直接连不上。
    """
    try:
        mode = str(load_config().get("stop_mode") or "passthrough").strip().lower()
    except Exception:
        return "passthrough"
    return mode if mode in ("error", "passthrough", "block") else "passthrough"


def _passthrough_allowed():
    """是否允许明文透传兜底（仅 stop_mode=passthrough）。

    保留为独立判定：`_start_fallback` 之外，外部脚本/排障时判断「当前会不会明文
    直连」比读三态字符串直观。
    """
    return _stop_mode() == "passthrough"


# 503 兜底日志节流：客户端（IDE）通常会自动重试，不节流会瞬间刷爆事件库
_error_listener_log = {"ts": 0.0, "count": 0}


def _fallback_holds_port(port):
    """当前面板进程自己的兜底服务是否正在监听指定端口。"""
    with _passthrough["lock"]:
        return int(port) in _passthrough["servers"]


def _register_tunnel_sock(sock):
    if sock is None:
        return
    with _passthrough["lock"]:
        _passthrough.setdefault("tunnels", set()).add(sock)


def _unregister_tunnel_sock(sock):
    if sock is None:
        return
    with _passthrough["lock"]:
        tunnels = _passthrough.get("tunnels")
        if isinstance(tunnels, set):
            tunnels.discard(sock)


def _register_tunnel_pair(sock_a, sock_b, stop_event=None):
    """在确认当前兜底实例尚未停止的前提下原子登记一对隧道 socket。"""
    with _passthrough["lock"]:
        if stop_event is not None and stop_event.is_set():
            return False
        tunnels = _passthrough.setdefault("tunnels", set())
        if sock_a is not None:
            tunnels.add(sock_a)
        if sock_b is not None:
            tunnels.add(sock_b)
        return True


def _is_blocked_connect_target(host, port, extra_blocked_ports=None):
    """阻止 CONNECT/代理转发连回本机 5802（防自环）、5801 控制面（防 SSRF）及反代端口。"""
    h = str(host or "").strip().strip("[]").lower().rstrip(".")
    if not h or port <= 0 or port > 65535:
        return True
    h_ip = h.split("%", 1)[0]
    is_loop = False
    try:
        ip_obj = ipaddress.ip_address(h_ip)
        ip_checks = [ip_obj]
        mapped = getattr(ip_obj, "ipv4_mapped", None)
        if mapped is not None:
            ip_checks.append(mapped)
        is_loop = any(x.is_loopback or x.is_unspecified for x in ip_checks)
    except ValueError:
        is_loop = h in {"localhost", "localhost.localdomain"} or h.endswith(".localhost")
    if is_loop:
        blocked = {int(PROXY_PORT), int(SUBSCRIPTION_PORT), int(PANEL_PORT)}
        for ep in (extra_blocked_ports or ()):
            try:
                p_int = int(ep)
                if p_int > 0:
                    blocked.add(p_int)
            except Exception:
                pass
        if int(port) in blocked:
            return True
    return False


def _open_connect_tunnel(host, port, proxy_url=None, timeout=15, extra_blocked_ports=None):
    """为 5802 显式 CONNECT 透传建立到目标的原始双向隧道 socket。"""
    if _is_blocked_connect_target(host, port, extra_blocked_ports=extra_blocked_ports):
        raise ValueError("blocked_connect_target")
    if proxy_url:
        spec = parse_egress_proxy(proxy_url)
        if not spec:
            raise OSError("invalid_egress_proxy")
        p_scheme, (p_host, p_port) = spec
        raw = socket.create_connection((p_host, p_port), timeout=timeout)
        sock = raw
        try:
            if p_scheme == "https":
                import ssl as _ssl
                ctx = _ssl.create_default_context()
                sock = ctx.wrap_socket(raw, server_hostname=p_host)
            host_hdr = f"[{host}]" if ":" in host else host
            sock.sendall(
                f"CONNECT {host_hdr}:{port} HTTP/1.1\r\nHost: {host_hdr}:{port}\r\n\r\n".encode("ascii")
            )
            head = bytearray()
            while b"\r\n\r\n" not in head and b"\n\n" not in head:
                chunk = sock.recv(1)
                if not chunk:
                    raise OSError("egress proxy closed connection during CONNECT")
                head.extend(chunk)
                if len(head) > 16384:
                    raise OSError("egress proxy CONNECT header too large")
            status_line = bytes(head).split(b"\n", 1)[0].strip()
            parts = status_line.split()
            code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            if not (200 <= code < 300):
                raise OSError(f"egress proxy CONNECT rejected: {code}")
            return sock
        except Exception:
            for s in (sock, raw):
                try:
                    s.close()
                except Exception:
                    pass
            raise
    return socket.create_connection((host, port), timeout=timeout)


def _relay_bidirectional(sock_a, sock_b, idle_timeout=300, stop_event=None, write_timeout=30.0):
    """在两个 socket 间执行非阻塞双向透明转发，支持 SSLSocket、半关闭排空与有限超时。"""
    if not _register_tunnel_pair(sock_a, sock_b, stop_event):
        for s in (sock_a, sock_b):
            try:
                s.close()
            except Exception:
                pass
        return
    import ssl as _ssl
    sel = selectors.DefaultSelector()
    peers = {sock_a: sock_b, sock_b: sock_a}
    out = {sock_a: bytearray(), sock_b: bytearray()}
    write_since = {sock_a: None, sock_b: None}
    eof_in = {sock_a: False, sock_b: False}
    shut_out = {sock_a: False, sock_b: False}
    want_rw = {sock_a: None, sock_b: None}  # 仅记录跨向依赖："read"（send 需读）| "write"（recv 需写）
    registered = {}
    high_water = 262144
    last_activity = time.monotonic()

    def _safe_shut_wr(s):
        if isinstance(s, _ssl.SSLSocket):
            return
        try:
            s.shutdown(socket.SHUT_WR)
        except Exception:
            pass

    def _flush_out(s):
        nonlocal last_activity
        buf = out[s]
        while buf:
            try:
                sent = s.send(bytes(buf[:65536]))
            except (BlockingIOError, InterruptedError):
                return True
            except _ssl.SSLWantWriteError:
                if want_rw[s] == "read":
                    want_rw[s] = None
                return True
            except _ssl.SSLWantReadError:
                want_rw[s] = "read"
                return True
            except Exception:
                return False
            if not sent:
                return False
            del buf[:sent]
            if want_rw[s] == "read":
                want_rw[s] = None
            last_activity = time.monotonic()
            write_since[s] = last_activity if buf else None
        return True

    def _drain_in(s):
        nonlocal last_activity
        peer = peers[s]
        while not eof_in[s] and len(out[peer]) < high_water:
            try:
                chunk = s.recv(65536)
            except (BlockingIOError, InterruptedError):
                return True
            except _ssl.SSLWantReadError:
                if want_rw[s] == "write":
                    want_rw[s] = None
                return True
            except _ssl.SSLWantWriteError:
                want_rw[s] = "write"
                return True
            except Exception:
                return False
            if want_rw[s] == "write":
                want_rw[s] = None
            if not chunk:
                eof_in[s] = True
                return True
            was_empty = not out[peer]
            out[peer].extend(chunk)
            last_activity = time.monotonic()
            if was_empty:
                write_since[peer] = last_activity
            if not _flush_out(peer):
                return False
            pend_fn = getattr(s, "pending", None)
            if not (callable(pend_fn) and pend_fn() > 0):
                break
        return True

    try:
        sock_a.setblocking(False)
        sock_b.setblocking(False)
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            now = time.monotonic()
            if (now - last_activity) >= idle_timeout:
                break
            for s in (sock_a, sock_b):
                if out[s] and write_since[s] is not None and (now - write_since[s]) >= write_timeout:
                    return
            for s in (sock_a, sock_b):
                pend_fn = getattr(s, "pending", None)
                if not eof_in[s] and len(out[peers[s]]) < high_water and callable(pend_fn):
                    try:
                        if pend_fn() > 0 and not _drain_in(s):
                            return
                    except Exception:
                        return
            for s in (sock_a, sock_b):
                peer = peers[s]
                if eof_in[peer] and not out[s] and not shut_out[s]:
                    shut_out[s] = True
                    _safe_shut_wr(s)
            if (shut_out[sock_a] and shut_out[sock_b]) or (
                eof_in[sock_a] and eof_in[sock_b] and not out[sock_a] and not out[sock_b]
            ):
                break

            any_events = False
            for s in (sock_a, sock_b):
                ev = 0
                peer = peers[s]
                need_read = (
                    (not eof_in[s] and len(out[peer]) < high_water and want_rw[s] != "write")
                    or want_rw[s] == "read"
                )
                need_write = (bool(out[s]) and want_rw[s] != "read") or want_rw[s] == "write"
                if need_read:
                    ev |= selectors.EVENT_READ
                if need_write:
                    ev |= selectors.EVENT_WRITE
                cur_ev = registered.get(s)
                if ev == 0:
                    if cur_ev is not None:
                        try:
                            sel.unregister(s)
                        except Exception:
                            pass
                        registered.pop(s, None)
                elif cur_ev != ev:
                    try:
                        if cur_ev is None:
                            sel.register(s, ev)
                        else:
                            sel.modify(s, ev)
                        registered[s] = ev
                    except Exception:
                        return
                if ev:
                    any_events = True
            if not any_events:
                break

            wait_s = min(0.25, max(0.05, idle_timeout - (time.monotonic() - last_activity)))
            for s in (sock_a, sock_b):
                if out[s] and write_since[s] is not None:
                    wait_s = min(wait_s, max(0.05, write_timeout - (time.monotonic() - write_since[s])))
            try:
                ready = sel.select(timeout=wait_s)
            except Exception:
                break
            for key, mask in ready:
                s = key.fileobj
                if (mask & selectors.EVENT_READ and want_rw[s] == "read" and out[s]) or (mask & selectors.EVENT_WRITE):
                    if not _flush_out(s):
                        return
                if (mask & selectors.EVENT_WRITE and want_rw[s] == "write" and not eof_in[s]) or (mask & selectors.EVENT_READ):
                    if not (want_rw[s] == "read" and out[s]):
                        if not _drain_in(s):
                            return
    finally:
        _unregister_tunnel_sock(sock_a)
        _unregister_tunnel_sock(sock_b)
        try:
            sel.close()
        except Exception:
            pass
        for s in (sock_a, sock_b):
            try:
                s.close()
            except Exception:
                pass


def _make_connect_passthrough_handler(proxy_url=None, stop_event=None, blocked_ports=None):
    """5802 显式代理暂停期透传处理：支持 CONNECT 隧道直连/出口代理转发。"""
    extra_ports = frozenset(int(p) for p in (blocked_ports or ()) if p)

    class ConnectPT(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        rbufsize = 0  # 禁止 BufferedReader 预读吞掉 CONNECT 后的首个 TLS ClientHello 字节
        timeout = 300
        disable_nagle_algorithm = True

        def log_message(self, *a):
            pass

        def do_CONNECT(self):
            self.close_connection = True
            if stop_event is not None and stop_event.is_set():
                self.send_error(503, "Passthrough stopping")
                return
            target = str(self.path or "").strip()
            host = ""
            port = 443
            if target.startswith("["):
                m = re.match(r"^\[([^\]]+)\]:(\d{1,5})$", target)
                if m:
                    host, port = m.group(1), int(m.group(2))
            elif ":" in target:
                h_part, p_part = target.rsplit(":", 1)
                if p_part.isdigit():
                    host, port = h_part.strip(), int(p_part)
            if _is_blocked_connect_target(host, port, extra_blocked_ports=extra_ports):
                self.send_error(403, "Forbidden proxy target")
                return
            upstream_sock = None
            try:
                upstream_sock = _open_connect_tunnel(
                    host, port, proxy_url=proxy_url, timeout=15, extra_blocked_ports=extra_ports,
                )
                if stop_event is not None and stop_event.is_set():
                    try:
                        upstream_sock.close()
                    except Exception:
                        pass
                    self.send_error(503, "Passthrough stopped")
                    return
                self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.wfile.flush()
            except Exception as e:
                if upstream_sock is not None:
                    try:
                        upstream_sock.close()
                    except Exception:
                        pass
                try:
                    self.send_error(502, _safe_public_text(e, 160))
                except Exception:
                    pass
                return
            _relay_bidirectional(self.connection, upstream_sock, idle_timeout=300, stop_event=stop_event)

        def _do_http_proxy(self, head=False):
            self.close_connection = True
            if stop_event is not None and stop_event.is_set():
                self.send_error(503, "Passthrough stopping")
                return
            parsed = urlsplit(str(self.path or ""))
            scheme = (parsed.scheme or "").lower()
            if scheme not in ("http", "https") or not parsed.hostname:
                self.send_error(400, "Bad proxy request")
                return
            port = parsed.port or (443 if scheme == "https" else 80)
            if _is_blocked_connect_target(parsed.hostname, port, extra_blocked_ports=extra_ports):
                self.send_error(403, "Forbidden proxy target")
                return
            body = b""
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                try:
                    body = _read_chunked_body(self.rfile, limit=_MAX_PASSTHROUGH_BODY)
                except ValueError as e:
                    code = 413 if "too_large" in str(e) else 400
                    self.send_error(code, _safe_public_text(e, 120))
                    return
            else:
                raw_cl = self.headers.get("Content-Length")
                if raw_cl is not None:
                    try:
                        cl = int(str(raw_cl).strip())
                    except (ValueError, TypeError):
                        self.send_error(400, "Invalid Content-Length")
                        return
                    if cl < 0:
                        self.send_error(400, "Invalid Content-Length")
                        return
                    if cl > _MAX_PASSTHROUGH_BODY:
                        self.send_error(413, "Body too large")
                        return
                    if cl > 0:
                        body = self.rfile.read(cl)
            req_path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            conn = None
            try:
                if proxy_url:
                    ps = parse_egress_proxy(proxy_url)
                    if not ps:
                        raise OSError("invalid_egress_proxy")
                    conn = _pt_connect_via_proxy(
                        ps[1][0], ps[1][1], ps[0] == "https",
                        parsed.hostname, port, 30, scheme == "https",
                    )
                else:
                    cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
                    conn = cls(parsed.hostname, port, timeout=30)
                hdrs = {
                    k: v for k, v in self.headers.items()
                    if k.lower() not in {"proxy-connection", "connection", "keep-alive", "host", "transfer-encoding"}
                }
                hdrs["Host"] = parsed.netloc
                if body:
                    hdrs["Content-Length"] = str(len(body))
                conn.request(self.command, req_path, body=body if body else None, headers=hdrs)
                resp = conn.getresponse()
                resp_body = b"" if head else resp.read(_MAX_PASSTHROUGH_BODY + 1)
                if not head and len(resp_body) > _MAX_PASSTHROUGH_BODY:
                    self.send_error(502, "Upstream response too large")
                    return
                self.send_response(resp.status, resp.reason)
                for k, v in resp.getheaders():
                    if k.lower() in {"transfer-encoding", "connection", "content-length"}:
                        continue
                    self.send_header(k, v)
                if not head:
                    self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if not head and resp_body:
                    self.wfile.write(resp_body)
            except Exception as e:
                try:
                    self.send_error(502, _safe_public_text(e, 160))
                except Exception:
                    pass
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        do_GET = _do_http_proxy
        do_POST = _do_http_proxy
        do_PUT = _do_http_proxy
        do_PATCH = _do_http_proxy
        do_DELETE = _do_http_proxy
        do_OPTIONS = _do_http_proxy

        def do_HEAD(self):
            self._do_http_proxy(head=True)

    return ConnectPT


def _make_connect_error_handler():
    """5802 显式代理在 stop_mode=error 下的 503 拒连处理器（覆盖 CONNECT 与 HTTP 方法）。"""
    payload = json.dumps(
        {
            "error": "shield_unavailable",
            "block_source": "fallback",
            "message": "Maskit 脱敏代理当前已暂停，已按 stop_mode=error 拒绝请求。",
        },
        ensure_ascii=False,
    ).encode("utf-8")

    class ConnectERR(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30
        disable_nagle_algorithm = True

        def log_message(self, *a):
            pass

        def _reject(self):
            self.close_connection = True
            self.send_response(503, "Service Unavailable")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(payload)
                except Exception:
                    pass

        do_CONNECT = _reject
        do_GET = _reject
        do_POST = _reject
        do_PUT = _reject
        do_PATCH = _reject
        do_DELETE = _reject
        do_HEAD = _reject
        do_OPTIONS = _reject

    return ConnectERR


def _make_error_handler(upstream_name=None):
    """构造 503 占位 handler：端口有人监听，但明确告知 Shield 不可用。"""

    class ERR(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        # 同 PT：半开连接不能永久占用 handler 线程（审计 P2）
        timeout = 300

        def log_message(self, *a):
            pass

        def _drain_body(self, remain):
            """读完 remain 字节的请求体，但只保留前 _REJECT_MODEL_SNIFF 字节。

            分块读是为了别一次性 `read(64MB)`：畸形 Content-Length 会让进程
            先按声明长度分配缓冲区（与 `_read_chunked_body` 里同一条教训）。
            """
            kept = []
            kept_len = 0
            while remain > 0:
                try:
                    chunk = self.rfile.read(min(remain, 65536))
                except Exception:
                    break
                if not chunk:
                    break
                remain -= len(chunk)
                if kept_len < _REJECT_MODEL_SNIFF:
                    kept.append(chunk)
                    kept_len += len(chunk)
            return b"".join(kept)[:_REJECT_MODEL_SNIFF]

        def _reject(self):
            # 必须读掉请求体：不读干净就回响应，客户端侧常表现为连接重置而非 503。
            # 但**不需要留下整包**——以前是「全量读进内存 + json.loads 一个 64MB 的
            # 字典只为取一个 model 字段」，在重试风暴里这就是纯浪费（A-8）。
            # 现在：排空照旧（防 RST），只保留前 64KB，用正则嗅探 model。
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except (ValueError, TypeError):
                length = 0
            body = b""
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                # chunked 请求体也要读干净（上限内），否则回 503 后未读数据
                # 触发 RST，客户端看到的是连接重置而不是错误信息
                try:
                    body = _read_chunked_body(self.rfile, limit=1 << 20,
                                              keep=_REJECT_MODEL_SNIFF)
                except Exception:
                    body = b""
            elif length > 0:
                body = self._drain_body(min(length, _MAX_PASSTHROUGH_BODY))
            req_model = _sniff_model(body)
            # OpenAI 兼容的错误结构：绝大多数客户端/SDK 会把 error.message 直接显示
            # 出来，用户一眼看到「Shield 没起来」，不必去猜是不是自己网络问题。
            payload = json.dumps({
                "error": {
                    "message": "Data Maskit 脱敏代理当前不可用，请求已被拦截，未发送到上游。"
                               "请打开 Data Maskit 面板查看状态并启动代理。",
                    "type": "shield_unavailable",
                    "code": "shield_unavailable",
                }
            }, ensure_ascii=False).encode("utf-8")
            try:
                self.send_response(503)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
            except Exception:
                return
            # 记 BLOCK 事件（fail-closed 阻断），30s 节流并带累计次数，
            # 避免 IDE 自动重试把事件库刷爆，同时不让用户以为「什么都没发生」
            now = time.time()
            _error_listener_log["count"] += 1
            if now - _error_listener_log["ts"] > 30:
                dropped = _error_listener_log["count"]
                _error_listener_log["ts"] = now
                _error_listener_log["count"] = 0
                client_host = self.client_address[0] if self.client_address else ""
                client_port = self.client_address[1] if self.client_address and len(self.client_address) > 1 else None
                client_str = f"{client_host}:{client_port}" if client_host and client_port else client_host
                try:
                    enqueue_event({
                        "ts": now, "type": "BLOCK",
                        "host": _safe_public_text(self.headers.get("Host", "") or "", 255),
                        "method": self.command, "path": self.path.split("?")[0],
                        "status": 503, "http_status": 503, "reason": "shield_unavailable",
                        # A-7：兜底占位层回的是 503，来源与"上游返回的 503"完全不同，
                        # 必须区分（这是"代理到底有没有在跑"的唯一机器可读依据）。
                        "block_source": "fallback",
                         "upstream": _safe_upstream_display(upstream_name),
                        "model": req_model or None,
                        "client": client_str,
                        "client_host": client_host,
                        "client_port": client_port,
                        "msg": f"代理未运行，已拒绝请求（近 30s 共 {dropped} 次）",
                    })
                except Exception:
                    pass

        do_GET = _reject
        do_POST = _reject
        do_PUT = _reject
        do_PATCH = _reject
        do_DELETE = _reject

    return ERR


def _start_error_listener():
    """启动 503 占位监听：每个 upstream 端口（以及已启用的订阅端口 5802）各一个，保证端口始终有人应答。"""
    with _passthrough["lock"]:
        if _passthrough["servers"]:
            return 0
    # 配置读取必须在 _passthrough["lock"] 之外完成，防止与 cfg_lock 形成 AB-BA 死锁
    cfg = load_config()
    capture_mode = str(cfg.get("capture_mode") or "reverse").strip().lower()
    with _passthrough["lock"]:
        if _passthrough["servers"]:
            return 0
        started = 0
        if capture_mode == "reverse":
            for u in (cfg.get("upstreams") or []):
                port = int(u.get("port") or 0)
                name = str(u.get("name") or "").strip()
                target = str(u.get("target") or "").strip()
                if port <= 0 or port > 65535:
                    continue
                try:
                    srv = _PassthroughHTTPServer((LISTEN_HOST, port), _make_error_handler(upstream_name=name or target))
                    threading.Thread(target=srv.serve_forever, daemon=True).start()
                    _passthrough["servers"][port] = srv
                    started += 1
                except OSError as e:
                    _emit_log(f"[panel] 503 占位端口 {port} 启动失败: {e}")
        if capture_mode == "explicit" and PROXY_PORT not in _passthrough["servers"]:
            try:
                srv = _PassthroughHTTPServer((LISTEN_HOST, PROXY_PORT), _make_connect_error_handler())
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                _passthrough["servers"][PROXY_PORT] = srv
                started += 1
            except OSError as e:
                _emit_log(f"[panel] 订阅端口 {PROXY_PORT} 503 占位启动失败: {e}")
        _passthrough["stop_event"] = None
        _passthrough["mode"] = "error" if started else ""
        state["passthrough"] = False  # 503 占位不是透传，前端不能显示「明文直连」
        state["fallback_mode"] = "error" if started else ""
        if started:
            _emit_log(f"[panel] 已启动 503 占位监听 {started} 个端口"
                      f"（代理不可用，客户端会收到明确错误而非网络异常）")
        return started


def _start_fallback(reason=""):
    """代理不可用时的统一兜底入口，形态由 stop_mode 决定。

    所有「代理没起来/停了/崩了」的路径都必须走这里，不要各自散写
    `if _passthrough_allowed(): _start_passthrough()` —— 那样新增 error 模式时
    会漏掉分支，导致部分路径仍然端口无人监听（客户端看到的还是网络异常）。
    """
    mode = _stop_mode()
    try:
        if mode == "passthrough":
            return _start_passthrough()
        if mode == "error":
            return _start_error_listener()
    except Exception as e:
        _emit_log(f"[panel] 兜底监听启动失败({mode}) {reason}: {e}")
        return 0
    # block：端口完全不监听，客户端直接连不上
    state["fallback_mode"] = ""
    _emit_log(f"[panel] {reason}：stop_mode=block，端口已释放，客户端将断连")
    return 0


def _start_passthrough():
    """启动透传：为每个 upstream 端口（以及已启用的订阅端口 5802）起一个转发线程。已有则跳过。"""
    with _passthrough["lock"]:
        if _passthrough["servers"]:
            return 0
    # 配置读取与出口代理探活必须在 _passthrough["lock"] 之外执行（防锁序反转与持锁阻塞）
    cfg = load_config()
    capture_mode = str(cfg.get("capture_mode") or "reverse").strip().lower()
    egress = cfg.get("egress_proxy") or {}
    egress_url = egress.get("url") if egress.get("enabled") else ""
    blocked_ports = tuple(
        int(u.get("port") or 0) for u in (cfg.get("upstreams") or [])
        if 0 < int(u.get("port") or 0) <= 65535
    )
    sub_egress = detect_upstream() if capture_mode == "explicit" else ""
    with _passthrough["lock"]:
        if _passthrough["servers"]:
            return 0
        stop_ev = threading.Event()
        _passthrough["stop_event"] = stop_ev
        started = 0
        if capture_mode == "reverse":
            for u in (cfg.get("upstreams") or []):
                port = int(u.get("port") or 0)
                target = str(u.get("target") or "").strip()
                name = str(u.get("name") or "").strip()
                if port <= 0 or port > 65535 or not target:
                    continue
                use_proxy = bool(u.get("use_proxy")) and bool(egress_url)
                proxy_url = egress_url if use_proxy else None
                try:
                    srv = _PassthroughHTTPServer((LISTEN_HOST, port), _make_passthrough_handler(target, proxy_url=proxy_url, upstream_name=name))
                    t = threading.Thread(target=srv.serve_forever, daemon=True)
                    srv._serve_thread = t
                    t.start()
                    _passthrough["servers"][port] = srv
                    started += 1
                except OSError as e:
                    _emit_log(f"[panel] 透传端口 {port} 启动失败: {e}")
        if capture_mode == "explicit" and PROXY_PORT not in _passthrough["servers"]:
            proxy_for_connect = sub_egress or None
            try:
                srv = _PassthroughHTTPServer(
                    (LISTEN_HOST, PROXY_PORT),
                    _make_connect_passthrough_handler(
                        proxy_url=proxy_for_connect, stop_event=stop_ev, blocked_ports=blocked_ports,
                    ),
                )
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                srv._serve_thread = t
                t.start()
                _passthrough["servers"][PROXY_PORT] = srv
                started += 1
            except OSError as e:
                _emit_log(f"[panel] 订阅透传端口 {PROXY_PORT} 启动失败: {e}")
        if not started:
            _passthrough["stop_event"] = None
        state["passthrough"] = bool(_passthrough["servers"])
        _passthrough["mode"] = "passthrough" if started else ""
        state["fallback_mode"] = "passthrough" if started else ""
        if started:
            _emit_log(f"[panel] 已启动透传（不脱敏直连）{started} 个端口，客户端可直接使用")
        return started


def _stop_passthrough():
    """停止全部兜底监听（透传或 503 占位），启动 mitmdump 前或退出时必须让出端口。

    先置 stop_event 通知所有在途 CONNECT 握手与双向转发退出，再 shutdown() 并关闭监听与隧道 socket。
    """
    with _passthrough["lock"]:
        ev = _passthrough.get("stop_event")
        _passthrough["stop_event"] = None
        if ev is not None:
            try:
                ev.set()
            except Exception:
                pass
        for srv in _passthrough["servers"].values():
            try:
                t = threading.Thread(target=srv.shutdown, daemon=True)
                t.start()
                t.join(timeout=1.0)
            except Exception:
                pass
        for tsock in list(_passthrough.get("tunnels") or ()):
            try:
                tsock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                tsock.close()
            except Exception:
                pass
        if isinstance(_passthrough.get("tunnels"), set):
            _passthrough["tunnels"].clear()
        for srv in _passthrough["servers"].values():
            try:
                srv.server_close()
            except Exception:
                pass
        _passthrough["servers"].clear()
        _passthrough["mode"] = ""
        state["passthrough"] = False
        state["fallback_mode"] = ""
    return True


# ========== 上游代理检测 ==========
def detect_upstream():
    old_upstream = os.environ.get("LLM_SHIELD_UPSTREAM", "").strip()
    if old_upstream and upstream_available(old_upstream):
        return old_upstream
    return ""


def upstream_available(upstream):
    try:
        parsed = urlparse(upstream)
        host = parsed.hostname
        port = parsed.port
        if not host or not port:
            return False
        if host in {"127.0.0.1", "localhost", "::1"}:
            return _port_listen(port)
        return True
    except Exception:
        return False


_egress_probe_cache = {"lock": threading.Lock(), "data": {}}


def _subscription_enabled(cfg=None):
    c = load_config() if cfg is None else (cfg or {})
    sub = c.get("subscription_proxy")
    return bool(isinstance(sub, dict) and is_true(sub.get("enabled")))


def _enabled_subscription_profile_ids(cfg=None):
    c = load_config() if cfg is None else (cfg or {})
    sub = normalize_subscription_proxy_config(c.get("subscription_proxy"))
    if not sub.get("enabled"):
        return set()
    return {
        pid for pid, p in (sub.get("profiles") or {}).items()
        if isinstance(p, dict) and p.get("enabled")
    }


def _subscription_has_ws_profile(sub=None):
    """当前启用 profile 中是否包含 WebSocket 推理路径（Codex 等）。

    5803 sidecar 若开启 mitmproxy HTTP/2（http2=true），部分客户端会走
    RFC 8441 扩展 CONNECT 发起 WS，而透明代理层只支持 HTTP/1.1 Upgrade，
    会返回 403 ws_http2_unsupported。因此存在启用 WS profile 时仅对 5803
    sidecar 强制 http2=false（不改主代理，也不改用户全局配置）。
    """
    profs = (sub or {}).get("profiles") if isinstance(sub, dict) else {}
    if not isinstance(profs, dict):
        return False
    for pid, meta in DEFAULT_SUBSCRIPTION_PROFILES.items():
        p = profs.get(pid)
        if isinstance(p, dict) and p.get("enabled") and (meta.get("ws_paths") or []):
            return True
    return False


def _subscription_http2_effective(cfg=None, sub=None):
    c = cfg or {}
    if sub is None:
        sub = normalize_subscription_proxy_config(c.get("subscription_proxy"))
    return bool(c.get("http2", False)) and not _subscription_has_ws_profile(sub)


def _enabling_requires_risk_ack(before_cfg, after_cfg):
    """检测配置前后快照是否存在任一启用位 False -> True 的跃迁。

    接受完整配置对象，也接受已归一化的 subscription_proxy 子对象
    （用于增量配置在写盘前比较）。顶层与全部已注册 profile 任一启用
    都视为风险确认覆盖范围。
    """
    def _norm(c):
        try:
            if isinstance(c, dict) and "subscription_proxy" in c:
                raw = c.get("subscription_proxy")
            else:
                raw = c
            return normalize_subscription_proxy_config(raw)
        except Exception:
            return normalize_subscription_proxy_config(None)

    before_sub = _norm(before_cfg)
    after_sub = _norm(after_cfg)
    if not before_sub.get("enabled") and after_sub.get("enabled"):
        return True
    for pid in DEFAULT_SUBSCRIPTION_PROFILES:
        b = bool(((before_sub.get("profiles") or {}).get(pid) or {}).get("enabled"))
        a = bool(((after_sub.get("profiles") or {}).get(pid) or {}).get("enabled"))
        if not b and a:
            return True
    return False


def _points_to_self_proxy(url, cfg=None):
    """校验出口代理地址是否指向 Maskit 自身监听端口（防自环死锁）。"""
    text = str(url or "").strip()
    if not text:
        return False
    if _value_points_to_shield(text):
        return True
    spec = parse_egress_proxy(text)
    if not spec:
        return False
    host = str(spec[1][0] or "").strip().strip("[]").lower().rstrip(".")
    port = int(spec[1][1])
    if host not in {"127.0.0.1", "localhost", "::1", "0.0.0.0", "::"} and not host.startswith("127."):
        return False
    if port in {int(PROXY_PORT), int(SUBSCRIPTION_PORT), int(PANEL_PORT), _subscription_port(cfg)}:
        return True
    c = load_config() if cfg is None else (cfg if isinstance(cfg, dict) else {})
    for u in (c.get("upstreams") or []):
        try:
            if int(u.get("port") or 0) == port:
                return True
        except Exception:
            pass
    return False


def _is_loopback_probe_host(host):
    h = str(host or "").strip().strip("[]").lower().rstrip(".")
    return h in {"127.0.0.1", "localhost", "::1"} or h.startswith("127.")


def _probe_tcp_reachable(host, port, timeout=None, fresh=False):
    """带 5s TTL 缓存的真实 TCP 端口探活（回环 0.35s / 非回环 2.5s，避免远程 VPN/Tailscale 出口抖动误判）。"""
    h = str(host or "").strip().strip("[]").lower().rstrip(".")
    key = (h, int(port or 0))
    if not key[0] or key[1] <= 0 or key[1] > 65535:
        return False
    is_loopback = _is_loopback_probe_host(h)
    eff_timeout = (0.35 if is_loopback else 2.5) if timeout is None else float(timeout)
    now = time.monotonic()
    if not fresh:
        with _egress_probe_cache["lock"]:
            rec = _egress_probe_cache["data"].get(key)
            if rec and (now - rec[0]) < 5.0:
                return bool(rec[1])
    ok = False
    # 非回环出口（如 Tailscale/VPN 代理）偶发单次 SYN 丢包时在 fresh 复核场景重试一次，
    # 避免短暂抖动触发整个混合 mitmdump 重启，造成 187xx 端口全量 ECONNREFUSED 闪断。
    attempts = 2 if (fresh and not is_loopback) else 1
    for idx in range(attempts):
        try:
            with socket.create_connection((key[0], key[1]), timeout=eff_timeout):
                ok = True
                break
        except (TimeoutError, socket.timeout):
            if idx + 1 < attempts:
                time.sleep(0.05)
                continue
            ok = False
        except Exception:
            ok = False
            break
    with _egress_probe_cache["lock"]:
        _egress_probe_cache["data"][key] = (time.monotonic(), ok)
    return ok


def _detect_wininet_proxy(cfg=None):
    """读取 Windows 当前用户 WinINET 系统代理并清洗自指向（只读，不写入注册表）。"""
    if sys.platform != "win32":
        return ""
    try:
        en_ok, enabled, _ = _read_system_proxy_value("ProxyEnable")
        srv_ok, server, _ = _read_system_proxy_value("ProxyServer")
        if not (en_ok and enabled and srv_ok and server):
            return ""
        raw = str(server).strip()
        cand = ""
        for part in raw.split(";"):
            p = part.strip()
            if p.lower().startswith("https="):
                cand = "http://" + p[6:].strip().removeprefix("http://").removeprefix("https://")
                break
        if not cand:
            cand = parse_system_proxy(raw)
        spec = parse_egress_proxy(cand)
        if not spec:
            return ""
        norm = egress_proxy_url(spec) or ""
        if not norm or _points_to_self_proxy(norm, cfg):
            return ""
        return norm
    except Exception:
        return ""


def _resolve_subscription_egress(cfg=None, probe=True, fresh=False):
    """解析官方订阅通道的出口上游代理，返回 `(url, source, reachable)`。

    不改变 `detect_upstream()` 对外部环境的既有契约，专供订阅通道使用。
    """
    c = load_config() if cfg is None else (cfg or {})
    sub = normalize_subscription_proxy_config(c.get("subscription_proxy"))
    mode = sub.get("egress_mode") or "auto"
    if mode == "direct":
        return "", "direct", True
    first_unreachable = ""
    if mode == "custom":
        raw_url = str(sub.get("egress_url") or "").strip()
        spec = parse_egress_proxy(raw_url)
        if not spec:
            return "", "custom", False
        norm = egress_proxy_url(spec) or ""
        if not norm or _points_to_self_proxy(norm, c):
            return "", "custom", False
        ok = _probe_tcp_reachable(spec[1][0], spec[1][1], fresh=fresh) if probe else True
        return norm, "custom", ok
    global_eg = c.get("egress_proxy") or {}
    if isinstance(global_eg, dict) and global_eg.get("enabled") and global_eg.get("url"):
        spec = parse_egress_proxy(global_eg.get("url"))
        norm = egress_proxy_url(spec) if spec else ""
        if spec and norm and not _points_to_self_proxy(norm, c):
            if not probe or _probe_tcp_reachable(spec[1][0], spec[1][1], fresh=fresh):
                return norm, "config_egress", True
            # 候选存在但探活失败：记住它，最后用来区分「不可达」与「显式直连」。
            first_unreachable = first_unreachable or norm
    env_up = detect_upstream()
    if env_up and not _points_to_self_proxy(env_up, c):
        spec = parse_egress_proxy(env_up)
        norm = egress_proxy_url(spec) if spec else ""
        if spec and norm:
            if not probe or _probe_tcp_reachable(spec[1][0], spec[1][1], fresh=fresh):
                return norm, "env_upstream", True
            first_unreachable = first_unreachable or norm
    win_up = _detect_wininet_proxy(c)
    if win_up and not _points_to_self_proxy(win_up, c):
        spec = parse_egress_proxy(win_up)
        norm = egress_proxy_url(spec) if spec else ""
        if spec and norm:
            if not probe or _probe_tcp_reachable(spec[1][0], spec[1][1], fresh=fresh):
                return norm, "system_proxy", True
            first_unreachable = first_unreachable or norm
    # auto 模式把所有候选都探过了。走到这里有两种完全不同的处境，必须分开报：
    #   · 一个候选都没有（用户没配代理、系统也没开）→ 真·直连，reachable=True，正常放行；
    #   · 有候选但全不可达（开机时 Maskit 先于代理软件启动）→ 这是**故障**，
    #     必须返回 reachable=False，让调用方按 fail-closed 处理。
    # 此前两种情况都返回 `("", "direct", True)`，于是「代理还没起来」被当成
    # 「用户选了直连」，订阅通道静默以 --mode regular 直连出网，且面板显示正常。
    # 实测事故 2026-12-04：重启电脑后 Maskit 09:14:41 起、Clash 09:27:50 才起，
    # agy 经 5803 全程 TLS handshake timeout，用户无从发现。
    if first_unreachable:
        return "", "auto_unreachable", False
    return "", "direct", True


def _subscription_restart_signature(cfg, probe=False, fresh=False, *, resolved_url=None):
    """配置比较默认不探活，运行签名直接使用选定的出口。"""
    sub = normalize_subscription_proxy_config((cfg or {}).get("subscription_proxy"))
    if not sub.get("enabled"):
        return (False,)
    if resolved_url is None:
        resolved_url, _src, _ok = _resolve_subscription_egress(cfg, probe=probe, fresh=fresh)
    return (True, sub["port"], sub.get("egress_mode"), resolved_url,
            tuple(subscription_mitm_hosts(sub)), _subscription_http2_effective(cfg, sub))


def parse_system_proxy(server):
    server = str(server or "").strip()
    if not server:
        return ""
    # IE 多协议格式：http=host;https=host;socks=host —— 取 http 段
    seg = ""
    for part in server.split(";"):
        if part.startswith("http="):
            seg = part[len("http="):]
            break
    if not seg:
        seg = server.split(";")[0]
    for pre in ("http://", "https://", "http=", "https="):
        if seg.startswith(pre):
            seg = seg[len(pre):]
    if not seg or seg.endswith(f":{PROXY_PORT}"):
        return ""
    return "http://" + seg


def _port_listen(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


# netstat 结果 3s TTL 缓存：api_status 被前端 2.5s 轮询高频调用，每次 spawn
# netstat 子进程实测中位数 ~54ms，常驻面板时持续消耗 CPU/句柄。
# 缓存「最近一次 netstat 解析出的全部监听端口 → PID 集合」，
# 调用方按各自 wanted 过滤后返回，端口集合不同也能复用同一份快照。
_netstat_cache = {"ts": 0.0, "data": {}, "full": False, "covered": set()}
_netstat_cache_lock = threading.Lock()


def _posix_listening_port_pids(wanted):
    """读取 POSIX 监听 socket，并尽量映射到进程 PID。

    Docker 基础镜像通常没有 `netstat`/`ss`/`lsof`，仅用 TCP connect 探测虽然
    能知道端口存活，却无法清理崩溃残留。Linux 优先读 procfs（无额外依赖），
    macOS/无 procfs 环境再回退到 lsof/ss；映射失败时保留空 PID 集合，调用方
    仍可使用端口存在性，而不会误杀 PID 1 或其他进程。
    """
    wanted = {int(p) for p in wanted if int(p) > 0}
    found = {}
    socket_inodes = {}
    proc_net = Path("/proc/net")
    read_proc_net = False
    if proc_net.is_dir():
        for name in ("tcp", "tcp6"):
            path = proc_net / name
            try:
                rows = path.read_text(encoding="ascii", errors="ignore").splitlines()
                read_proc_net = True
            except Exception:
                continue
            for row in rows[1:]:
                parts = row.split()
                # local_address, state, inode are fields 1, 3, 9 in procfs.
                if len(parts) < 10 or parts[3].upper() != "0A":
                    continue
                try:
                    port = int(parts[1].rsplit(":", 1)[1], 16)
                    inode = parts[9]
                except (ValueError, IndexError):
                    continue
                if port in wanted and inode:
                    socket_inodes.setdefault(port, set()).add(inode)
        for port in socket_inodes:
            found[port] = set()
        if socket_inodes:
            proc_root = Path("/proc")
            try:
                proc_dirs = list(proc_root.iterdir())
            except Exception:
                proc_dirs = []
            inode_to_port = {
                inode: port for port, inodes in socket_inodes.items() for inode in inodes
            }
            for proc_dir in proc_dirs:
                if not proc_dir.name.isdigit():
                    continue
                try:
                    fds = (proc_dir / "fd").iterdir()
                    for fd in fds:
                        try:
                            link = os.readlink(fd)
                        except (FileNotFoundError, PermissionError, OSError):
                            continue
                        if not link.startswith("socket:[") or not link.endswith("]"):
                            continue
                        port = inode_to_port.get(link[8:-1])
                        if port is not None:
                            found.setdefault(port, set()).add(int(proc_dir.name))
                except (FileNotFoundError, PermissionError, NotADirectoryError, OSError):
                    continue
        if read_proc_net:
            return found

    # macOS and stripped-down containers: use available userland tools, always argv-list
    # invocation (no shell) so port values cannot become command syntax.
    for command in ("lsof", "ss"):
        for port in wanted:
            try:
                if command == "lsof":
                    _rc, out = _run_console(
                        ["lsof", "-nP", "-a", "-iTCP:" + str(port), "-sTCP:LISTEN", "-t"],
                        timeout=min(_CMD_TIMEOUT, 5),
                    )
                    pids = {int(x) for x in (out or "").split() if x.isdigit()}
                else:
                    _rc, out = _run_console(["ss", "-ltnpH"], timeout=min(_CMD_TIMEOUT, 5))
                    pids = set()
                    for line in (out or "").splitlines():
                        if not re.search(rf":{port}(?:\s|$)", line):
                            continue
                        pids.update(int(x) for x in re.findall(r"pid=(\d+)", line))
                # lsof exits 1/no output when the port is not listening; do not
                # turn that into a false-positive empty PID set.
                if pids:
                    found[port] = pids
            except (FileNotFoundError, OSError, ValueError):
                continue
        if command == "lsof" and found and len(found) == len(wanted):
            break
        if command == "ss" and found:
            break
    return found


def _harden_data_dir_acl():
    """收紧数据目录 ACL：仅当前用户 + SYSTEM + Administrators 可访问。"""
    if sys.platform != "win32" or not getattr(sys, "frozen", False):
        return
    try:
        domain = os.environ.get("USERDOMAIN", "")
        user = os.environ.get("USERNAME", "")
        principal = f"{domain}\\{user}" if domain and user else user
        _rc, out = _run_console([
            "icacls", str(DATA_ROOT),
            "/inheritance:r",
            "/grant:r", f"{principal}:(OI)(CI)F",
            "SYSTEM:(OI)(CI)F",
            "Administrators:(OI)(CI)F",
        ], timeout=30)
        if _rc != 0:
            _emit_log(f"[panel] 数据目录 ACL 收紧失败: {(out or '').strip()[-200:]}")
            return
        # 显式移除剩余非目标主体（/inheritance:r 只清继承，清不掉显式授予）
        allowed_lower = {principal.lower(), "nt authority\\system",
                         "builtin\\administrators", "ownerrigh", "creatorown"}
        _rc2, out2 = _run_console(["icacls", str(DATA_ROOT)], timeout=30)
        for line in (out2 or "").splitlines():
            line = line.strip()
            # ACL 行格式：首行 `<路径> <SID>:(权限)`，后续行 `<SID>:(权限)`；
            # SID 可能含空格（NT AUTHORITY\SYSTEM）。用最后的 ":(" 定位 SID，
            # 避免路径盘符冒号/内部空格误拆。无 ":(" 的是说明行（已成功处理等）。
            if ":(" not in line:
                continue
            head = line[:line.index(":(")].strip()
            sid = head.split()[-1] if head else ""
            if not sid or "(I)" in line:  # 继承权限：第一步已清，残留跳过
                continue
            if sid.lower() in allowed_lower:
                continue
            # 非目标主体（Everyone/Users/沙箱 SID 等）：显式移除
            _run_console(["icacls", str(DATA_ROOT), "/remove:g", sid], timeout=30)
        _emit_log(f"[panel] 数据目录 ACL 已收紧（仅 {principal} + SYSTEM + Administrators）")
    except Exception as e:
        _emit_log(f"[panel] 数据目录 ACL 收紧异常: {_safe_public_text(e, 240)}")


def _win32_listening_port_pids(wanted=None):
    """Windows 原生 iphlpapi.GetExtendedTcpTable 查询监听端口→PID（零子进程，<0.1ms）。

    wanted=None 时返回全量监听快照（供 _listening_port_pids 缓存复用，避免子集污染）。
    返回 (found_dict, ok_bool)。ok=False 表示 API 不可用，调用方回退 netstat。
    同时扫描 IPv4（AF_INET=2）与 IPv6（AF_INET6=23）监听表。
    """
    if sys.platform != "win32":
        return {}, False
    try:
        import ctypes
        from ctypes import wintypes

        iphlpapi = ctypes.windll.iphlpapi
        tcp_table_owner_pid_listener = 3

        class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("dwState", wintypes.DWORD),
                ("dwLocalAddr", wintypes.DWORD),
                ("dwLocalPort", wintypes.DWORD),
                ("dwRemoteAddr", wintypes.DWORD),
                ("dwRemotePort", wintypes.DWORD),
                ("dwOwningPid", wintypes.DWORD),
            ]

        class _MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("ucLocalAddr", ctypes.c_ubyte * 16),
                ("dwLocalScopeId", wintypes.DWORD),
                ("dwLocalPort", wintypes.DWORD),
                ("ucRemoteAddr", ctypes.c_ubyte * 16),
                ("dwRemoteScopeId", wintypes.DWORD),
                ("dwRemotePort", wintypes.DWORD),
                ("dwState", wintypes.DWORD),
                ("dwOwningPid", wintypes.DWORD),
            ]

        def _query(af, row_cls):
            size = wintypes.DWORD(0)
            # ERROR_INSUFFICIENT_BUFFER = 122
            rc = iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, af, tcp_table_owner_pid_listener, 0)
            if rc not in (0, 122) or size.value < 4:
                return []
            for _ in range(3):
                buf_size = int(size.value) + 256
                buf = ctypes.create_string_buffer(buf_size)
                size.value = buf_size
                rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, af, tcp_table_owner_pid_listener, 0)
                if rc == 0:
                    num = ctypes.c_uint32.from_buffer(buf, 0).value
                    row_size = ctypes.sizeof(row_cls)
                    offset = 4
                    rows = []
                    for _i in range(num):
                        if offset + row_size > len(buf):
                            break
                        row = row_cls.from_buffer_copy(buf, offset)
                        offset += row_size
                        port = socket.ntohs(row.dwLocalPort & 0xFFFF)
                        pid = int(row.dwOwningPid)
                        if port:
                            rows.append((port, pid))
                    return rows
                if rc != 122:
                    break
            return []

        found = {}
        ok_any = False
        for af, row_cls in ((2, _MIB_TCPROW_OWNER_PID), (23, _MIB_TCP6ROW_OWNER_PID)):
            rows = _query(af, row_cls)
            if rows:
                ok_any = True
            for port, pid in rows:
                if wanted is None or port in wanted:
                    found.setdefault(port, set()).add(pid)
        return found, ok_any
    except Exception:
        return {}, False


def _listening_port_pids(ports, fresh=False):
    """一次 netstat 返回指定监听端口 -> PID，避免逐端口 0.3s 超时累加。

    结果 3s TTL 缓存（_netstat_cache）：api_status 轮询不必每次都起子进程。
    注意：netstat 原始行全量解析后缓存，再按 wanted 过滤返回。

    **启停路径必须传 fresh=True**（强制绕过并刷新缓存）。曾一律吃缓存：
    start_proxy 在 _stop_passthrough() 真实释放端口后立刻查占用，读到的却是 3s 内
    「透传/上一个 mitmdump 还在监听」的旧快照 → 误判「端口被非 mitmdump 进程占用，
    无法启动」；_free_upstream_ports() 也杀不掉（那 PID 就是面板自己，被 os.getpid()
    排除），sleep(0.3) 后复查仍在同一个缓存窗口内，于是必然启动失败。
    最稳定的踩法是「停止 → 立刻启动」：stop_proxy 杀完进程后自己查一次残留端口，
    正好把「mitmdump 还在监听」写进缓存，紧接着的 start_proxy 直接读到它。
    叠加 stop_mode 不兜底时全部 upstream 端口无人监听 → 客户端集体断网，
    正是「偶发性、软件启动了也不能正常转发」的主因（v1.5.61 修）。
    """
    wanted = {int(p) for p in ports if int(p) > 0}
    if not wanted:
        return {}
    now = time.time()
    if not fresh:
        with _netstat_cache_lock:
            ts_cur = float(_netstat_cache.get("ts") or 0.0)
            if ts_cur > 0.0 and (now - ts_cur) < 3.0:
                is_full = bool(_netstat_cache.get("full"))
                covered = _netstat_cache.get("covered") or set()
                if is_full or wanted.issubset(covered):
                    cached = _netstat_cache.get("data") or {}
                    return {port: set(pids) for port, pids in cached.items() if port in wanted}
    found = {}
    full_snapshot = False
    if sys.platform != "win32":
        found = _posix_listening_port_pids(wanted)
    else:
        win_found, win_ok = _win32_listening_port_pids(None)
        if win_ok:
            full_snapshot = True
            found = win_found
        else:
            try:
                _rc, out = _run_console(["netstat", "-ano", "-p", "tcp"], timeout=min(_CMD_TIMEOUT, 5))
            except Exception:
                out = ""
            if out and out.strip():
                full_snapshot = True
                for line in out.splitlines():
                    if "LISTENING" not in line.upper() and "LISTEN" not in line.upper():
                        continue
                    parts = line.split()
                    if len(parts) < 5:
                        continue
                    try:
                        port = int(parts[1].rsplit(":", 1)[-1])
                        pid = int(parts[-1])
                    except Exception:
                        continue
                    found.setdefault(port, set()).add(pid)
    # 端口表取不到时（Windows 的 netstat 被安全软件/组策略拦截、连接数大导致 5s
    # 超时，或精简镜像缺 ss/lsof），连接探测只补充端口存在性，不伪造 PID
    # （PID 1 可能被误杀）。**必须全平台生效**：Windows 曾只在 netstat 分支取 PID
    # 而没有这段兜底，netstat 一旦返回空，本函数就恒返回空字典，于是：
    # ① 启动就绪判定恒判「端口未监听」，必然等到 _START_READY_TIMEOUT 后报启动失败；
    # ② 端口占用预检永远查不出占用（真冲突被推迟成 60s 后误报「未监听」）；
    # ③ watchdog 每 10s 就把正在正常转发的 mitmdump 杀掉重启（issue #41）。
    # 只探 netstat 未命中的端口：未监听时 connect 立即 RST，不会刷爆 mitmdump 日志。
    for p in wanted - set(found):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.05)
                if s.connect_ex(("127.0.0.1", p)) == 0:
                    found[p] = set()
        except Exception:
            pass
    with _netstat_cache_lock:
        old_ts = float(_netstat_cache.get("ts") or 0.0)
        if full_snapshot or fresh or old_ts <= 0.0 or (now - old_ts) >= 3.0:
            _netstat_cache["ts"] = now
            _netstat_cache["data"] = {p: set(pids) for p, pids in found.items()}
            _netstat_cache["full"] = full_snapshot
            _netstat_cache["covered"] = set(wanted)
        else:
            merged = dict(_netstat_cache.get("data") or {})
            for p in wanted:
                if p in found:
                    merged[p] = set(found[p])
                else:
                    merged.pop(p, None)
            _netstat_cache["data"] = merged
            _netstat_cache["covered"] = set(_netstat_cache.get("covered") or set()) | wanted
    return {port: set(pids) for port, pids in found.items() if port in wanted}


def _expected_listen_ports(cfg=None, capture_mode=None):
    """Main-process readiness excludes the optional subscription process."""
    try:
        cfg = load_config() if cfg is None else cfg
        mode = capture_mode or cfg.get("capture_mode", "reverse")
        if mode == "reverse":
            return sorted({int(u.get("port") or 0) for u in (cfg.get("upstreams") or [])
                           if 0 < int(u.get("port") or 0) <= 65535})
        return [PROXY_PORT]
    except Exception:
        return [PROXY_PORT]


def _process_exists(pid):
    try:
        pid = int(pid)
    except Exception:
        return False
    if pid <= 0:
        return False
    if sys.platform != "win32":
        # POSIX 没有 tasklist/Win32 API；kill(pid, 0) 只探测存在性，不发送信号。
        # 权限不足同样说明进程存在。Linux zombie 已不再提供可用代理进程，视为不存在。
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        try:
            stat = (Path("/proc") / str(pid) / "stat").read_text(
                encoding="ascii", errors="ignore"
            )
            # comm 字段可含空格/括号，状态字段在最后一个 ')' 后的第一个字符。
            state_field = stat.rsplit(")", 1)[-1].strip()
            if state_field.startswith("Z"):
                return False
        except (FileNotFoundError, PermissionError, OSError):
            pass
        return True
    # 优先使用 Win32 OpenProcess + GetExitCodeProcess 探测存活，避免每次拉起 tasklist 子进程
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if handle:
            try:
                exit_code = ctypes.c_uint32(0)
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return exit_code.value == 259  # STILL_ACTIVE
                return True
            finally:
                kernel32.CloseHandle(handle)
        if kernel32.GetLastError() == 5:  # ERROR_ACCESS_DENIED：高权限进程存在
            return True
        return False
    except Exception:
        pass
    try:
        _rc, out = _run_console(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"])
        return bool(out.strip())
    except Exception:
        pass
    return False


def _taskkill_pid(pid):
    try:
        pid = int(pid)
    except Exception:
        return False, "invalid pid"
    if pid <= 0 or pid == os.getpid():
        return False, "refusing to kill current/invalid pid"
    if sys.platform != "win32":
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return False, "process not found"
        except PermissionError:
            return False, "permission denied"
        except OSError as e:
            return False, f"terminate failed: {_safe_public_text(e, 160)}"
        # 给 mitmdump 一个短暂的优雅退出窗口；卡死时升级 SIGKILL，避免端口长期占用。
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if not _process_exists(pid):
                return True, "terminated"
            time.sleep(0.05)
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            return True, "terminated"
        except PermissionError:
            return False, "permission denied"
        except OSError as e:
            return False, f"kill failed: {_safe_public_text(e, 160)}"
        return (not _process_exists(pid)), "killed"
    try:
        _rc, out = _run_console(["taskkill", "/PID", str(pid), "/T", "/F"])
    except Exception as e:
        return False, f"taskkill 超时或失败: {_safe_public_text(e, 260)}"[-300:]
    return _rc == 0, out.strip()[-300:]


def _read_pid_file():
    try:
        return int(PID_FILE.read_text(encoding="utf-8").strip())
    except Exception:
        return None


def _read_process_cmdline(pid):
    """读取进程命令行，供跨平台身份校验使用；失败返回空串。"""
    try:
        pid = int(pid)
    except Exception:
        return ""
    if pid <= 0:
        return ""
    if sys.platform == "win32":
        try:
            _rc, out = _run_console(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine"],
                timeout=min(_CMD_TIMEOUT, 8),
            )
            return out or ""
        except Exception:
            return ""
    proc_cmdline = Path("/proc") / str(pid) / "cmdline"
    try:
        raw = proc_cmdline.read_bytes()
        if raw:
            return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except (FileNotFoundError, PermissionError, OSError):
        pass
    # macOS 没有 procfs；ps 是系统自带且使用 argv 列表，不经过 shell。
    try:
        _rc, out = _run_console(["ps", "-p", str(pid), "-o", "command="], timeout=min(_CMD_TIMEOUT, 5))
        return out or ""
    except Exception:
        return ""


def _value_points_to_shield(value):
    text = str(value or "").lower()
    ports = {str(PROXY_PORT)}
    ports_rx = "|".join(re.escape(p) for p in sorted(ports))
    return re.search(
        rf"(?:127\.0\.0\.1|localhost|\[::1\]|::1):(?:{ports_rx})(?=$|[;/,\s])",
        text,
    ) is not None


def _system_proxy_points_to_shield():
    enabled_exists, enabled, _ = _read_system_proxy_value("ProxyEnable")
    server_exists, server, _ = _read_system_proxy_value("ProxyServer")
    return bool(enabled_exists and enabled and server_exists and _value_points_to_shield(server)), str(server or "")


def _user_env_points_to_shield():
    hits = []
    for name in CLIENT_ENV:
        exists, value = _read_user_env(name)
        if exists and _value_points_to_shield(value):
            hits.append(name)
    return hits


def health_check():
    p = proc["p"]
    tracked_pid = p.pid if p and p.poll() is None else None
    pid_file = _read_pid_file()
    system_proxy_shield, system_proxy_server = _system_proxy_points_to_shield()
    env_hits = _user_env_points_to_shield()
    port_5801 = _port_listen(PANEL_PORT)
    port_5802 = _port_listen(PROXY_PORT)
    stale_pid_file = bool(pid_file and not _process_exists(pid_file))
    cfg = load_config()
    # state["capture_mode"] 只在启停时写入，代理运行中可能还是 None（自启动路径下尤其明显），
    # 直接拿来比对会把 reverse 模式误判成需要 CA 证书 → 健康检查假报错。
    capture_mode = (state.get("capture_mode") if tracked_pid else None) or cfg.get("capture_mode", "reverse")
    issues = []
    if stale_pid_file:
        issues.append("stale_pid_file")
    if system_proxy_shield and not tracked_pid:
        issues.append("system_proxy_points_to_shield_without_proxy")
    if env_hits and not tracked_pid:
        issues.append("user_env_points_to_shield_without_proxy")
    if port_5802 and not tracked_pid and not _fallback_holds_port(PROXY_PORT):
        issues.append("untracked_5802_listener")
    if capture_mode != "reverse" and not CA_CERT.exists():
        issues.append("ca_cert_missing")
    if capture_mode == "local" and not is_admin():
        issues.append("local_mode_needs_admin")

    checks = [
        {
            "id": "panel_port",
            "label": "面板端口 5801",
            "ok": bool(port_5801),
            "detail": "监听中" if port_5801 else "未监听",
            "fixable": False,
        },
        {
            "id": "proxy_process",
            "label": "代理进程",
            "ok": bool(tracked_pid) or not PID_FILE.exists() or not stale_pid_file,
            "detail": f"PID {tracked_pid}" if tracked_pid else ("未运行" if not PID_FILE.exists() else "PID 文件残留"),
            "fixable": bool(stale_pid_file),
            "fix_action": "restore" if stale_pid_file else None,
        },
        {
            "id": "system_proxy",
            "label": "系统代理残留",
            "ok": not (system_proxy_shield and not tracked_pid),
            "detail": system_proxy_server or "未指向 Shield",
            "fixable": bool(system_proxy_shield and not tracked_pid),
            "fix_action": "restore",
        },
        {
            "id": "user_env",
            "label": "用户环境变量残留",
            "ok": not (env_hits and not tracked_pid),
            "detail": ("、".join(env_hits) if env_hits else "未指向 Shield"),
            "fixable": bool(env_hits and not tracked_pid),
            "fix_action": "restore",
        },
        {
            "id": "ca_cert",
            "label": "CA 证书",
            "ok": bool(CA_CERT.exists()) or capture_mode == "reverse",
            "detail": (
                "反向代理模式无需 CA"
                if capture_mode == "reverse"
                else ("已生成" if CA_CERT.exists() else "缺失（透明/显式模式需要）")
            ),
            "fixable": capture_mode != "reverse" and not CA_CERT.exists(),
            "fix_action": "cert",
        },
        {
            "id": "admin",
            "label": "管理员权限",
            "ok": is_admin() or capture_mode != "local",
            "detail": "是" if is_admin() else ("否（透明捕获需要）" if capture_mode == "local" else "否（当前模式不强制）"),
            "fixable": False,
        },
    ]
    # reverse 多端口监听概览。端口可用性单独返回，不计入“网络残留”健康结论：
    # 健康检查的 ok 主要回答是否需要恢复系统环境；端口未监听由 UI 提示重启。
    reverse_ports = []
    port_issues = []
    if capture_mode == "reverse":
        # 端口状态一次 netstat 快照。逐端口 _port_listen 是 0.3s 超时 × N 个 upstream
        # （9 个 ≈ 2.7s 阻塞），且裸 TCP 连接会刷爆 mitmdump 日志、掩盖崩溃现场。
        _ups = cfg.get("upstreams") or []
        sub_on = _subscription_enabled(cfg)
        query_ports = {
            int(u.get("port") or 0) for u in _ups if 0 < int(u.get("port") or 0) <= 65535
        }
        if sub_on:
            query_ports.add(_subscription_port(cfg))
        # 健康检查是用户主动触发（且 recover_network 末尾复查），结论要用来决定
        # 是否重启/修复，必须实时快照，不能吃 3s 缓存。
        _live = _listening_port_pids(query_ports, fresh=True)
        for u in _ups:
            port = int(u.get("port") or 0)
            listening = bool(port and port in _live)
            reverse_ports.append({
                "name": u.get("name"),
                "port": port,
                "listening": listening,
                "expected": bool(tracked_pid),
            })
            if tracked_pid and port and not listening:
                port_issues.append(f"upstream_port_down:{u.get('name')}:{port}")
                checks.append({
                    "id": f"port_{port}",
                    "label": f"客户端端口 {port}（{u.get('name')}）",
                    "ok": False,
                    "detail": "应监听但未监听，建议重启代理",
                    "fixable": True,
                    "fix_action": "restart",
                })
            elif port:
                checks.append({
                    "id": f"port_{port}",
                    "label": f"客户端端口 {port}（{u.get('name')}）",
                    "ok": (not tracked_pid) or listening,
                    "detail": "监听中" if listening else ("未启动" if not tracked_pid else "未监听"),
                    "fixable": bool(tracked_pid and not listening),
                    "fix_action": "restart" if tracked_pid and not listening else None,
                })
        if sub_on:
            sub_port = _subscription_port(cfg)
            sub_listening = sub_port in _live and _subscription_running()
            checks.append({"id": f"subscription_{sub_port}", "label": f"订阅通道端口 {sub_port}",
                           "ok": sub_listening or not state.get("proxy_requested"),
                           "detail": "监听中" if sub_listening else (_subscription["last_error"] or "未启动"),
                           "fixable": False, "fix_action": None})

    # 去重 issues 但保持顺序
    seen = set()
    uniq_issues = []
    for x in issues:
        if x not in seen:
            seen.add(x)
            uniq_issues.append(x)

    return {
        "ok": not uniq_issues,
        "issues": uniq_issues,
        "port_issues": port_issues,
        "checks": checks,
        "admin": is_admin(),
        "panel_port_listening": port_5801,
        "proxy_port_listening": port_5802,
        "tracked_pid": tracked_pid,
        "pid_file": pid_file,
        "pid_file_exists": PID_FILE.exists(),
        "pid_file_process_alive": _process_exists(pid_file) if pid_file else False,
        "stale_pid_file": stale_pid_file,
        "env_backup_exists": ENV_BACKUP_PATH.exists(),
        "system_proxy_points_to_shield": system_proxy_shield,
        "system_proxy_server": system_proxy_server,
        "user_env_points_to_shield": env_hits,
        "ca_cert_exists": CA_CERT.exists(),
        "capture_mode": capture_mode,
        "reverse_ports": reverse_ports,
        "proxy_running": bool(tracked_pid),
    }


def recover_network():
    steps = []
    pid_file = _read_pid_file()
    p = proc["p"]
    tracked_pid = p.pid if p else None

    ok, err = stop_proxy()
    steps.append({"name": "stop_tracked_proxy", "ok": ok, "detail": err or "ok"})

    if pid_file and pid_file == tracked_pid:
        steps.append({"name": "kill_pid_file_process", "ok": True, "detail": f"already stopped tracked proxy: {pid_file}"})
    elif pid_file and _process_exists(pid_file):
        killed, detail = _taskkill_pid(pid_file)
        steps.append({"name": "kill_pid_file_process", "ok": killed, "detail": detail or str(pid_file)})
    elif pid_file:
        steps.append({"name": "kill_pid_file_process", "ok": True, "detail": f"not running: {pid_file}"})
    try:
        PID_FILE.unlink(missing_ok=True)
        steps.append({"name": "remove_pid_file", "ok": True, "detail": "ok"})
    except Exception as e:
        steps.append({"name": "remove_pid_file", "ok": False, "detail": _safe_public_text(e, 240)})

    system_proxy_shield, server = _system_proxy_points_to_shield()
    if ENV_BACKUP_PATH.exists():
        restore_client_env()
        steps.append({"name": "restore_env_backup", "ok": True, "detail": "backup restored"})
    elif system_proxy_shield:
        try:
            _write_system_proxy_value("ProxyEnable", 0)
            _write_system_proxy_value("ProxyServer", None)
            _broadcast_proxy_change()
            steps.append({"name": "disable_shield_system_proxy", "ok": True, "detail": server})
        except Exception as e:
            steps.append({"name": "disable_shield_system_proxy", "ok": False, "detail": _safe_public_text(e, 240)})
    else:
        steps.append({"name": "system_proxy", "ok": True, "detail": "not pointing to Shield"})

    env_hits = _user_env_points_to_shield()
    for name in env_hits:
        try:
            _write_user_env(name, None)
            steps.append({"name": f"clear_user_env:{name}", "ok": True, "detail": "removed"})
        except Exception as e:
            steps.append({"name": f"clear_user_env:{name}", "ok": False, "detail": _safe_public_text(e, 240)})
    if env_hits:
        _broadcast_env_change()
    else:
        steps.append({"name": "user_env", "ok": True, "detail": "not pointing to Shield"})

    if is_admin():
        ok, err = hosts_restore()
        steps.append({"name": "hosts_marker_cleanup", "ok": ok, "detail": err or "ok"})
    else:
        steps.append({"name": "hosts_marker_cleanup", "ok": True, "detail": "skipped: not admin"})

    after = health_check()
    return {"ok": all(s["ok"] for s in steps) and after["ok"], "steps": steps, "health": after}


# ========== mitmdump 子进程 ==========
def _mitmdump_argv0():
    """代理子进程的命令前缀。

    打包态：用引擎自己的 exe + --mitmdump（见 engine_entry._run_as_mitmdump）。
    安装包里没有 mitmdump.exe，裸命令名只能在装了 mitmproxy 的开发机上解析成功；
    干净机器上代理永远起不来，且失败得很安静——端口仍被 503 兜底占着，
    用户看到的是「代理已启动但请求全 503」（SHIELD-NO-MITMDUMP-001）。

    源码态：优先使用当前 Python 解释器同环境（同 Scripts/bin 目录）的 mitmdump，
    避免开发机多 Python 版本共存时 PATH 里没有 Scripts 导致 WinError 2，
    或 PATH 里串到另一个 Python 版本的 mitmdump 而加载错依赖；同环境找不到再回退 PATH。
    """
    if getattr(sys, "frozen", False):
        return [sys.executable, "--mitmdump"]
    exe_dir = Path(sys.executable).resolve().parent
    candidates = (
        [exe_dir / "mitmdump.exe", exe_dir / "Scripts" / "mitmdump.exe"]
        if sys.platform == "win32" else
        [exe_dir / "mitmdump"]
    )
    for candidate in candidates:
        try:
            if candidate.is_file():
                return [str(candidate)]
        except OSError:
            continue
    return ["mitmdump"]


def _sanitized_proxy_env(base_env):
    """剥离指向 Maskit 自身端口的代理变量并注入环回 NO_PROXY，防止 mitmdump 自环死锁。

    frozen 打包分支与源码分支共用同一份清洗逻辑。
    """
    env = dict(base_env)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        val = env.get(k)
        if val and (_value_points_to_shield(val) or _points_to_self_proxy(val)):
            env.pop(k, None)
    required_bypass = ("127.0.0.1", "localhost", "::1")
    for nk in ("NO_PROXY", "no_proxy"):
        existing = [x.strip() for x in str(env.get(nk) or "").split(",") if x.strip()]
        low = {x.lower() for x in existing}
        for item in required_bypass:
            if item.lower() not in low:
                existing.append(item)
                low.add(item.lower())
        env[nk] = ",".join(existing)
    return env


def _child_env_for_mitmdump():
    """构造 mitmdump 子进程环境。

    打包态 PyInstaller 会把 _internal（含自带 pythonXYZ.dll）放进本进程的 DLL 搜索
    路径并写入 PATH。mitmdump.exe 是外部 Python 安装的独立解释器，若先搜到我们打包的
    python314.dll，就会加载错版本运行时，在 import _socket 时直接炸：
        ImportError: Module use of python314.dll conflicts with this version of Python
    （v1.5.44-46 用 Python 3.14 打包、系统 mitmdump 属 3.13 时实际发生，
    表现为「mitmdump 启动失败」且所有 187xx 端口无人监听。）

    因此必须从子进程 PATH 里剔除 bundle 目录，并清掉 PyInstaller 的运行时私有变量，
    让 mitmdump 用它自己那套解释器与 DLL。PYTHONPATH 仍需指向 _BUNDLE_ROOT，
    transparent.py 要从那里 import shield_defaults / event_store。
    """
    base_clean = _sanitized_proxy_env(os.environ)
    if getattr(sys, "frozen", False):
        env = {
            **base_clean,
            "PYTHONUNBUFFERED": "1",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONUTF8": "1",
            "LLM_SHIELD_DATA_DIR": str(DATA_ROOT),
            "MASKIT_OCR_MANIFEST_URL": base_clean.get(
                "MASKIT_OCR_MANIFEST_URL") or OCR_MANIFEST_DEFAULT_URL,
        }
        if _ner_rpc_server is not None and _ner_rpc_server.running:
            env["MASKIT_NER_RPC_URL"] = _ner_rpc_server.url
            env["MASKIT_NER_RPC_TOKEN"] = _ner_rpc_server.token
        return env
    bundle_dirs = set()
    for d in (_BUNDLE_ROOT, getattr(sys, "_MEIPASS", None), Path(sys.executable).parent if getattr(sys, "frozen", False) else None):
        if d:
            bundle_dirs.add(str(Path(d)).rstrip("\\/").lower())
    clean_path = os.pathsep.join(
        seg for seg in (base_clean.get("PATH") or "").split(os.pathsep)
        if seg.strip() and seg.strip().rstrip("\\/").lower() not in bundle_dirs
    )
    env = {
        **base_clean,
        "PYTHONUNBUFFERED": "1",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "LLM_SHIELD_DATA_DIR": str(DATA_ROOT),
        "MASKIT_OCR_MANIFEST_URL": base_clean.get(
            "MASKIT_OCR_MANIFEST_URL") or OCR_MANIFEST_DEFAULT_URL,
        "PYTHONPATH": str(_BUNDLE_ROOT) + os.pathsep + base_clean.get("PYTHONPATH", ""),
        "PATH": clean_path,
    }
    for k in ("_MEIPASS", "_PYI_APPLICATION_HOME_DIR", "_PYI_ARCHIVE_FILE",
              "_PYI_PARENT_PROCESS_LEVEL", "PYTHONHOME"):
        env.pop(k, None)
    if _ner_rpc_server is not None and _ner_rpc_server.running:
        env["MASKIT_NER_RPC_URL"] = _ner_rpc_server.url
        env["MASKIT_NER_RPC_TOKEN"] = _ner_rpc_server.token
    return env


def _spawn_mitmdump_sidecar(args):
    """启动一次短命 mitmdump sidecar（例如生成 CA），返回 Popen。

    必须复用 `_mitmdump_argv0()`：源码态使用 PATH 中的 mitmdump，打包态则
    让当前引擎 exe 进入 `--mitmdump` 分支；直接写裸命令会使干净安装包失效。
    """
    argv = _mitmdump_argv0() + list(args)
    kwargs = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "env": _child_env_for_mitmdump(),
    }
    if sys.platform == "win32":
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if flags:
            kwargs["creationflags"] = flags
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(argv, **kwargs)


def _stop_sidecar_process(sidecar):
    """有界停止证书生成 sidecar，不影响面板正在跟踪的代理进程。"""
    if sidecar is None:
        return
    try:
        if sidecar.poll() is not None:
            return
    except Exception:
        return
    try:
        if sys.platform != "win32":
            pid = int(sidecar.pid)
            pgid = os.getpgid(pid)
            if pgid == pid and pgid != os.getpgrp():
                os.killpg(pgid, signal.SIGTERM)
            else:
                sidecar.terminate()
        else:
            _taskkill_pid(sidecar.pid)
    except Exception:
        try:
            sidecar.terminate()
        except Exception:
            pass
    try:
        sidecar.wait(timeout=3)
    except Exception:
        try:
            sidecar.kill()
        except Exception:
            pass


def _reader(stream):
    """读 mitmdump stdout 的线程。

    历史 bug：text 模式 + encoding=utf-8 下，上游响应里混入非法 UTF-8 字节
    （0xbb 等）时 _readerthread 的 read() 抛 UnicodeDecodeError，线程直接死亡，
    之后 mitmdump 的 SHIELD 事件行再也读不到 → 日志/事件静默丢失（用户看到
    「请求没记录」）。改为二进制读 + errors=replace 手动解码，永不崩。
    """
    try:
        while True:
            chunk = stream.readline()
            if not chunk:
                break
            try:
                _emit_log(chunk.decode("utf-8", errors="replace"))
            except Exception:
                pass
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _start_proxy_locked():
    state["stop_requested"] = False
    state["generation"] = int(state.get("generation", 0)) + 1
    generation = state["generation"]
    state["last_error"] = ""
    cfg = load_config()
    capture_mode = cfg.get("capture_mode", "reverse")
    if capture_mode == "local" and not is_admin():
        return False, "本机透明捕获需要管理员权限，请以管理员身份重新启动 Maskit（或右键 → 以管理员身份运行）"
    if capture_mode != "reverse":
        domains = enabled_domains(cfg)
        if not domains:
            return False, "未配置启用的目标域名"
    use_h2 = "true" if cfg.get("http2", False) else "false"
    up = detect_upstream() if capture_mode == "explicit" else ""
    args = _mitmdump_argv0() + ["-s", str(_BUNDLE_ROOT / "transparent.py")]
    if capture_mode == "local":
        args += ["--mode", "local"]
    elif capture_mode == "reverse":
        ups = cfg.get("upstreams") or []
        if not ups:
            return False, "未配置反向代理 upstream"
        used_ports = set()
        configured_ports = {
            int(u.get("port") or 0) for u in ups
            if 0 < int(u.get("port") or 0) <= 65535
        }
        _stop_passthrough()
        if _listening_port_pids(configured_ports, fresh=True):
            _free_upstream_ports()
            time.sleep(0.3)
        occupied = _listening_port_pids(configured_ports, fresh=True)
        if occupied:
            _start_fallback("端口被占用")
            return False, f"端口 {sorted(occupied)[:3]} 被非 mitmdump 进程占用，无法启动"
        listen_h = LISTEN_HOST
        for u in ups:
            p = int(u.get("port") or 0)
            if p <= 0 or p > 65535:
                return False, f"upstream {u.get('name')} 端口非法: {p}"
            if p in used_ports:
                return False, f"upstream {u.get('name')} 端口重复: {p}"
            used_ports.add(p)
            args += ["--mode", f"regular@{listen_h}:{p}"]
    else:  # explicit
        _stop_passthrough()
        if _listening_port_pids({PROXY_PORT}, fresh=True):
            _free_upstream_ports()
            time.sleep(0.3)
        if _port_listen(PROXY_PORT):
            _start_fallback("端口被占用")
            return False, f"本地代理端口 {PROXY_PORT} 已被占用"
        listen_h = LISTEN_HOST
        args += [
            "--listen-host", listen_h,
            "-p", str(PROXY_PORT),
            "--mode", f"upstream:{up}" if up else "regular",
        ]
    args += [
        "--set", "flow_detail=0",
        "--set", "termlog_verbosity=warn",
        "--set", "connection_strategy=lazy",
        "--set", f"http2={use_h2}",
    ]
    if capture_mode == "explicit":
        allow_hosts = _build_allow_hosts(enabled_domains(cfg))
        if allow_hosts:
            args += ["--allow-hosts", allow_hosts]
    # 透传让位：mitmdump 要占用 upstream 端口，先停掉面板的透传监听。
    # reverse 分支已在端口校验前停过（幂等），此处兜底 explicit/local 模式。
    # 失败路径统一在下方恢复透传，避免"启动失败 → 所有 187xx 端口无人监听"。
    _stop_passthrough()
    try:
        child_env = _child_env_for_mitmdump()
        child_env.pop("MASKIT_SUBSCRIPTION_SIDECAR", None)
        extra_kwargs = {}
        if sys.platform == "win32":
            flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if flags:
                extra_kwargs["creationflags"] = flags
        else:
            # POSIX sidecar 建立独立 session，停止时可连同其可能拉起的子进程一起回收。
            extra_kwargs["start_new_session"] = True
        # Python 3.13 下二进制模式（未启用 text=True）传 bufsize=1 会触发
        # RuntimeWarning: line buffering (buffering=1) isn't supported in binary mode。
        # 此处省略 bufsize（使用默认缓冲），_reader 依然通过 stream.readline() 按行流式读取。
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=child_env,
                             **extra_kwargs)
    except FileNotFoundError:
        _start_fallback("mitmdump 未找到")
        return False, "mitmdump 未找到，请 pip install mitmproxy"
    # 就绪等待：原先固定 sleep(0.8) 只判进程死活，不判端口是否 listen。
    # mitmdump 要加载 transparent.py 并绑定全部 upstream 端口，冷启动实测
    # 常超过 1s；面板过早报「已启动」，客户端此刻连过去就是「网络连接异常」。
    # 必须等**全部**端口就绪：曾只探第一个（upstreams[0].port），其余端口绑定
    # 失败照样报「启动成功」→ 面板显示运行中、那些 upstream 的客户端却连不上，
    # 是「软件启动了也不能转发」的另一条路径。
    # 用 netstat 快照而非逐端口 _port_listen：后者会对已监听端口建立真实 TCP
    # 连接，刷爆 mitmdump 日志并掩盖崩溃现场（见 _listening_port_pids 注释）。
    expect_ports = _expected_listen_ports(cfg, capture_mode)
    ready_deadline = time.time() + _START_READY_TIMEOUT
    ready = False
    missing = list(expect_ports)
    while time.time() < ready_deadline:
        if p.poll() is not None:
            break
        live = _listening_port_pids(expect_ports, fresh=True)
        missing = [x for x in expect_ports if x not in live]
        if not missing:
            ready = True
            break
        time.sleep(0.15)
    if p.poll() is not None or not ready:
        if p.poll() is None:
            # 端口迟迟不 listen：进程还活着但不可用，先杀掉释放端口，避免占端口的僵尸
            _emit_log(f"[panel] mitmdump {_START_READY_TIMEOUT}s 内未监听端口 {missing}，判定启动失败")
            # 现场落盘必须在 kill 之前：这一分支的 mitmdump 真实输出只作为 API 返回值
            # 给前端 toast，用户关掉提示就永久丢失；而 _emit_log 只进内存、进程随后
            # 被强杀，等于启动失败现场什么都不剩（只有 crash-dumps 里才有端口占用表）。
            # @guard G721 这一步的**唯一**目的是在进程还活着时抓端口占用表——命令行只能
            # 对存活 PID 查，kill 之后这段永远为空。输出尾部由下面的
            # `_append_crash_tail` 往同一份里追加，不得为此再 dump 一份。
            _dump_crash_context("startfail")
            try:
                _kill_proxy_tree(p.pid)
            except Exception:
                pass
        out = ""
        try:
            # 进程终止后以有界超时安全读取输出，绝不裸调用可能对存活子进程无界阻塞的
            # p.stdout.read()（Issue #19：弱 CPU 冷启动超时时该调用会永久挂死面板线程）。
            if p.stdout:
                raw = p.stdout.read() if p.poll() is not None else p.communicate(timeout=1.5)[0]
                # Popen 未启用 text=True，读回的是 bytes；不解码会让错误提示渲染成 b'...'
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8", errors="replace")
                out = (raw or "")[-500:]
        except Exception:
            pass
        # @guard G722 输出尾部必须进**同一份**现场：进程还活着时上面已落过盘（为了拿端口表），
        # 这里按启动代次复用同一个路径再追加；进程已退出时这里才第一次落盘（端口表仍可查）。
        # 这段输出原先只进 return 值、作为 API 返回给前端 toast，用户关掉提示就永久丢失。
        _append_crash_tail(_dump_crash_context("startfail"), out)
        _start_fallback("启动失败")
        reason = out.strip() or (f"{_START_READY_TIMEOUT}s 内未监听端口 {missing}"
                                 if not ready else "进程已退出")
        return False, f"mitmdump 启动失败: {reason}"
    proc["p"] = p
    try:
        PID_FILE.write_text(str(p.pid), encoding="utf-8")
    except Exception:
        pass
    state["proxy_running"] = True
    state["proxy_pid"] = p.pid
    state["upstream"] = up
    state["capture_mode"] = capture_mode
    state["started_at"] = time.time()
    state["last_restart_ok_ts"] = time.time()  # watchdog 用：稳定运行 60s 后重置连续崩溃计数
    # 手动/自动启动成功都清失败告警；auto_recovered_at 由 watchdog/
    # _restart_proxy_locked 在自动恢复成功时单独设置，手动启动不显示恢复提示。
    state["auto_recover_fail"] = ""
    state["auto_recovered_at"] = None
    threading.Thread(target=_reader, args=(p.stdout,), daemon=True).start()
    threading.Thread(target=_watchdog, args=(generation,), daemon=True).start()
    if capture_mode == "local":
        _emit_log(f"[panel] 启动本机透明捕获 pid={p.pid} mode=local")
    elif capture_mode == "reverse":
        _emit_log(
            f"[panel] 启动反向代理 pid={p.pid} listen={LISTEN_HOST} upstreams={len(cfg.get('upstreams') or [])}"
        )
    else:
        _emit_log(f"[panel] 启动显式代理 pid={p.pid} listen={listen_h}:{PROXY_PORT} upstream={_safe_target(up) if up else 'direct'}")
    return True, None


def _subscription_container_local_allowed():
    """本机 Docker 桌面场景的显式开关：仅当用户明确设置环境变量时允许容器内启动 5803。

    远程/公网部署绝不默认放开；开启后仍严禁写入宿主机封装，且 compose 示例要求仅绑定 127.0.0.1:5803。
    """
    return bool(
        REMOTE_MODE
        and str(os.environ.get("MASKIT_SUBSCRIPTION_CONTAINER_LOCAL") or "").strip().lower()
        in {"1", "true", "yes", "on"}
    )


def _subscription_support_reason(cfg):
    if REMOTE_MODE and not _subscription_container_local_allowed():
        return "remote_subscription_not_supported"
    configured = (cfg or {}).get("capture_mode", "reverse")
    running_local = bool(proc.get("p") and proc["p"].poll() is None and state.get("capture_mode") == "local")
    if configured == "local" or running_local:
        return "subscription_local_capture_not_supported"
    return ""


def _subscription_port(cfg=None):
    c = load_config() if cfg is None else (cfg or {})
    return normalize_subscription_proxy_config(c.get("subscription_proxy"))["port"]


def _subscription_running():
    p = _subscription.get("p")
    return bool(p is not None and p.poll() is None)


class _SubscriptionStandby(http.server.BaseHTTPRequestHandler):
    """Paused subscription clients fail closed; this listener never connects upstream."""
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def _blocked(self):
        body = b'{"error":"subscription_proxy_stopped","blocking":true}'
        self.send_response(503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    do_CONNECT = do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _blocked

    def log_message(self, *_args):
        pass


class _SubscriptionStandbyServer(http.server.ThreadingHTTPServer):
    # SO_REUSEADDR on Windows can let an unrelated listener share this port.
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def _stop_subscription_proxy(standby=False, cfg=None):
    with _subscription_lock:
        _subscription["generation"] += 1
        p, _subscription["p"] = _subscription.get("p"), None
        _stop_sidecar_process(p)
        server, _subscription["standby"] = _subscription.get("standby"), None
        if server is not None:
            server.shutdown()
            server.server_close()
        _subscription["signature"] = None
        _subscription["runtime_signature"] = None
        _subscription["runtime_egress"] = ""
        _subscription["egress_source"] = ""
        _subscription["egress_degraded"] = False
        allow_standby = (not REMOTE_MODE) or _subscription_container_local_allowed()
        if standby and allow_standby:
            _subscription["port"] = _subscription_port(cfg)
            try:
                port = _subscription_port(cfg)
                if port in (set(_expected_listen_ports(cfg)) | {PROXY_PORT, PANEL_PORT}):
                    return
                bind_host = "0.0.0.0" if _subscription_container_local_allowed() else "127.0.0.1"
                server = _SubscriptionStandbyServer((bind_host, port), _SubscriptionStandby)
                server.daemon_threads = True
                _subscription["standby"] = server
                threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1},
                                 daemon=True).start()
            except OSError as exc:
                _subscription["last_error"] = _safe_public_text(exc, 180)


def _sync_subscription_proxy(cfg, force=False, watch=True, *, egress=None):
    """Synchronize only this channel, never restart or fail the healthy main proxy."""
    sub = normalize_subscription_proxy_config((cfg or {}).get("subscription_proxy"))
    with _subscription_lock:
        try:
            unsupported = _subscription_support_reason(cfg)
            allow_standby = (not REMOTE_MODE) or _subscription_container_local_allowed()
            if not sub["enabled"] or not state.get("proxy_requested") or unsupported:
                if (sub["enabled"] and not unsupported and not _subscription_running()
                        and _subscription.get("standby") is not None and _subscription["port"] == sub["port"]):
                    return False
                _stop_subscription_proxy(standby=sub["enabled"] and allow_standby, cfg=cfg)
                _subscription["last_error"] = unsupported if unsupported and sub["enabled"] else ""
                _subscription["last_logged_error"] = ""
                return False
            signature = _subscription_restart_signature(cfg)
            if not force and signature == _subscription.get("signature") and _subscription_running():
                return True
            if egress is None:
                egress = _resolve_subscription_egress(cfg, probe=True, fresh=True)
            eg_url, eg_src, reachable = egress
            port = sub["port"]
            # 出口不可达且同端口已有健康 standby 监听时，保持原 standby 不拆不建，消除周期性监听空窗。
            if not reachable and (not _subscription_running()) and _subscription.get("standby") is not None and _subscription.get("port") == port:
                err = "subscription_egress_unreachable"
                prev_logged = str(_subscription.get("last_logged_error") or "")
                _subscription["last_error"] = err
                _streak = int(_subscription.get("err_streak") or 0) + 1
                _subscription["err_streak"] = _streak
                if _streak >= _SUB_LOG_AFTER_FAILURES and err != prev_logged:
                    _subscription["last_logged_error"] = err
                    _emit_log(f"[panel] CLI 代理接入通道不可用（连续 {_streak} 次，原代理不受影响）: {err}")
                return False
            _stop_subscription_proxy(cfg=cfg)
            _subscription["port"] = port
            main_ports = set(_expected_listen_ports(cfg)) | {PROXY_PORT, PANEL_PORT}
            if port in main_ports or _listening_port_pids({port}, fresh=True):
                raise ValueError(f"subscription_port_occupied:{port}")
            # fail-closed 边界（smoke_subscription.py 锁定契约）：启动/配置同步时出口探活不可达，
            # 一律拒绝以 upstream 启动并进入 503 blocking standby（避免 CLI 请求在死上游上卡超时），
            # 由 _subscription_watchdog 按退避间隔自动重试拉起。
            # 注意与「运行中看门狗」区分：已健康监听的通道在运行中遇到探活瞬时抖动时，
            # 由 _subscription_watchdog 保持现有监听不重启（见该函数 healthy 分支），不在这里反复横跳。
            if not reachable:
                raise ValueError("subscription_egress_unreachable")
            listen_host = "0.0.0.0" if _subscription_container_local_allowed() else "127.0.0.1"
            args = _mitmdump_argv0() + ["-s", str(_BUNDLE_ROOT / "transparent.py"),
                    "--listen-host", listen_host, "-p", str(port),
                    "--mode", f"upstream:{eg_url}" if eg_url else "regular",
                    "--set", "flow_detail=0", "--set", "termlog_verbosity=warn",
                    "--set", "connection_strategy=lazy",
                    "--set", f"http2={'true' if _subscription_http2_effective(cfg, sub) else 'false'}"]
            runtime_signature = _subscription_restart_signature(cfg, resolved_url=eg_url)
            # TLS filtering lives in the addon, so profile changes cannot broaden the old proxy.
            child_env = _child_env_for_mitmdump()
            child_env["MASKIT_SUBSCRIPTION_SIDECAR"] = "1"
            kwargs = {"start_new_session": True} if sys.platform != "win32" else {
                "creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)}
            p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 env=child_env, **kwargs)
            _subscription["p"] = p
            threading.Thread(target=_reader, args=(p.stdout,), daemon=True).start()
            deadline = time.monotonic() + _START_READY_TIMEOUT
            while time.monotonic() < deadline and p.poll() is None:
                if not state.get("proxy_requested"):
                    _stop_subscription_proxy(cfg=cfg)
                    return False
                live = _listening_port_pids({port}, fresh=True)
                # Windows console-script launchers own a child Python listener; its PID differs.
                # The port was checked before spawn, and process liveness is checked above.
                if port in live:
                    prev_logged = str(_subscription.get("last_logged_error") or "")
                    _subscription.update(signature=signature, runtime_signature=runtime_signature,
                                         runtime_egress=eg_url, egress_source=eg_src,
                                         egress_degraded=False,
                                         last_error="", last_logged_error="", err_streak=0)
                    if prev_logged:
                        _emit_log(f"[panel] CLI 代理接入通道已恢复（出口 {eg_src or 'direct'}）")
                    # 降级必须留痕（AGENTS.md §3.8 同纪律）：以 --mode regular 直连跑起来
                    # 却一声不吞，用户就只能看到「面板显示已启用 + 自动出口」，
                    # 实际流量并未过代理。默认配置下 egress_proxy 是开的，走到这里
                    # 几乎只可能是「代理暂时不可达」，属于需要用户知道的事件。
                    if not eg_url and sub.get("egress_mode") != "direct":
                        _emit_log(
                            f"[panel] 订阅通道未走出口代理（mode={sub.get('egress_mode')} "
                            f"source={eg_src or 'none'}），当前直连出站；代理就绪后会自动重建"
                        )
                    generation = _subscription["generation"]
                    if watch:
                        threading.Thread(target=_subscription_watchdog, args=(generation,), daemon=True).start()
                    return True
                time.sleep(0.15)
            raise RuntimeError("subscription_start_failed")
        except Exception as exc:
            _stop_subscription_proxy(standby=sub["enabled"] and allow_standby, cfg=cfg)
            err = _safe_public_text(exc, 180)
            prev_logged = str(_subscription.get("last_logged_error") or "")
            _subscription["last_error"] = err
            _streak = int(_subscription.get("err_streak") or 0) + 1
            _subscription["err_streak"] = _streak
            # 连续失败到阈值才记（见 `_SUB_LOG_AFTER_FAILURES` 的注释）：单次抖动
            # 不产生日志对，真·宕机仍会在 ~1 分钟内留痕。恢复日志只在「曾记过失败」
            # 时打印（`last_logged_error` 非空），所以抖动不会出现「恢复」孤行。
            if _streak >= _SUB_LOG_AFTER_FAILURES and err != prev_logged:
                _subscription["last_logged_error"] = err
                _emit_log(f"[panel] CLI 代理接入通道不可用（连续 {_streak} 次，原代理不受影响）: {err}")
            if watch and state.get("proxy_requested") and sub["enabled"] and allow_standby:
                threading.Thread(target=_subscription_watchdog, args=(_subscription["generation"],), daemon=True).start()
            return False


def _subscription_watchdog(generation):
    failures = 0
    while True:
        time.sleep(min(30, 5 * (2 ** min(failures, 2))))
        cfg = load_config()
        # 锁外执行端口查询、配置签名计算与 TCP 探活，避免阻塞用户启停按钮与配置保存接口。
        # 注意：cur_sig 必须在 _resolve_subscription_egress 之前计算，保持与锁内版本的调用顺序一致。
        with _subscription_lock:
            if generation != _subscription["generation"] or not state.get("proxy_requested"):
                return
            port = _subscription["port"]
            running = _subscription_running()
        listening = _listening_port_pids({port}, fresh=True)
        cur_sig = _subscription_restart_signature(cfg)
        egress = _resolve_subscription_egress(cfg, probe=True, fresh=True)
        eg_url, _eg_src, eg_ok = egress
        with _subscription_lock:
            if generation != _subscription["generation"] or not state.get("proxy_requested"):
                return
            healthy = running and _subscription_running() and port == _subscription["port"] and port in listening
            config_changed = cur_sig != _subscription.get("signature")

            if healthy and not config_changed and not eg_ok:
                # 出口 TCP 探活未通 ≠ 运行参数改变：
                # 1) eg_url 非空且与当前运行上游一致（custom 固定 URL 抖动）：不杀健康监听；
                # 2) eg_url 为空但当前运行态已有 upstream 出口（auto_unreachable 把 URL 隐藏成 ""）：
                #    更绝不能按 eg_url="" 重建成 regular 直连（会绕过代理明文出网）！保持原监听并标记降级。
                cur_egress = str(_subscription.get("runtime_egress") or "")
                if (eg_url and _subscription_restart_signature(cfg, resolved_url=eg_url) == _subscription.get("runtime_signature")) or (
                    not eg_url and cur_egress
                ):
                    if not _subscription.get("egress_degraded"):
                        _subscription["egress_degraded"] = True
                        _emit_log(
                            "[panel] CLI 代理出口探活暂时未通：保持现有监听与上游配置不重启（fail-closed，"
                            "不切换直连），待上游恢复自动可用"
                        )
                    failures = 0
                    continue

            runtime_changed = (
                (not eg_ok and not healthy) or _subscription_restart_signature(cfg, resolved_url=eg_url)
                != _subscription.get("runtime_signature")
            )
            if healthy and not config_changed and not runtime_changed:
                if _subscription.get("egress_degraded"):
                    _subscription["egress_degraded"] = False
                    _emit_log("[panel] CLI 代理接入通道出口代理探活已恢复")
                failures = 0
                continue
            standby_already_ok = (
                not eg_ok and not config_changed and (not _subscription_running())
                and _subscription.get("standby") is not None and _subscription.get("port") == port
            )
            if standby_already_ok:
                failures = min(failures + 1, 2)
                continue
            failures += 1
            _subscription["restarts"] += 1
            _sync_subscription_proxy(cfg, force=True, watch=False, egress=egress)
            generation = _subscription["generation"]


def _schedule_subscription_sync(cfg):
    """Coalesce settings changes; subscription cold starts never delay the main UI switch."""
    with _subscription_sync_lock:
        _subscription_sync_job["cfg"] = copy.deepcopy(cfg)
        if _subscription_sync_job["running"]:
            return
        _subscription_sync_job["running"] = True
        _subscription_sync_idle.clear()

    def run():
        try:
            while True:
                with _subscription_sync_lock:
                    current, _subscription_sync_job["cfg"] = _subscription_sync_job["cfg"], None
                    if current is None:
                        _subscription_sync_job["running"] = False
                        _subscription_sync_idle.set()
                        return
                try:
                    _sync_subscription_proxy(current)
                except Exception as exc:
                    _emit_log(f"[panel] 订阅配置同步失败: {_safe_public_text(exc, 180)}")
        except BaseException:
            with _subscription_sync_lock:
                _subscription_sync_job["running"] = False
                _subscription_sync_idle.set()
            raise
    try:
        threading.Thread(target=run, daemon=True).start()
    except Exception:
        with _subscription_sync_lock:
            _subscription_sync_job["running"] = False
            _subscription_sync_idle.set()
        raise


def _wait_subscription_sync(timeout=15.0):
    """Wait briefly for any queued subscription proxy sync to settle."""
    return _subscription_sync_idle.wait(timeout=max(0.0, float(timeout)))


def start_proxy(include_subscription=True):
    """The single UI start action starts the main and enabled subscription channels."""
    with lock:
        _cancel_pending_restart()
        if include_subscription:
            state["proxy_requested"] = True
        if proc["p"] and proc["p"].poll() is None:
            return False, "已在运行"
        else:
            state["proxy_starting"] = True
            try:
                ok, err = _start_proxy_locked()
            finally:
                state["proxy_starting"] = False
        if not ok and include_subscription:
            state["proxy_requested"] = False
    if include_subscription:
        _schedule_subscription_sync(load_config())
    return ok, err


def _kill_proxy_tree(pid):
    """停止 mitmdump 及其子进程，Windows/POSIX 均不留下占端口的孤儿。"""
    if not pid:
        return
    try:
        pid = int(pid)
    except Exception:
        return
    p = proc.get("p")
    if sys.platform == "win32":
        # taskkill /T /F 会递归处理 mitmdump 拉起的 python 子进程。
        try:
            _taskkill_pid(pid)
        except Exception:
            pass
        # 兜底：再 terminate/kill 一次
        try:
            if p and p.pid == pid and p.poll() is None:
                p.kill()
        except Exception:
            pass
        return

    # POSIX：启动时使用 start_new_session=True，优先终止独立进程组；
    # 不满足该条件时只杀明确跟踪的 Popen 对象/单个 PID，避免误伤宿主进程组。
    group_killed = False
    try:
        pgid = os.getpgid(pid)
        own_pgid = os.getpgrp()
        if pgid == pid and pgid != own_pgid:
            os.killpg(pgid, signal.SIGTERM)
            group_killed = True
    except (ProcessLookupError, PermissionError, OSError):
        pass
    if not group_killed:
        try:
            if p and getattr(p, "pid", None) == pid and p.poll() is None:
                p.terminate()
            else:
                _taskkill_pid(pid)
        except Exception:
            pass
    # 给优雅退出留短窗口，随后对仍存活的已跟踪进程升级 kill。
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            alive = p is not None and getattr(p, "pid", None) == pid and p.poll() is None
            if not alive and not _process_exists(pid):
                break
        except Exception:
            break
        time.sleep(0.05)
    try:
        if p and getattr(p, "pid", None) == pid and p.poll() is None:
            p.kill()
        elif _process_exists(pid) and group_killed:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _is_mitmdump_pid(pid):
    """确认 PID 是自己的 mitmdump 进程（按可执行名 + 命令行校验），防止误杀第三方进程。"""
    try:
        pid = int(pid)
    except Exception:
        return False
    if pid <= 0 or pid == os.getpid():
        return False
    if sys.platform != "win32":
        low = _read_process_cmdline(pid).lower()
        return any(mark in low for mark in ("mitmdump", "mitmproxy.tools", "transparent.py"))
    try:
        _rc, out = _run_console(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"])
    except Exception:
        return False
    name = ""
    try:
        # ⚠️ CSV 列序是 "Image Name","PID","Session Name",... —— 进程名在**第 0 列**。
        # 这里曾写 [1]（拿到的是 PID 字符串），于是 `"mitmdump" in name.lower()` 恒为假，
        # 每次判定都白掉进下面那次 PowerShell `Get-CimInstance`（超时 8s）——
        # 在启停/释放端口路径上意味着「每个 PID 一次 PowerShell」。
        # 实测：`tasklist /FI "PID eq N" /FO CSV /NH` → "pwsh.exe","25228",...
        name = out.splitlines()[0].split(",")[0].strip('"') if out.strip() else ""
    except Exception:
        return False
    if "mitmdump" in name.lower():
        return True
    # tasklist 只给可执行名，而 mitmdump 会再拉 python.exe 子进程持有端口
    # （见 _kill_proxy_tree），必须查命令行才能认出来。
    # 原用 `wmic process ...`：Windows 11 24H2 起系统已默认移除 WMIC（本机
    # `where wmic` 实测找不到），该分支恒抛异常返回 False → python.exe 子进程
    # 永远不被识别 → _free_upstream_ports() 释放不掉端口 → 下次启动直接报
    # 「端口被非 mitmdump 进程占用，无法启动」。改用 CIM（PowerShell 内置，
    # 无外部依赖）。pid 已 int() 过，无注入面。
    try:
        _rc, out2 = _run_console(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine"],
            timeout=min(_CMD_TIMEOUT, 8))
    except Exception:
        return False
    low = (out2 or "").lower()
    # 认两类：mitmdump 本体，以及 mitmdump 拉起、加载了本项目 addon 的 python 子进程。
    # 只匹配 "mitmdump" 会漏掉后者（它的命令行里只有 transparent.py）。
    return "mitmdump" in low or "transparent.py" in low


def _db_size_mib():
    """事件库文件大小（MiB），失败返回 0（仅展示用，不抛）。"""
    try:
        return os.path.getsize(DB_PATH) / (1024 * 1024)
    except Exception:
        return 0.0


# 「本产品引擎进程」的命令行特征：入口脚本名（源码态）+ 打包后的可执行文件名
# （与 src-tauri/src/lib.rs 的 ENGINE_NAMES 保持一致）。全部小写，比对前统一 lower()。
# 刻意**不含**裸产品名 "maskit" / "llmshield"：子串匹配会把「在仓库目录下跑起来、
# 又恰好占用 18701-18719 或某个 upstream 端口」的无关进程误判成本产品面板，进而
# taskkill /T /F 连子孙进程一起杀掉（数据丢失风险，审计 P1）。
_SHIELD_ENGINE_CMDLINE_MARKERS = (
    "panel.py",
    "engine_entry.py",
    "maskitengine",      # MaskitEngine.exe（打包态，新名）
    "llmshieldengine",   # LLMShieldEngine.exe（更名前；新旧版本可能共存于同一台机器）
)


def _is_shield_panel_pid(pid):
    """识别「另一个本产品面板」进程（源码 panel.py 或打包 MaskitEngine.exe）。

    面板自身会起 503 占位/透传监听器占住上游端口（_start_fallback），它不是
    mitmdump 进程，_is_mitmdump_pid 认不出来 → 换实例/重启时端口永远「被非
    mitmdump 进程占用」→ 自动重启失败（实测空窗 29 分钟，只能手动断开再启用）。
    特征：CommandLine 含 panel.py 或产品名；mitmdump 类进程由 _is_mitmdump_pid
    管，这里明确排除避免重复识别。调用方必须已确认该进程占用上游端口。

    产品名要同时认新旧两套（maskit / llmshield）：更名后新旧版本可能共存于同一台
    机器，只认新名会让「旧版占着端口」重新变成认不出的僵局。

    但**不能用裸产品名做子串匹配**：那等于「命令行里出现 maskit 四个字母」就算数，
    任何在仓库目录（`D:\\work\\...\\maskit`）下跑起来、又恰好监听 18701-18719 或
    某个 upstream 端口的无关进程都会被 `taskkill /T /F` 连子孙一起杀掉。这里改成
    只认具体的入口脚本名与打包后的可执行文件名（与 lib.rs 的 ENGINE_NAMES 一致）。
    """
    try:
        pid = int(pid)
    except Exception:
        return False
    if pid <= 0 or pid == os.getpid():
        return False
    if sys.platform != "win32":
        low = _read_process_cmdline(pid).lower()
        if "mitmdump" in low or "mitmproxy.tools" in low or "transparent.py" in low:
            return False
        return any(mark in low for mark in _SHIELD_ENGINE_CMDLINE_MARKERS)
    try:
        _rc, out = _run_console(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine"],
            timeout=min(_CMD_TIMEOUT, 8))
    except Exception:
        return False
    low = (out or "").lower()
    if "mitmdump" in low or "transparent.py" in low:
        return False  # mitmdump 类进程走 _is_mitmdump_pid，不在这里重复识别
    return any(mark in low for mark in _SHIELD_ENGINE_CMDLINE_MARKERS)


def _free_upstream_ports():
    """一次扫描并释放代理端口，避免逐端口 netstat 阻塞启停请求。

    杀两类占用者：mitmdump 相关进程（含 python 子进程），以及另一个 LLM Shield
    面板的 503 占位/透传监听（_is_shield_panel_pid）。曾直接按端口杀 PID，会强杀
    占用 187xx 段的无关第三方进程（数据丢失风险）；也曾在面板 503 占位占端口时
    杀不掉导致自动重启失败——只杀可识别为 Shield 相关、且确在监听上游端口的进程。
    """
    # 隔离防护：若本实例不是主面板 5801（如副端口 5901 测试运行），且主面板正在运行，
    # 绝不能越界强杀主面板正在服务的 18701..18720 端口，防止意外打断正常用户的生产客户端。
    if PANEL_PORT != 5801 and _port_listen(5801):
        return []
    ports = set()
    try:
        ports.add(int(PROXY_PORT))
    except Exception:
        pass
    try:
        for u in (load_config().get("upstreams") or []):
            p = int(u.get("port") or 0)
            if 0 < p < 65536:
                ports.add(p)
    except Exception:
        pass
    # 固定冷门段兜底
    for p in range(18701, 18720):
        ports.add(p)
    port_pids = _listening_port_pids(ports, fresh=True)
    pid_ports = {}
    for port, pids in port_pids.items():
        for pid in pids:
            if pid in (0, os.getpid()):
                continue
            if _is_mitmdump_pid(pid) or _is_shield_panel_pid(pid):
                pid_ports.setdefault(pid, []).append(port)
    freed = []
    for pid, bound_ports in pid_ports.items():
        ok, detail = _taskkill_pid(pid)
        freed.append(f"{','.join(map(str, bound_ports))}->{pid}:{'ok' if ok else detail}")
    return freed


def _stop_proxy_locked(skip_fallback=False):
    state["stop_requested"] = True  # 让 watchdog 知道这是主动停止，不要自动拉起
    state["generation"] = int(state.get("generation", 0)) + 1
    p = proc["p"]
    pid = None
    if p is not None:
        try:
            pid = p.pid
        except Exception:
            pid = None
    if not pid:
        pid = _read_pid_file()
    # 1) 杀进程树（含 mitmdump 拉起的 python 子进程）
    if pid:
        _kill_proxy_tree(pid)
        # 再等一下让端口释放
        try:
            if p and p.poll() is None:
                p.wait(timeout=2)
        except Exception as e:
            _emit_log(f"[panel] 等待进程退出超时(忽略): {_safe_public_text(e, 240)}")
    proc["p"] = None
    state["proxy_running"] = False
    state["proxy_pid"] = None
    state["auto_recovered_at"] = None  # 手动停止后不再提示「已自动恢复」
    state["auto_recover_fail"] = ""  # 手动停止也清失败告警，避免横幅残留
    state["capture_mode"] = load_config().get("capture_mode", "reverse")
    try:
        PID_FILE.unlink(missing_ok=True)
    except Exception as e:
        _emit_log(f"[panel] 删除 PID 文件失败(忽略): {e}")
    if skip_fallback:
        # 退出流程必须立即停止任何已在运行的透传/503 兜底（包括 5802 CONNECT 隧道），
        # 确保软件退出后 5802 严格 fail-closed 停止监听。
        _stop_passthrough()
    # 2) 若端口仍被占，强制清残留（一次 netstat 快照，避免逐端口 0.3s 探测）
    still = []
    try:
        ports = set()
        for u in (load_config().get("upstreams") or []):
            port = int(u.get("port") or 0)
            if port:
                ports.add(port)
        ports.add(PROXY_PORT)
        # fresh=True：刚杀完进程，缓存里还是「在监听」的旧快照，会误判残留
        still = sorted(port for port in _listening_port_pids(ports, fresh=True))
    except Exception as e:
        _emit_log(f"[panel] 停止后端口查询失败(跳过回收检测): {e}")
    if still:
        freed = _free_upstream_ports()
        _emit_log(f"[panel] 停止后端口仍占用 {still}，已强制释放: {freed[:8]}")
    _emit_log("[panel] 停止本地代理")
    # 停止后行为按 stop_mode（见 _stop_mode）：error（默认）= 端口继续监听并回
    # 503 shield_unavailable；passthrough = 明文直连；block = 端口释放、客户端断连。
    if skip_fallback:
        # App 退出专用（skip_fallback=1）：整个引擎进程几秒后就会被壳终止，兜底
        # 监听活不过那几秒、只会把未脱敏明文放出去。用户语义是「我退出了脱敏
        # 网关」，端口释放、客户端 connection refused 才是诚实的行为。
        # 「绝不断网」红线约束的是引擎还在跑的场景（手动停止/崩溃自愈），不约束退出。
        _emit_log("[panel] 已停止代理（退出流程：不挂兜底监听，端口释放、客户端将断连）")
    else:
        _start_fallback("已停止代理")
    return True, None


def stop_proxy(skip_fallback=False, include_subscription=True):
    """The single UI stop action stops every channel; internal recovery is isolated."""
    with lock:
        if include_subscription:
            state["proxy_requested"] = False
        _cancel_pending_restart()
        state["proxy_stopping"] = True
        try:
            result = _stop_proxy_locked(skip_fallback=skip_fallback)
        finally:
            state["proxy_stopping"] = False
    if include_subscription:
        cfg = load_config()
        _stop_subscription_proxy(standby=not skip_fallback and _subscription_enabled(cfg), cfg=cfg)
    return result


def _watchdog(generation=None):
    """守护 mitmdump：进程退出或端口失守时自动拉起（指数退避），上游变化时重启。

    以前只清状态不重启：代理一崩所有 187xx 端口直接拒连，用户要手动回面板点启动，
    而客户端只会看到连接被拒——最难排查的一类"不好用"。
    注意：循环条件不能依赖 state["proxy_running"]（api_status 轮询会写它），
    否则代理一旦退出，下次轮询就把它置 False，watchdog 直接退出不再拉起。
    这里用 stop_requested + generation 判定，只有主动停止或新一轮启停才退出。

    两类故障都要守（v1.5.61 补齐第二类）：
    1. 进程退出 —— p.poll() 可见。
    2. **进程活着但端口没了** —— mitmdump 只绑上部分 --mode 端口，或运行中某个
       listener 挂掉。此前完全不检测：面板显示「运行中」、health_check 也早就
       能算出 port_issues，却只在 UI 写「建议重启」，没有任何自动修复，那条
       upstream 的客户端就一直连不上。这正是「软件启动了也不能正常转发」。
    """
    if generation is None:
        generation = state.get("generation", 0)
    sub_egress_mismatch_streak = 0
    while not state.get("stop_requested"):
        time.sleep(5)
        if generation != state.get("generation"):
            return  # 这是上一轮进程的 watchdog，绝不能干预新一轮启停
        p = proc["p"]
        proc_dead = not p or p.poll() is not None
        port_down = []
        if not proc_dead:
            # local 模式由 WinDivert 透明捕获，不绑固定端口，跳过端口校验，
            # 否则会被恒判故障、无限重启。
            if state.get("capture_mode") != "local":
                try:
                    expect = _expected_listen_ports()
                    if expect:
                        live = _listening_port_pids(expect, fresh=True)
                        port_down = [x for x in expect if x not in live]
                except Exception:
                    port_down = []  # 探测本身失败不算故障，宁可漏报不误杀
            if port_down:
                rounds = int(state.get("port_down_rounds") or 0) + 1
                state["port_down_rounds"] = rounds
                _emit_log(f"[panel] upstream 端口未监听 {port_down}"
                          f"（第 {rounds}/{_PORT_DOWN_RESTART_ROUNDS} 次确认，进程仍存活）")
                if rounds < _PORT_DOWN_RESTART_ROUNDS:
                    continue  # 防抖：单轮可能是 netstat 偶发空结果或端口重绑瞬间
                state["port_down_rounds"] = 0
                _emit_log(f"[panel] 端口 {port_down} 持续未监听，重启代理恢复转发")
                _restart_proxy_locked(f"端口失守 {port_down}")
                return  # 成功则新 watchdog 已起；失败时 _restart_proxy_locked 已排程重试
            state["port_down_rounds"] = 0
        if proc_dead:
            _emit_log("[panel] 检测到 mitmdump 退出")
            _dump_crash_context()
            with lock:
                proc["p"] = None
                state["proxy_pid"] = None
            try:
                PID_FILE.unlink(missing_ok=True)
            except Exception:
                pass
            if state.get("stop_requested"):
                state["proxy_running"] = False
                return
            # 崩溃后先清残留端口占用（挂死的旧 mitmdump / 另一面板的 503 占位监听），
            # 否则自动重启会被「端口被非 mitmdump 进程占用」挡住（曾空窗 29 分钟，
            # 只能手动断开再启用）。清理失败不阻断后续流程。
            try:
                freed = _free_upstream_ports()
                if freed:
                    _emit_log(f"[panel] 已清理残留端口占用: {freed}")
            except Exception as e:
                _emit_log(f"[panel] 清理残留端口占用失败: {e}")
            # 崩溃后立刻按 stop_mode 兜底：error（默认）挂 503 占位监听，
            # 让客户端拿到明确错误而不是「连接被拒」；passthrough 则明文直连。
            _start_fallback("mitmdump 崩溃")
            # 连续崩溃计数跨代际（放 state，成功重启后不清零）：
            # 启动后 <60s 就崩算连续崩溃；稳定运行 60s+ 才算恢复，重置计数
            with lock:
                now = time.time()
                last_ok = state.get("last_restart_ok_ts") or 0
                restarts = state.get("restarts") or 0
                if last_ok and now - last_ok > 60:
                    restarts = 0
                restarts += 1
                state["restarts"] = restarts
            if restarts > _WATCHDOG_MAX_RESTARTS:
                # 放弃自动重启但**不结束线程**：继续以长间隔巡检，一旦外部条件
                # 恢复（占端口的第三方退出、mitmdump 重新装好）就能自己救回来。
                # 曾直接 return，代理从此永久停摆，只能靠用户手动点启动。
                state["proxy_running"] = False
                state["last_error"] = (f"mitmdump 连续 {restarts} 次异常退出，已降低重试频率"
                                       f"（当前兜底：{state.get('fallback_mode') or 'block'}）")
                state["auto_recover_fail"] = state["last_error"]
                _emit_log(f"[panel] mitmdump 连续 {restarts} 次异常退出，转入 {_WATCHDOG_IDLE_RETRY}s 慢速重试")
                if _sleep_interruptible(_WATCHDOG_IDLE_RETRY, generation):
                    return
                with lock:
                    state["restarts"] = 0  # 慢速重试前清零，重新获得一轮快速重试额度
                continue
            delay = min(2 ** (restarts - 1), 30)  # 退避，避免端口占用类故障疯狂重启刷日志
            state["proxy_running"] = False
            _emit_log(f"[panel] {delay}s 后自动重启代理（第 {restarts} 次）")
            # 退避期间用户可能点了停止：必须复查，否则代理"复活"（停止功能失效）
            if _sleep_interruptible(delay, generation):
                state["proxy_running"] = False
                return
            ok, err = start_proxy(include_subscription=False)
            if not ok:
                # 重启失败**不能 return**：曾在此结束线程，代理从此无人守护，
                # 叠加 stop_mode=block 就是永久断网直到用户手动干预。
                # 继续留在循环里，下一轮按退避继续尝试。
                state["last_error"] = f"自动重启失败: {err}"
                state["auto_recover_fail"] = f"自动重启失败: {err}"
                _emit_log(f"[panel] 自动重启失败: {err}（将继续重试）")
                # 启动失败也留现场：端口残留清理不掉等场景占端口的是谁，
                # 只有现场文件能归因（曾出现面板起来后代理 8 分钟才拉起）
                try:
                    _dump_crash_context(reason="startfail")
                except Exception:
                    pass
                _start_fallback("自动重启失败")
                # start_proxy 无论成败都已递增 generation，本地代次必须跟上，
                # 否则下一轮循环开头的代次校验会让这个 watchdog 立刻自我退出。
                generation = state.get("generation", generation)
                continue
            # 自动恢复成功：记录时间供前端提示；清掉失败告警
            state["auto_recovered_at"] = time.time()
            state["auto_recover_fail"] = ""
            _emit_log("[panel] 代理已自动重启")
            return  # start_proxy 已拉起新的 watchdog 线程
        # 稳定运行：连续崩溃计数靠 last_restart_ok_ts>60s 自动清零（见上方崩溃分支），
        # 这里不再维护局部 restarts（曾有无意义的局部变量 restarts=0，已删）
        if state.get("capture_mode") == "explicit":
            desired_upstream = detect_upstream()
            if desired_upstream != state.get("upstream", ""):
                _emit_log("[panel] 检测到显式代理出口变化，重启主代理")
                _restart_proxy_locked("显式代理出口变化")
                return


def _sleep_interruptible(seconds, generation):
    """可中断等待：期间用户点停止或发生新一轮启停则立即返回 True（应退出）。

    曾直接 time.sleep(delay)：最长 30s 里用户点了「停止」也毫无反应，
    醒来后才发现要退出——期间面板状态与实际行为不一致。
    """
    deadline = time.time() + max(0, seconds)
    while time.time() < deadline:
        if state.get("stop_requested") or generation != state.get("generation"):
            return True
        time.sleep(min(0.5, max(0.05, deadline - time.time())))
    return bool(state.get("stop_requested") or generation != state.get("generation"))


def _restart_proxy_locked(reason):
    """停止并重新启动代理，失败时保证兜底监听在位且守护不中断。

    stop_proxy() 会置 stop_requested=True 并递增 generation，start_proxy() 再把
    它复位——顺序不能颠倒，否则新起的 watchdog 会立刻自我退出。
    """
    stop_proxy(include_subscription=False)
    ok, err = start_proxy(include_subscription=False)
    if not ok:
        state["last_error"] = f"{reason}后重启失败: {err}"
        state["auto_recover_fail"] = state["last_error"]
        _emit_log(f"[panel] {reason}后重启本地代理失败: {err}")
        try:
            _dump_crash_context(reason="startfail")
        except Exception:
            pass
        _start_fallback(f"{reason}后重启失败")
        # stop_proxy() 留下的 stop_requested=True 和递增过的 generation 都要收拾：
        # 这是内部重启而非用户主动停止。不复位 stop_requested → 调用方的 while 循环
        # 直接退出；不接手新代次 → 旧 watchdog 也会因代次不符退出。两者叠加就是
        # 「一次重启失败 = 代理永久无人守护」，正是本次要修的问题。
        state["stop_requested"] = False
        threading.Thread(target=_watchdog, args=(state.get("generation"),),
                         daemon=True).start()
    else:
        state["auto_recovered_at"] = time.time()
        state["auto_recover_fail"] = ""
    return ok


# upstream 端口变更触发的重启合并（debounce，2026-11-02）。
#
# 为什么需要：配置保存是**逐项**的，而每改一个 upstream 都会改变监听端口集合，
# 于是「3 个客户端改成 2 个、再改成 1 个」会触发三次完整的 stop→start。
# 实测（2026-11-01 真机 engine.log）：升级后前端分批提交 upstream，引擎连续重启
# 代理 4 次，中间还撞上「0 个 upstream」的非法中间态 → 启动失败 → 6 份崩溃转储。
# 用户感知就是「升级完代理一直在重连/断流」。
#
# 做法：端口变更**不立即**重启，而是登记一个待处理标记；短窗口内合并成一次。
# 窗口取 1.2s：足够覆盖「前端连续提交几条」的间隔（实测同一轮表单提交的
# 多条 patch 间隔 <300ms），又短到用户察觉不到延迟。
#
# 为什么不能干脆「永不重启」：端口是 mitmdump 启动参数固定下来的，新端口不会
# 凭空开始监听（见调用点注释）。所以合并而不是取消。
_RESTART_DEBOUNCE_S = 1.2
_RESTART_PENDING = {"timer": None, "reason": "", "lock": threading.Lock()}


def _schedule_restart_for_ports(reason):
    """登记一次「端口变化后需重启」，短窗口内的重复登记合并成一次。

    返回 True 表示**本次调用**启动了计时器（首个请求）；重复调用返回 False。
    调用方据此决定 `proxy_restarted` 字段（合并时如实报 False——此刻还没重启）。
    """
    with _RESTART_PENDING["lock"]:
        _RESTART_PENDING["reason"] = reason or _RESTART_PENDING["reason"]
        if _RESTART_PENDING["timer"] is not None:
            return False

        def _fire():
            with _RESTART_PENDING["lock"]:
                _RESTART_PENDING["timer"] = None
                why = _RESTART_PENDING["reason"] or "upstream 端口变化"
            # 不在此持有 cfg_lock：stop_proxy/start_proxy 内部以统一锁序 `lock -> cfg_lock`
            # 安全读取最新配置，持 cfg_lock 调重启会与 watchdog/控制面形成 AB-BA 死锁。
            try:
                _emit_log(f"[panel] {why}（已合并短时间内的多次变更），重启代理")
                _restart_proxy_locked(why)
            except Exception as e:
                _emit_log(f"[panel] 合并重启失败: {_safe_public_text(e, 200)}")

        timer = threading.Timer(_RESTART_DEBOUNCE_S, _fire)
        timer.daemon = True
        _RESTART_PENDING["timer"] = timer
        timer.start()
        return True


def _cancel_pending_restart():
    """用户显式停/启代理时取消待执行的重启（避免与用户意图打架）。"""
    with _RESTART_PENDING["lock"]:
        timer = _RESTART_PENDING["timer"]
        _RESTART_PENDING["timer"] = None
    if timer is not None:
        try:
            timer.cancel()
        except Exception:
            pass


# 非启动失败现场的短时重复采集窗口（秒）；启动失败直接按启停代次区分。
_CRASH_DUMP_DEDUP_S = 5.0
# 上一次成功落盘的现场（reason + generation → 路径），时间从采集完成后计算。
_LAST_CRASH_DUMP = {"ts": 0.0, "reason": "", "generation": None, "path": None}


def _dump_crash_context(reason="crash"):
    """mitmdump 退出/启动失败时把完整现场落盘（崩溃现场），避免被 800 行环形缓冲冲掉。

    写独立文件 crash-dumps/crash-<时间戳>-g<代次>-<reason>.txt：退出码、进程状态、上游端口占用表
    （每端口 PID + 可执行名 + 命令行 + 是否 Shield 相关）、crash log 尾部。
    保留最近 10 份。曾只有 log_buf 尾部且混在 proxy-crash.log 里：掉网时
    mitmdump 静默退出无任何输出，现场文件是唯一能归因的线索。
    reason="startfail"：watchdog 自动重启失败（如端口残留清理不掉）时也留现场，
    曾出现面板启动后代理 8 分钟才拉起、期间 503 频发，却查不到占端口的是谁。
    """
    # @guard G723 同一次启动失败会被写两遍：`_start_proxy_locked` 内部一次（进程还活着，
    # 能抓端口表），外层 watchdog / `_restart_proxy_locked` 在 `start_proxy()` 返回 False 后
    # 又调一次（此时进程已死、端口表与输出都已丢，写出来必然全空）。
    # 同一次启动失败无论采集或终止进程耗时多久都复用；不同代次即使紧邻也必须分开。
    # 其他原因仍限于短窗口，避免长期复用旧现场。
    try:
        now = time.time()
        generation = state.get("generation", 0)
        if (_LAST_CRASH_DUMP["path"]
                and reason == _LAST_CRASH_DUMP["reason"]
                and generation == _LAST_CRASH_DUMP["generation"]
                and (reason == "startfail"
                     or 0 <= now - _LAST_CRASH_DUMP["ts"] <= _CRASH_DUMP_DEDUP_S)):
            return _LAST_CRASH_DUMP["path"]
        import datetime
        dump_dir = DATA_ROOT / "crash-dumps"
        dump_dir.mkdir(exist_ok=True)
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        fname = dump_dir / f"crash-{ts}-g{generation}-{reason}.txt"
        p = proc.get("p")
        poll = p.poll() if p else None
        lines = [
            f"==== {datetime.datetime.now().isoformat(timespec='seconds')} ====",
            f"proxy_running={state.get('proxy_running')} pid={state.get('proxy_pid')} "
            f"generation={generation} restarts={state.get('restarts')} "
            f"stop_requested={state.get('stop_requested')} fallback={state.get('fallback_mode')}",
            f"popen={'present' if p else 'none'} poll={poll} "
            f"returncode={p.returncode if p and poll is not None else 'n/a'}",
            "-- upstream port occupancy --",
        ]
        try:
            ports = set(range(18701, 18721))
            try:
                ports.add(int(PROXY_PORT))
            except Exception:
                pass
            occ = _listening_port_pids(ports, fresh=True)
            for port in sorted(occ):
                for pid in occ[port]:
                    try:
                        _rc, out = _run_console(
                            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                             f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine"],
                            timeout=8)
                        cl = (out or "").strip().replace(chr(10), " ")[:300]
                    except Exception:
                        cl = "?"
                    shield = "mitmdump" if _is_mitmdump_pid(pid) else (
                        "panel" if _is_shield_panel_pid(pid) else "other")
                    lines.append(f"  {port}: pid={pid} class={shield} cmd={cl}")
        except Exception as e:
            lines.append(f"  (port scan failed: {e})")
        lines.append("-- crash log tail --")
        try:
            crash = DATA_ROOT / "proxy-crash.log"
            if crash.exists():
                lines.append(crash.read_bytes()[-20000:].decode("utf-8", errors="replace"))
        except Exception:
            pass
        fname.write_text("\n".join(lines), encoding="utf-8")
        _LAST_CRASH_DUMP.update(ts=time.time(), reason=reason, generation=generation, path=str(fname))
        _emit_log(f"[panel] 崩溃现场已写入 {fname}")
        try:  # 只留最近 10 份，防堆积
            for o in sorted(dump_dir.glob("crash-*.txt"))[:-10]:
                o.unlink(missing_ok=True)
        except Exception:
            pass
        return str(fname)
    except Exception:
        # @guard G724 现场落盘只是诊断辅助，任何异常不得中断启动失败路径
        # （外层要把 `False` 返回给调用方，抛出去就等于跟不上兜底监听）。
        return None


def _append_crash_tail(path, tail):
    """把子进程输出尾部追加进**已落盘的那份**现场。

    @guard G722 这段输出（mitmdump 为什么没起来）只活在 `p.stdout` 里，而且只能等进程
    终止后才读得到（有界超时，见 `_start_proxy_locked` 的 Issue #19 注释）。所以它无法
    进 `_dump_crash_context` 的一次性写入；也绝不能为此再 dump 一份 —— 那就是一次失败
    两份文件，其中一份全是空的（正是 2026-11-19 那 10 份 205B 文件的成困）。

    @guard G724 落盘失败不得影响启动失败路径（fail-safe）。
    """
    if not path or not tail:
        return
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n-- subprocess output (tail) --\n")
            f.write(tail)
    except Exception:
        pass


# ========== 配置 ==========
def default_config():
    return {
        "capture_mode": "reverse",
        "target_domains": list(DEFAULT_DOMAINS),
        "domains_disabled": [],
        "api_paths": list(DEFAULT_PATHS),
        "sensitive": {},
        # 新结构：sensitive 仍用 {label: [words]} 兼容；组禁用/词禁用独立字段
        "sensitive_disabled": [],
        "sensitive_word_disabled": {},
        # 被用户显式标记为「凭据类」的自定义分类名（如「密钥」「密码表」）。
        # 为什么必须有：凭据判定此前只看内置 CREDENTIAL_LABELS，用户把 API key
        # 放进中文分类时 label 不在那个集合里 → items[].original **明文落库**，
        # 直接违反「凭据原文永不落库」。细节见 engine/credential_labels.py。
        "credential_categories": [],
        # 整词匹配清单：命中这些词的打码要求两侧是词边界（避免「王」打中「王国」）。
        # 走 /api/config/patch 的 list_add/list_remove 维护（前端 Settings 在用）。
        "sensitive_word_whole": [],
        "builtin_rules": dict(DEFAULT_BUILTIN_RULES),
        # per-kind 三态（B-4）：`{LABEL: "mask"|"warn"|"block"}`，缺省 mask。
        # **`warn` = 明文出网**（只提醒、不改写），UI 与 SECURITY.md 必须标清。
        "rule_actions": {},
        # 值级白名单（B-4）：整值精确匹配、大小写不敏感，上限 200 × 256。
        # 用户遇到规则误报时用它钉住单个值，不必关掉整条规则。
        "allow_values": [],
        "secret_prefixes": list(DEFAULT_SECRET_PREFIXES),
        "debug": False,
        "diagnostic_unmatched": False,
        # AI 命名实体识别（本地 ONNX 模型，需 engine/models/ner_mini_zh/ 三件套
        # 且装了 onnxruntime+tokenizers）。默认关：缺模型/缺依赖时是纯负收益，
        # 且概率模型只应作为规则打码的补充。开源包不含模型（见 .gitignore）。
        "ner_enabled": False,
        # 语义识别后端：builtin=内置中文模型，astrlink=中英混排/代码/凭据模型。
        # 模型按需下载到数据目录；切换时清缓存并重建推理 session。
        "ner_backend": "builtin",
        # 严格模式（§B3，默认关）：开启语义识别后，要求“本次语义检测必须完整成功”，
        # 否则在出网前阻断（503 semantic_incomplete）。老配置保持 best-effort，不自动变严。
        "ner_require_complete": False,
        # 单请求语义识别（NER）预算上限（秒），默认 10s。
        # 为什么要可配（P0-a）：实测客户端解包超时 180s，而上游首包实测 p50 6.4s、
        # max 99.8s —— 旧默认 60s 会把脱敏堆到超时线的三分之一，冷缓存那一轮直接
        # 把请求推过 180s（实测 58.5s 脱敏 + 180s 超时 resp=0）。
        # 引擎侧见 `transparent.set_ner_req_budget`；环境变量
        # MASKIT_NER_REQ_BUDGET_S 存在时硬覆盖本项。
        "ner_req_budget_s": 10.0,
        # 用户自定义的「姓名字段标签词」（2026-12-15，U5）。内置词表覆盖通用写法
        # （姓名/联系人/法定代表人/开户名…），但各行业单据的标签五花八门
        # （承租人 / 被保人 / 持卡人）。命中的标签会让其后 12 字内的短名**免于**
        # 误报降噪直接打码；留空 = 只用内置表。非法项（过长、含空格）全部忽略。
        "ner_context_words": [],
        "session_ttl": DEFAULT_TTL,
        "http2": False,
        "upstreams": list(DEFAULT_UPSTREAMS),
        "filter_enabled": True,
        "fail_closed": True,
        "response_scan": True,
        # 控制面 Origin 校验开关（默认开）。反代/CDN 回源时 Origin 与源站
        # scheme://host 不一致会导致面板 403——无法进 UI 时用环境变量
        # MASKIT_DISABLE_ORIGIN_CHECK=1 逃生；能进 UI 时关这个开关等效。
        "origin_check": True,
        # ── 局域网访问（默认关）──
        # 开启后面板（5801）与代理端口绑定 0.0.0.0，同一局域网的其它设备可直接访问。
        # 为什么默认关：一旦监听非回环地址，Host 校验必然放开（局域网 IP 无法枚举），
        # 面板就只剩 X-Shield-Token 一道防线。桌面用户没有这个需求时，多开一个
        # 入口就是纯风险。容器/无头部署不受它影响（MASKIT_PANEL_HOST 环境变量优先）。
        # 改它需要重启引擎才生效（绑定地址在 app.run 时确定，无法热改）。
        "lan_access": False,
        # 敏感词统计是否记录明文。默认开：打码 preview（1**@***.com）排出来的
        # 排行榜没有信息量，而数据只落本机 SQLite、不出网。关掉后库里永不出现明文。
        "record_plaintext_words": True,
        # ── 浏览器扩展桥接（Browser Bridge v1，默认关）──
        # ext_token 是 config.json 里第一个长期密钥：只对 /api/ext/{ping,mask,restore}
        # 三个精确白名单端点有效（API_TOKEN 对全部 /api/* 有效）。首次启用时自动生成固化。
        "ext_bridge_enabled": False,
        "ext_token": "",
        # (B) 类（引擎未启动 / 端口不通 / 403 直通类）是否改为阻断。默认 false=直通，
        # 与「透明直连兜底、绝不断网」这条红线同语义；(A) 类无开关、恒阻断。
        "ext_block_when_engine_down": False,
        # 扩展流量是否写入本地事件库与统计。**只管落库与统计**：脱敏/还原与
        # 「未脱敏状态」可见性照常（详见 SECURITY.md 与 SPEC §5.3 三条边界）。
        "ext_record_events": True,
        # 旧版 Office(.doc / .xls) 转码开关，**默认关闭**。
        #
        # 它不是格式转换，而是有损重建：用 `decode('utf-16le', errors='ignore')` 从 OLE
        # 二进制里“捞”可读字符串，再塞进手写的极简 OOXML 骨架。实测后果：
        #   ① 图片/表格结构/样式/公式/多 sheet/批注/页眉页脚全部丢失；
        #   ② 二进制碎片被当成正文段落捞进去（实测正文里出现整段乱码）；
        #   ③ hits==0（完全无敏感信息）时**照样替换文件**，不需要脱敏的文件也遭破坏；
        #   ④ 不经过 _pad_zip_to_size 对齐，体积可以膨胀（.xls 实测 +127%），
        #      仍有上游 file_size_mismatch 拒收风险；
        #   ⑤ 输出是 OOXML，却仍以 .doc 文件名与原 MIME 上传（扩展侧不改文件名），
        #      上游按 application/msword 解析极易失败。
        # 开着它 = 用户上传的文档在上游被换成另一个东西，AI 读到的内容（残缺 + 乱码）不可信。
        # 关闭后 .doc / .xls 原样上行（文件完整、但不脱敏），扩展会明确提示用户另存为
        # .docx / .xlsx 再传。这是“诚实告知不支持”优于“静默产出残缺文件”的取舍。
        "ext_convert_legacy_office": False,
        # 图片 / Office 内嵌图片的多模态脱敏（本机 OCR 判定 + 物理打码），**默认关闭**。
        #
        # 为什么默认关：它依赖一个**独立的**本机 OCR 服务（默认 127.0.0.1:8082，
        # 见 engine/visual_redactor.py），而首装用户不会有这个服务。默认打开的结果是
        # 「传张图就被阻断」，用户只会以为产品坏了。关着时行为与 v0.13.0 完全一致：
        # 图片原样上行，不扫描（这道能力是新增的，不是回退）。
        #
        # 打开后的语义是硬的，且与「100% 本地」红线绑定：
        #   · 只连环回 OCR（`MASKIT_OCR_ENDPOINT` 指到远端会被禁用，不是告警）；
        #   · 扫不了就不放行：独立图片阻断、文档内嵌图换占位图、整份文档可被阻断；
        #   · 矢量图(EMF/WMF)/损坏图换占位图并计数（不静默跳过）。
        # 覆盖与不覆盖的载体清单在 SECURITY.md「图片载体」一节。
        "multimodal_vision": False,
        # 本机 OCR 服务地址（图片/文档/PDF 脱敏用）。**空 = 内置默认**
        # `http://127.0.0.1:8082/v1/chat/completions`。
        # 环境变量 `MASKIT_OCR_ENDPOINT` 优先于本项（容器/运维覆盖用）。
        # 只能填本机地址：环回校验在 engine/visual_redactor.py::ocr_endpoint 里，
        # 填远端会直接**禁用**该能力，而不是“告警但照发”（那段注释写了理由）。
        "ocr_endpoint": "",
        # 是否允许 OCR 端点指向**非环回**地址（默认关）。
        #
        # 这不是普通开关：发给 OCR 的是**未脱敏的原图**。打开它等于明确接受
        # 「图像会送到那台主机」。默认关是唯一的保守默认值；放在 config.json 里、
        # 需要用户显式写一行才能打开，而不是一个不小心就能点亮的 UI 开关。
        # 部署在自建网关 / 本机独显服务时，把 endpoint 填成那台机器并打开本项。
        "ocr_allow_remote": False,
        # OCR 后端：auto（装了本地引擎就用本地）/ local / http（老部署或自建 OCR 服务）
        "ocr_engine": "auto",
        # 扫描本身失败（OCR 未就绪/超时/解码失败）时，是否把整图遮成灰色而不是阻断请求。
        #
        # 默认关。两个选项都是「不可用」，区别在卡在哪一环：
        #   · 关 → 请求 503，客户端只报「请求失败」，用户不知道是本地网关拦的；
        #   · 开 → 请求正常，但用户所有扫不了的图都变成灰块。
        # 后者适合「宁可看不到图也不要失败」的场景（如自动化流水线）。
        #
        # 注意：**定位失败**（已判定敏感但框不准）不归本项管 —— 那种情况默认就是
        # 整图遮盖（像素零保留，比阻断更彻底），不需要也不应该阻断。
        #
        # 2026-12-15：细化为四档 `vision_cover_mode`（本项保留为兼容别名，true ≡ whole）：
        #   tile        —— 长图逐片扫，**坏的只涂那一条**，其余照常打码（默认）；
        #   whole       —— 任一失败就整图涂灰（旧行为）；
        #   placeholder —— 任一失败就换成"图片已省略"说明图（不是黑块，模型能读懂）；
        #   block       —— 任一失败就 503（最安全、最不可用，留作回退）。
        "vision_cover_mode": "tile",
        # 单片硬超时（秒）：一片最多等这么久，超了只把这一片涂掉。
        # 实测单片上限 10.1s（密集文字长图），默认 15s 留 50% 余量。
        "vision_tile_timeout_s": 15.0,
        "vision_cover_on_scan_fail": False,
        "stream_response": True,
        # 流式接管黑名单：确认某上游接管后断连时把 host 填进来，保持整包路径。
        # 默认空：曾预置的 opencode.ai 是误判（真因是引擎在无完整 SSE 事件可发时
        # 返回 b""，被写成 chunked 终止块），修复后实测流式正常，不需要排除。
        "stream_exclude_hosts": [],
        "stop_mode": "passthrough",
        # 出口代理：Shield 转发到上游时经由的 HTTP 代理。开关在这里，
        # 具体哪个 upstream 走由 upstreams[].use_proxy 决定（境内中转直连、
        # 境外官方 API 走代理，互不影响）。
        "egress_proxy": dict(DEFAULT_EGRESS_PROXY),
        "model_prices": {},
        # 默认关闭：这是引擎唯一的**周期性**主动出站请求（拉模型价格表），交给用户显式开启
        "price_sync_enabled": False,
        "price_sync_url": DEFAULT_PRICE_SYNC_URL,
        "price_sync_interval_days": 7,
        # 更新检查源：留空 = 内置源（GitHub 静态 latest.json → GitHub API）。
        # 国内/内网服务器连不上 GitHub 时填镜像或自建中转；GitHub API 的
        # tag_name/body/published_at 与 latest.json 的 version/notes/pub_date
        # 两种格式后端都会归一化，换源不用动前端。
        "update_include_beta": False,
        "update_check_url": "",
        "log_retention_days": 7,
        # 日志写入模式（§D1）：这里（无配置/配置损坏的兜底）用 detailed 而不是
        # 模板里的 summary，是故意的。判别「新装 vs 老配置」的唯一依据是
        # **配置里有没有 log_mode 这个键**（见 _normalize_log_mode）：
        #   · 新装：_migrate_data_files 先拷 config.example.json（含 log_mode=summary）；
        #   · 老配置：文件里没这个键 → 迁到 detailed，不静默改变既有能力；
        #   · 本函数：走到这里说明配置文件缺失或损坏，方向保守起见保住能力，
        #     不要让一次解析失败把用户的明文对照能力悄悄关掉。
        "log_mode": LOG_MODE_DETAILED,
        # 单条请求体上限（MiB）：实际生效值在 `_EXT_MAX_BODY`（面板）与
        # `transparent._MAX_REQUEST_BODY`（引擎）。默认 32，可用配置抬高到 256。
        "max_request_body_mb": 32,
        "autostart": False,
        "start_minimized": False,
        "auto_start_proxy": True,
        # 托盘闲置自动释放界面（仅桌面壳生效；隐藏满 N 分钟且无窗口显示时销毁 WebView2，
        # 点击托盘或再次启动时按需重建激活，草稿在 localStorage 保留恢复）。
        "ui_idle_release": True,
        "ui_idle_release_minutes": 10,
        # 本地 OCR 模型空闲自动释放秒数（默认 10 分钟，0 = 常驻不释放）。释放后再次
        # 收到图片请求时自动重新加载模型，不影响图片脱敏功能。
        "ocr_idle_release_s": 600,
        "ner_idle_release_s": 300,
        "ner_warmup_on_start": False,
        # 向导完成标记与引擎自用的迁移标记袋（poison_scan_default_on 等）。
        # 两者都由 normalize_config 产出，必须在这里也列出来——本函数是「合法键」
        # 的唯一真相来源，_config_patch_node/_apply_config_patch 用 `key not in cfg`
        # 拒绝未知键，而 config.json 损坏时 _load_config_locked 会直接返回未归一化的
        # default_config()，缺键的字段在那条路径上会变成 400。
        "wizard_done": False,
        "meta": {},
        "audit": {
            "enabled": True,
            "passive": True,
            "active_probes": False,
            "severity_floor": "MEDIUM",
            "auto_report": False,
            # 审计的**响应级**熔断（默认关）：CRITICAL 时把本次响应换成 503。
            # 必须出现在本函数里——它是「合法键」的唯一真相来源，_config_patch_node
            # 用 `key/path 不存在` 拒绝未知字段；漏了它前端那个开关存不下去。
            "fail_closed": False,
            "signals": {
                "error_leak": True,
                "identity_swap": True,
                "tool_call_rewrite": True,
                "sse_anomaly": True,
                "response_poison": True,
                "cross_request_pollution": True,
                "dangerous_action": True,
            },
        },
        # 命令拦截（W2-3）：默认 observe（只记录）+ 仅工具参数通道。
        # 内置危害命令作为**可读可改的默认值**随包分发，用户可在界面新增/修改/
        # 停用/删除（删除不复活，见 _normalize_command_block 的种子语义）。
        "command_block": copy.deepcopy(DEFAULT_COMMAND_BLOCK),
        # 官方订阅显式通道（5802 独立端口，默认关闭，开启后与反代并行）
        "subscription_proxy": copy.deepcopy(DEFAULT_SUBSCRIPTION_PROXY),
        # 文件脱敏工作台（file-workbench-kernel，G752）：合法键真相源，缺键会让
        # /api/config 更新被 _config_patch_node 当未知键拒绝。默认值与规约一致。
        "files_enabled": True,
        "files_max_size_mb": 1024,
        "files_max_text_mb": 128,
        "files_max_pages": 1000,
        "files_max_image_mp": 32,
        "files_max_hits": 20000,
        "files_queue_max": 8,
        "files_worker_concurrency": 1,
        "files_review_ttl_min": 60,
        "files_clear_pdf_docinfo": True,
        "files_strip_embedded": True,
        "files_path_source": True,
    }


def _uniq(items):
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _clean_domain(value):
    d = str(value or "").strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/", 1)[0].split(":", 1)[0].strip(".")
    if not d or not DOMAIN_RE.fullmatch(d):
        return None
    return d


def _files_int(value, default, lo, hi):
    """文件工作台数值键归一（G752）：非法值回落默认并钳制范围，绝不让配置保存崩溃。"""
    # @guard G752 files_* 键归一，默认值与 default_config / 规约一致。
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(hi, n))


def _norm_ui_idle_minutes(value):
    """界面闲置自动释放分钟数：默认 10，范围 1~120 分钟，非法值回落默认。"""
    return _files_int(value, 10, 1, 120)


def _norm_ocr_idle_s(value):
    """本地 OCR 模型空闲自动释放秒数：默认 600（10 分钟），0 = 禁用释放，上限 24h。"""
    return _files_int(value, 600, 0, 86400)


def _norm_ner_idle_s(value):
    """NER 语义模型空闲自动释放秒数：默认 300（5 分钟），0 = 常驻不释放，上限 24h。"""
    return _files_int(value, 300, 0, 86400)


def _normalize_ocr_engine(raw):
    """OCR 后端选择：非法值回落 auto（不报错，与其它辅助配置同口径）。"""
    v = str(raw or "").strip().lower()
    return v if v in ("auto", "local", "http") else "auto"


def _normalize_vision_cover_mode(raw, legacy_whole=False):
    """图片降级方式归一化：非法值回落 tile（新默认）。

    `legacy_whole`：老配置只写了 `vision_cover_on_scan_fail=true` 时，映射为 whole，
    保证升级后行为与该用户的既有选择一致，而不是被新默认值悄悄改掉。
    """
    v = str(raw or "").strip().lower()
    if v in ("tile", "whole", "placeholder", "block"):
        return v
    return "whole" if legacy_whole else "tile"


def _normalize_vision_tile_timeout(raw):
    """单片硬超时（秒）：非法/超范围回落 15s。

    下限 3s（低于它连一次 det+rec 都跑不完，等于把每片都判死）；
    上限 60s（再高就等于没有单片闸，慢片照样吃掉整图预算）。
    """
    try:
        v = float(raw)
    except (TypeError, ValueError):
        return 15.0
    if v != v or v <= 0:      # NaN / 非正数
        return 15.0
    return max(3.0, min(60.0, round(v, 1)))


def _normalize_ocr_endpoint(raw):
    """OCR 端点归一化：只去空白 + 截长度。

    **环回校验刻意不放在这里**：它是安全判据，必须与运行时的使用点同源
    （`engine/visual_redactor.py::ocr_endpoint`）。两处各写一份的结局是：
    一处放紧了而另一处漏判，或者两处都“差不多”，而图片原件就这么出去了。
    """
    return str(raw or "").strip()[:500]


def _normalize_retention(raw):
    """日志保留天数归一化。0 = 永久保留（付费版「不限期」权益的落地形式）。

    别改回 `max(1, min(90, ...))`：那样 PAID_QUOTA 里声明的 `None`（不限）
    在代码里结构上就兑现不了——付费用户填 365 会被静默压成 90，
    而界面照样显示他填的值。

    上限 3650 天（10 年）是实际意义上的不限，同时挡住负数与天文数字
    传进 SQLite 的时间戳运算。非法输入回落默认 7 天，不是回落 1 天——
    「保留一天」是个谁都不会主动选的值，出现它一定是 bug 而不是配置。
    """
    try:
        n = int(raw)
    except (TypeError, ValueError):
        return 7
    if n <= 0:
        return 0
    return min(3650, n)


def _normalize_log_mode(raw, present=True):
    """日志写入模式归一化（§D1/D3）。只接受 summary / detailed 两个可持久化值。

    `present=False` 表示**老配置里压根没有这个键**——必须回落到 `detailed`，
    绝不能统一 setdefault 成 `summary`：那会在一次升级里把所有老用户的
    历史还原能力与词榜静默改掉（§D2 明确要求「老用户主动选择」）。
    新安装走随包 `config.example.json`，那里写的就是 `summary`。
    trace 是限时运行时状态（面板 `/api/logs/trace` 控制），不落在配置里。
    """
    if not present:
        return LOG_MODE_DETAILED
    m = str(raw or "").strip().lower()
    return m if m in (LOG_MODE_SUMMARY, LOG_MODE_DETAILED) else LOG_MODE_DETAILED


def _clamp_max_request_body_mb(raw):
    """请求体单条上限（MiB）归一化：默认 32，范围 1~256。

    与引擎侧 `transparent.set_max_request_body` 同口径（两处各写一份，靠
    `ConstantParityTests` 钉住一致性，见 AGENTS.md §3 关于 413 的注释）。
    上限 256 MiB 是经验值：抬高它会等比抬高「单条上限 × 脱敏池宽」的内存预算，
    并按实测 ≈112 ms/MiB（GIL 串行化的纯 Python 正则）拉长单条脱敏耗时。
    """
    try:
        n = int(float(raw))
    except (TypeError, ValueError):
        return 32
    return max(1, min(256, n))


# 上一次落到 _EXT_MAX_BODY 的配置值（MiB）。
# 为什么要记：`_sync_runtime_config` 在每次 load_config 时都会跑，如果无条件重写
# `_EXT_MAX_BODY`，测试/e2e 里「patch 它把闸门收紧到 1KB 来验阻断」就会在下一个
# 请求里被静默复原，闸门用例会假绿。只在**配置值真的变了**时才改写。
_EXT_BODY_MB_APPLIED = [None]


def _apply_ext_body_limit(mb=None):
    """把 `config.max_request_body_mb` 落到 `_EXT_MAX_BODY`（幂等、可被 patch 覆盖）。"""
    global _EXT_MAX_BODY
    n = _clamp_max_request_body_mb(mb)
    if _EXT_BODY_MB_APPLIED[0] == n:
        return _EXT_MAX_BODY
    _EXT_BODY_MB_APPLIED[0] = n
    _EXT_MAX_BODY = n * 1024 * 1024
    return _EXT_MAX_BODY


def _normalize_ner_backend(raw):
    """NER 后端白名单：未知值回落 builtin，不让手改配置选到不存在的模型。

    白名单从 `ner_engine.NER_BACKENDS` 取（同一份注册表）：面板写死一份、引擎另写一份
    时，新增后端只会在一侧可用，而配置能存进去、引擎认不出 —— 静默回落。
    """
    value = str(raw or "builtin").strip().lower()
    try:
        import ner_engine
        if value in ner_engine.NER_BACKENDS:
            return value
    except Exception:
        pass
    return "builtin"


def _normalize_ner_budget(raw):
    """单请求 NER 预算上限（秒）归一化：默认 10s，范围 1~120。

    上限 120 与引擎侧 `_NER_REQ_BUDGET_MAX_HARD_S` 同口径：写大了会让引擎退回
    "一条请求脱敏几分钟"的旧形态（32MB 请求体全量 NER 约 6 分钟）。
    非法值回落默认而不是钳到边界：`"abc"` / `-1` 一定是手改配置写错了，
    静默钳成 1s 会让用户以为"我设了"，实际把语义识别几乎关掉。
    """
    try:
        n = float(raw)
    except (TypeError, ValueError):
        return 10.0
    if n != n:          # NaN
        return 10.0
    if n <= 0:
        # 非正数一定是手改错了：静默钳成 1s 会让人以为「我设了」，
        # 实际把语义识别几乎关掉 —— 回落默认至少行为可预期。
        return 10.0
    return max(1.0, min(120.0, n))


def _normalize_ner_context_words(raw):
    """自定义姓名字段标签词归一化（2026-12-15，U5）：返回去重后的字符串列表。

    与引擎侧 `zh_names.set_extra_context_words` **同一口径**（长度 ≤ 12、只允许
    汉字/字母、最多 200 条）：面板存进去的词，引擎必须认；两侧阈值漂移会让
    "设置页明明填了却不生效"。非法项逐条丢弃而不是整份配置失败 —— 它只是
    辅助词表，为一个空格让用户保存不了设置不值得。
    """
    if isinstance(raw, str):
        raw = [p for p in re.split(r"[,，;；\s]+", raw) if p]
    if not isinstance(raw, (list, tuple)):
        return []
    out = []
    for item in raw:
        w = str(item or "").strip()
        if not w or len(w) > 12:
            continue
        if not all(("\u4e00" <= ch <= "\u9fff") or ("A" <= ch <= "Z") or ("a" <= ch <= "z")
                   for ch in w):
            continue
        if w not in out:
            out.append(w)
        if len(out) >= 200:
            break
    return out


# 灾难性回溯（ReDoS）形态：分组内含量词、且组后紧跟量词（`(\w+)*` / `(a+)+` / `(a+){2,}`）。
# 为什么要在**保存时**提醒：这类正则在长 body 上是指数级回溯，实测 `re:(\w+)*@`
# 在 44KB 文本上 6 秒都跑不完；而 Python 的 `re` 执行期间持有 GIL，会把**整个引擎
# 进程**（含事件循环与所有在途连接）一起拖住。只警告、不拒绝保存 —— 正当写法存在，
# 但用户必须知道代价。
_RE_BACKTRACK_RISK = re.compile(
    r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*[+*{]"
)


def _regex_backtrack_risk(body):
    """返回可疑的回溯片段（截断 40 字符）；空串 = 未发现。只看形态，不做完整静态分析。"""
    try:
        m = _RE_BACKTRACK_RISK.search(str(body or ""))
    except Exception:
        return ""
    return m.group(0)[:40] if m else ""


def _project_connection_capabilities(caps):
    """Bounded metadata only; never export arbitrary adapter objects or errors."""
    if not isinstance(caps, dict):
        return {}
    bool_keys = ("supported", "deadlines", "http1_reuse_policy", "observation", "stream_cancellation")
    text_keys = ("version", "reason", "observation_reason", "stream_cancellation_reason")
    return {
        k: (_scrub_text(v, 160) if isinstance(v, str) else v)
        for k, v in caps.items()
        if (k in bool_keys and isinstance(v, bool)) or
           (k in text_keys and (v is None or isinstance(v, str)))
    }


def _connection_capabilities():
    """Read-only capability report; never imply unsupported controls are active."""
    try:
        from connection_policy import transport_capabilities
        return _project_connection_capabilities(transport_capabilities())
    except Exception:
        return {"supported": False, "deadlines": False, "http1_reuse_policy": False,
                "version": "unknown", "reason": "connection_policy_unavailable",
                "observation": False, "observation_reason": "connection_policy_unavailable",
                "stream_cancellation": False, "stream_cancellation_reason": "connection_policy_unavailable"}


def _validate_upstream_connection_policy(raw, http2):
    # Missing policies stay missing: descriptive defaults must not enable new timers.
    try:
        from connection_policy import validate_connection_policy
    except ImportError as exc:
        raise ValueError("Connection policy unavailable / 当前版本不支持连接策略") from exc
    return validate_connection_policy(raw, http2=http2)


def _preflight_connection_controls(upstreams):
    """Reject explicit unsupported controls before API reads can migrate a file.

    Only the proposal is available here; HTTP/2 compatibility is checked again
    against the merged configuration by save_config().
    """
    if isinstance(upstreams, list):
        for upstream in upstreams:
            if isinstance(upstream, dict) and upstream.get("connection_policy") is not None:
                _validate_upstream_connection_policy(upstream["connection_policy"], http2=False)


# takeover 的预检**不**放进上面那个函数：那个的语义是「显式不支持就必须挡住保存」，
# 而接管是性能选项，退回直连是安全默认——为它拦下整次保存比警告难接受得多。
# 所以这里是「存后建议」，走 warnings 通道（前端把 warnings 逐条 toast 出来）。
_TAKEOVER_ADVICE_MODE = (
    "上游传输接管只在反向代理模式下生效，当前模式是 {mode}：已保存但不会生效 / "
    "Upstream takeover only takes effect in reverse mode (current: {mode}); saved but inactive"
)
_TAKEOVER_ADVICE_TARGET = (
    "客户端「{name}」的接管不会生效：目标 {target} 规范化不出 origin，"
    "sidecar 的目标白名单按 origin 建，宁可退回直连也不会转发给它不认识的上游 / "
    "Takeover for \"{name}\" stays inactive: {target} yields no origin, and the sidecar "
    "allowlist is keyed by origin (falls back to the direct route)"
)


def _takeover_origin_normalizer():
    """取 sidecar 那一份 `normalize_origin`：白名单是谁建的，判据就得用谁的。

    在面板里另写一份「这个 target 能不能规范化」，等于允许两份代码各自漂移，而漂移
    的表现恰好就是本函数要消灭的那种「开关开了却不起作用」。sidecar 属于引擎侧模块，
    这里只在保存后跑一次，所以懒加载（同 `selfcheck` 的做法）；拿不到就跳过这项检查
    ——预检自己坏了绝不能拖累保存。
    """
    try:
        from upstream_sidecar import normalize_origin
    except Exception:
        return None
    return normalize_origin


def _takeover_preflight_advice(cfg):
    """把「接管存了但永远不会生效」当场说给用户，而不是留到指标里让人猜。

    C1 接管成立的条件只有两个，都写死在别处：
      ① 反向代理模式——`transparent._c1_apply_takeover` 的唯一调用点是
         `apply_reverse_routing`，explicit/local 模式下这个键被完全忽略；
      ② target 能规范化成 origin——sidecar 的白名单就是按 origin 建的，规范化不出
         origin 的上游即使被送到 sidecar 也会被自己拒转。
    两种情况以前都毫无提示：面板显示开关已开，而 runtime metrics 里
    `caller_connections` 永远是 0，用户只能猜「接管没加速是不是没生效」。
    """
    if not isinstance(cfg, dict):
        return []
    on = [u for u in (cfg.get("upstreams") or [])
          if isinstance(u, dict) and is_true(u.get("takeover"))]
    if not on:
        return []
    advice = []
    mode = str(cfg.get("capture_mode") or "reverse").strip().lower()
    if mode != "reverse":
        advice.append(_TAKEOVER_ADVICE_MODE.format(mode=mode))
    normalize = _takeover_origin_normalizer()
    if normalize is None:
        return advice
    for up in on:
        raw_target = up.get("target") or ""
        if normalize(raw_target):
            continue
        advice.append(_TAKEOVER_ADVICE_TARGET.format(
            name=up.get("name") or "?", target=_safe_target(raw_target)))
    return advice


_CONNECTION_POLICY_LOAD_WARNING = (
    "connection_policy 无效或当前不可用：已保留原值且未改写文件，请移除显式策略后保存。 / "
    "Invalid or unavailable connection_policy: original value and file retained; remove the explicit policy before saving."
)


# per-kind 三态 / 值级白名单的上界（B-4）。panel 端**有意不 import transparent**
# （见 `_EXT_MAX_BODY` 的注释），所以数值各写一份，由 `ConstantParityTests` 钉住相等。
_ALLOW_VALUES_MAX = 200
_ALLOW_VALUE_MAX_LEN = 256


def normalize_config(raw, warnings=None, *, validate_controls=True):
    """校验并规整配置。

    warnings: 传入 list 时，把"被丢弃/被改写"的项写进去。以前这些都是静默发生的，
    用户输入的域名或客户端会凭空消失、端口被悄悄改掉，界面上完全没有解释。
    validate_controls=False 仅供读盘：保留无法启用的原始策略与警告，不能把整份
    用户配置回退成默认值，更不能把策略删掉使引擎绕过 fail-closed 校验。
    """
    warn = warnings if isinstance(warnings, list) else []
    if not isinstance(raw, dict):
        raise ValueError("配置必须是 JSON 对象")
    base = default_config()
    capture_mode = str(raw.get("capture_mode", base["capture_mode"]) or "reverse").strip().lower()
    if capture_mode not in {"reverse", "explicit", "local"}:
        capture_mode = "reverse"

    raw_domains = list(raw.get("target_domains", base["target_domains"]) or [])
    domains = [_clean_domain(d) for d in raw_domains]
    for src, cleaned in zip(raw_domains, domains):
        if str(src or "").strip() and not cleaned:
            warn.append(f"域名「{str(src)[:40]}」格式不合法，已忽略")
    domains = _uniq([d for d in domains if d])[:MAX_ITEMS]
    disabled_raw = {_clean_domain(d) for d in raw.get("domains_disabled", [])}
    disabled = [d for d in domains if d in disabled_raw]

    paths = []
    for p in raw.get("api_paths", base["api_paths"]):
        p = str(p or "").strip()
        if not p.startswith("/") or len(p) > 200 or any(c.isspace() for c in p):
            continue
        paths.append(p)
    paths = _uniq(paths)[:MAX_ITEMS] or list(DEFAULT_PATHS)

    sensitive = {}
    sensitive_disabled = set()
    sensitive_word_disabled = {}
    credential_categories = set()
    sens = raw.get("sensitive")
    total_words = 0
    if isinstance(sens, dict):
        for label, words in sens.items():
            label = str(label or "").strip()
            if not LABEL_RE.fullmatch(label):
                continue
            clean_words = []
            # 兼容 {"标签": ["词"]} 与 {"标签": {"enabled": bool, "words": [], "disabled_words": []}}
            if isinstance(words, dict):
                if not bool(words.get("enabled", True)):
                    sensitive_disabled.add(label)
                # 分类级「凭据」标记（dict 形态）：与顶层 credential_categories 等价，
                # 两种写法都归到同一个集合——它们是同一语义的两种配置面，
                # 各算各的必然漂移（一处转了、另一处没转 = 明文落库）。
                if bool(words.get("credential")):
                    credential_categories.add(label)
                word_iter = words.get("words") or []
                dis = []
                for w in words.get("disabled_words") or []:
                    w = str(w or "").strip()
                    if w and len(w) <= MAX_WORD_LEN:
                        dis.append(w)
                if dis:
                    sensitive_word_disabled[label] = _uniq(dis)[:MAX_ITEMS]
            else:
                word_iter = words or []
            for word in word_iter:
                word = str(word or "").strip()
                if word and len(word) <= MAX_WORD_LEN:
                    # re: 前缀正则词逐条编译校验（审计 P0）：非法正则拒绝保存，
                    # 否则一个坏词会让整个合并正则失败 → mask 503 全部客户端被拒
                    if word.startswith("re:"):
                        try:
                            re.compile(word[3:])
                        except re.error as e:
                            warn.append(f"正则词「{word[:40]}」无效：{e}，已拒绝保存")
                            continue
                        _risk = _regex_backtrack_risk(word[3:])
                        if _risk:
                            warn.append(
                                f"正则词「{word[:40]}」含嵌套量词（{_risk}）：极端输入下会"
                                f"灾难性回溯并拖住整个引擎，建议改成等价的线性写法")
                    if total_words >= MAX_TOTAL_WORDS:
                        warn.append(f"敏感词总数超过 {MAX_TOTAL_WORDS}，后续词已忽略（可精简词表提升脱敏性能）")
                        break
                    clean_words.append(word)
                    total_words += 1
            sensitive[label] = _uniq(clean_words)[:MAX_ITEMS]

    flat = raw.get("custom_words")
    if isinstance(flat, dict):
        for word, label in flat.items():
            label = str(label or "").strip()
            word = str(word or "").strip()
            if LABEL_RE.fullmatch(label) and word and len(word) <= MAX_WORD_LEN:
                if total_words >= MAX_TOTAL_WORDS:
                    warn.append(f"敏感词总数超过 {MAX_TOTAL_WORDS}，后续词已忽略（可精简词表提升脱敏性能）")
                    break
                sensitive.setdefault(label, [])
                if word not in sensitive[label]:
                    sensitive[label].append(word)
                    total_words += 1

    for lab in raw.get("sensitive_disabled") or []:
        lab = str(lab or "").strip()
        if LABEL_RE.fullmatch(lab):
            sensitive_disabled.add(lab)
    # 顶层 credential_categories：只保留仍存在的分类名（分类被删了，标记也跟着失效，
    # 否则以后建同名分类会「继承」一个用户早已忘记的凭据标记）。
    for lab in raw.get("credential_categories") or []:
        lab = str(lab or "").strip()
        if LABEL_RE.fullmatch(lab):
            credential_categories.add(lab)
    # 只保留仍存在的标签
    sensitive_disabled = [l for l in sensitive_disabled if l in sensitive]
    credential_categories = [l for l in credential_categories if l in sensitive]

    raw_swd = raw.get("sensitive_word_disabled")
    if isinstance(raw_swd, dict):
        for lab, words in raw_swd.items():
            lab = str(lab or "").strip()
            if not LABEL_RE.fullmatch(lab) or lab not in sensitive:
                continue
            dis = []
            for w in words or []:
                w = str(w or "").strip()
                if w and len(w) <= MAX_WORD_LEN and w in set(sensitive.get(lab) or []):
                    dis.append(w)
            if dis:
                sensitive_word_disabled[lab] = _uniq(dis)[:MAX_ITEMS]

    # per-kind 三态 + 值级白名单（B-4）。放在 builtin_rules 之前归一，
    # 因为 `rule_actions` 的合法键**依赖** builtin_rules 的键集合。
    rule_actions = {}
    raw_actions = raw.get("rule_actions")
    if isinstance(raw_actions, dict):
        for rk, rv in raw_actions.items():
            rk = str(rk or "").strip().upper()
            rv = str(rv or "").strip().lower()
            if rk not in DEFAULT_BUILTIN_RULES:
                warn.append(f"规则三态「{rk[:24]}」不是内置规则名，已忽略")
                continue
            if rv not in ("mask", "warn", "block"):
                warn.append(f"规则三态「{rk}」的值「{rv[:16]}」非法，已忽略（回退脱敏）")
                continue
            if rv != "mask":          # mask 是缺省，不落盘（省得配置里全是噪声）
                rule_actions[rk] = rv
    allow_values = []
    raw_allow = raw.get("allow_values")
    if isinstance(raw_allow, list):
        seen_allow = set()
        for item in raw_allow:
            # **只收字符串**（2026-10-25 复核）：`str(None)` → `"None"`、
            # `str(123)` → `"123"`，那会让白名单里凭空多出 `None` / `123` 这种值
            # —— 文本里出现 `None` 这个词就被放行。白名单的语义是「用户明确
            # 钉住的那个**值**」，只有字符串才是值。
            if not isinstance(item, str):
                warn.append(f"白名单项必须是字符串（收到 {type(item).__name__}），已忽略")
                continue
            v = item.strip()
            if not v:
                continue
            if len(v) > _ALLOW_VALUE_MAX_LEN:
                warn.append(f"白名单值超过 {_ALLOW_VALUE_MAX_LEN} 字符，已忽略")
                continue
            low = v.lower()
            if low in seen_allow:
                continue
            if len(seen_allow) >= _ALLOW_VALUES_MAX:
                warn.append(f"白名单最多 {_ALLOW_VALUES_MAX} 条，后续已忽略")
                break
            seen_allow.add(low)
            allow_values.append(v)
    elif raw_allow is not None:
        warn.append("allow_values 必须是数组，已忽略")

    builtin_rules = dict(DEFAULT_BUILTIN_RULES)
    raw_builtin = raw.get("builtin_rules")
    if isinstance(raw_builtin, dict):
        # 身份证开关合并迁移（0.1.18）：旧配置 IDCARD（15 位）+ IDCARD18（18 位）
        # 两个键合并为单一 IDCARD。合并值取旧 IDCARD18（18 位二代证是绝对主体，
        # 用户对它的开关意图最能代表对“身份证”的整体意图）；旧键从配置中淘汰。
        # 注意：IDCARD18=False（用户明确关过 18 位证）时合并值应为 False，
        # 不能被旧 IDCARD=True 覆盖——所以只在 IDCARD18 键存在时用它的值。
        if "IDCARD18" in raw_builtin:
            raw_builtin["IDCARD"] = bool(raw_builtin.get("IDCARD18"))
            del raw_builtin["IDCARD18"]
        # 旧配置 IP 键迁移：v1.5.8 起 IP 拆成 IP_PRIVATE（默认开）+ IP_INTERNAL
        # （默认关——10.x 是最常见版本号格式，曾把 version 10.2.3.4 脱敏掉）。
        # 旧 IP:True → 私有段开、内网段关（保守：内网段默认关防误伤）。
        if "IP" in raw_builtin and "IP_PRIVATE" not in raw_builtin:
            raw_builtin["IP_PRIVATE"] = bool(raw_builtin.get("IP"))
            raw_builtin["IP_INTERNAL"] = False
        for k, v in raw_builtin.items():
            k = str(k or "").strip().upper()
            if k in builtin_rules:
                builtin_rules[k] = bool(v)

    prefixes = []
    raw_prefixes = raw.get("secret_prefixes", base["secret_prefixes"])
    if isinstance(raw_prefixes, list):
        for prefix in raw_prefixes:
            prefix = str(prefix or "").strip()
            if 1 <= len(prefix) <= MAX_PREFIX_LEN and re.fullmatch(r"[@A-Za-z0-9][@A-Za-z0-9_.-]*", prefix):
                prefixes.append(prefix)
    if "secret_prefixes" in raw and isinstance(raw["secret_prefixes"], list) and len(raw["secret_prefixes"]) == 0:
        prefixes = []
    else:
        prefixes = _uniq(prefixes)[:100] or list(DEFAULT_SECRET_PREFIXES)

    # 反向代理 upstream 路由表
    has_upstreams_field = "upstreams" in raw and raw.get("upstreams") is not None
    ups = []
    raw_ups = raw.get("upstreams", base["upstreams"]) if has_upstreams_field else base["upstreams"]
    if isinstance(raw_ups, list):
        seen_names = set()
        seen_base = set()
        seen_port = set()
        for u in raw_ups:
            if not isinstance(u, dict):
                continue
            name = str(u.get("name") or "").strip()
            base_path = str(u.get("base_path") or "").strip()
            target = str(u.get("target") or "").strip()
            # name 限安全字符集（防 DOM XSS，允许中英文字母、数字、空格、下划线、减号）
            if not name or not re.fullmatch(r"[A-Za-z0-9_\-\u4e00-\u9fff ]{1,40}", name):
                warn.append(f"客户端名称「{name[:20] or '(空)'}」含不支持的字符（只能中英文、数字、空格、_ 和 -），该条已忽略")
                continue
            if not target:
                warn.append(f"客户端「{name}」未填真实上游地址，该条已忽略")
                continue
            name_key = name.lower()
            if name_key in seen_names:
                warn.append(f"客户端「{name}」名称与已有条目重复，该条已忽略")
                continue
            seen_names.add(name_key)

            # base_path 规范化与自动冲突消解：
            # 纯中文或特殊字符无英数字符时，使用序号前缀（如 /up_2），避免全部塌缩成 /up；
            # 出现冲突时自动追加序号消解冲突，绝不因为内部路径前缀碰撞而把用户合法配置的客户端整条丢掉。
            # user_base 记录「用户显式填过且合法」的值：只有它被改名才告警——单端口前缀
            # 模式下 base_path 就是客户端 base_url 的路径，改名等于改契约，用户必须同步改
            # 客户端配置；静默改名会让他对着 404 找不到原因。自动生成的 /up_N 不告警（本就没契约）。
            slug = re.sub(r"[^A-Za-z0-9_\-]", "", name.replace(" ", "_")).lower()[:40]
            slug = re.sub(r"_+", "_", slug).strip("_")
            user_base = base_path
            if not base_path or not re.fullmatch(r"/[A-Za-z0-9_\-/]{1,60}", base_path):
                base_path = "/" + (slug or f"up_{len(ups) + 1}")
                user_base = ""
            if not base_path.startswith("/"):
                base_path = "/" + base_path
            candidate_base = base_path
            idx = 2
            while candidate_base in seen_base:
                candidate_base = f"{base_path}_{idx}"
                idx += 1
            if candidate_base != base_path and user_base:
                warn.append(
                    f"客户端「{name}」的路径前缀 {base_path} 与已有条目冲突，已自动改为 {candidate_base}"
                    "（单端口前缀模式下请同步更新该客户端的 base_url）"
                )
            base_path = candidate_base
            seen_base.add(base_path)
            # 端口：18700-18799 冷门段，未配或非法字符串则自动分配
            try:
                raw_port = int(u.get("port") or 0)
            except (ValueError, TypeError):
                raw_port = 0
            port = raw_port
            if port == 0:
                port = 18701 + len(ups)
            if port < 1024 or port > 65535 or port in seen_port:
                # 端口冲突或非法，自动重分配
                port = 18701 + len(ups)
                while port in seen_port:
                    port += 1
                if raw_port:
                    warn.append(f"客户端「{name}」端口 {raw_port} 不可用（冲突或越界），已自动改为 {port}")
            seen_port.add(port)
            target = str(u.get("target") or "").strip()
            scheme = "https"
            m_scheme = re.match(r"^(https?)://", target)
            if m_scheme:
                scheme = m_scheme.group(1)
                target = target[len(m_scheme.group(0)):]
            if not target:
                continue
            # 显式 http:// 保留（本地测试/内网网关场景），默认 https
            target = f"{scheme}://" + target
            paths_u = u.get("paths")
            if not isinstance(paths_u, list):
                paths_u = list(DEFAULT_PATHS)
            paths_u = [str(p or "").strip() for p in paths_u if str(p or "").strip().startswith("/")]
            paths_u = _uniq(paths_u)[:MAX_ITEMS] or list(DEFAULT_PATHS)
            # use_proxy：该 upstream 转发到真实上游时是否经由出口代理。
            # 逐 upstream 而非全局——境内中转（anyrouter 等）直连更快更稳，
            # 只有境外官方 API 需要代理，一刀切会把前者也绕远甚至绕挂。
            # extra_headers：转发前注入的静态请求头 {key: value}，只用于**与凭据无关**的
            # 协议头（如 anthropic-beta）。凭据头（Authorization / x-api-key / cookie 等）
            # 由 transparent._CREDENTIAL_HEADER_NAMES 在注入时跳过——凭据归客户端所有，
            # 这里保留原样存盘是为了让设置页能把历史遗留行展示出来给用户删。
            # 规范化：key 限安全字符、value 限长度，非法条目丢弃。
            extra_headers = {}
            raw_extra = u.get("extra_headers")
            if isinstance(raw_extra, dict):
                for k, v in raw_extra.items():
                    kk = str(k or "").strip()
                    if not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", kk):
                        continue
                    vv = str(v or "")
                    if len(vv) > 2048:
                        continue
                    extra_headers[kk] = vv
            upstream = {"name": name, "base_path": base_path, "port": port, "target": target,
                        "paths": paths_u, "use_proxy": is_true(u.get("use_proxy")),
                        # takeover 由 transparent._c1_apply_takeover 消费。不在这里显式保留
                        # 就等于「开关存不住」：手改 config.json 生效，但任何一次面板保存
                        # 都会把它抹掉且不留痕迹。
                        # 两个开关都用 `is_true` 而不是裸 `bool()`：手改配置里写成字符串
                        # "false" 时 `bool()` 读成 True，而这两个都改转发路径——面板把
                        # 「关掉」存成「开启」，引擎再照着开启走，用户完全看不出链路变了。
                        "takeover": is_true(u.get("takeover")),
                        "extra_headers": extra_headers}
            if "connection_policy" in u and u["connection_policy"] is not None:
                try:
                    upstream["connection_policy"] = _validate_upstream_connection_policy(
                        u["connection_policy"], http2=bool(raw.get("http2", False)))
                except Exception:
                    if validate_controls:
                        raise
                    upstream["connection_policy"] = copy.deepcopy(u["connection_policy"])
                    # One fixed warning, independent of policy size, upstream count or
                    # exception text (which may contain user data).
                    if _CONNECTION_POLICY_LOAD_WARNING not in warn:
                        warn.append(_CONNECTION_POLICY_LOAD_WARNING)
            ups.append(upstream)
    if not ups and not has_upstreams_field:
        ups = list(DEFAULT_UPSTREAMS)

    try:
        ttl = int(raw.get("session_ttl", base["session_ttl"]))
    except Exception:
        ttl = base["session_ttl"]
    ttl = max(MIN_TTL, min(MAX_TTL, ttl))

    # 代理不可用时的兜底形态，三选一（语义见 _stop_mode）：
    # passthrough（默认）= 明文直连不脱敏，未启动代理时仍保证连通性；
    # error = 端口继续监听并回 503 shield_unavailable；
    # block = 端口完全不监听，客户端连不上。
    stop_mode = str(raw.get("stop_mode") or "passthrough").strip().lower()
    if stop_mode not in ("error", "block", "passthrough"):
        stop_mode = "passthrough"

    # 出口代理：Shield → 上游方向经由的 HTTP 代理。地址非法必须给出 warning，
    # 静默丢弃会变成「明明填了代理却仍然直连」，用户完全无从判断。
    raw_egress = raw.get("egress_proxy")
    if not isinstance(raw_egress, dict):
        raw_egress = {}
    egress_url = str(raw_egress.get("url") or "").strip()
    egress_enabled = bool(raw_egress.get("enabled"))
    if egress_url and parse_egress_proxy(egress_url) is None:
        warn.append(f"出口代理地址「{egress_url[:40]}」无法解析（只支持 http/https 代理，"
                    f"如 http://127.0.0.1:7890；socks5 不支持），已停用出口代理")
        egress_url = ""
        egress_enabled = False
    if egress_enabled and not egress_url:
        warn.append("出口代理已勾选启用但未填地址，已停用")
        egress_enabled = False
    egress = {"enabled": egress_enabled, "url": egress_url}
    # egress 状态提示与动作型 warning 分流（2026-09-15 用户反馈「随便干什么都弹」）：
    # 「启用了但没人勾」「勾了但全局没启用」是配置的**持续状态**，每次保存任意
    # 配置都会重复生成，前端 toast 弹一遍就烦一遍。这类状态改由 /api/status 的
    # egress_proxy + egress_proxy_users 驱动页面内联提示（Settings 页只做单客户端
    # 维度提示，「全局已启用但没人勾」的横幅在 Dashboard），不再进 warnings。动作型
    # warning（地址被丢弃、被连带停用）保留——那才是「本次保存改写了什么」的一次性告知。
    proxy_ups = [u.get("name") for u in ups if u.get("use_proxy")]
    if proxy_ups and not egress_enabled:
        warn.append(f"客户端「{', '.join(proxy_ups)}」勾选了「走代理」，但全局出口代理尚未启用或未填地址，将以直连方式转发")

    # ── 浏览器扩展桥接 ──
    # ext_token 只在「启用」时保证存在：启用了却没有 token = 扩展恒 403
    # invalid_token，用户完全无从归因（面板只显示一把空钥匙）。空则自动生成
    # 并随本次 normalize 的产物固化落盘（save_config 持久化的是本函数输出）。
    ext_enabled = bool(raw.get("ext_bridge_enabled", False))
    ext_token = str(raw.get("ext_token") or "").strip()
    if ext_token and (len(ext_token) > 200 or not ext_token.isascii()
                      or any(c.isspace() or ord(c) < 0x21 for c in ext_token)):
        warn.append("扩展桥接令牌含不支持的字符，已重新生成")
        ext_token = ""
    if ext_enabled and not ext_token:
        ext_token = secrets.token_urlsafe(24)

    sub_norm = normalize_subscription_proxy_config(raw.get("subscription_proxy"))
    sub_raw = raw.get("subscription_proxy") if isinstance(raw.get("subscription_proxy"), dict) else {}
    sub_egress_url = str(sub_norm.get("egress_url") or "").strip()
    if sub_egress_url and (parse_egress_proxy(sub_egress_url) is None or _points_to_self_proxy(sub_egress_url, {"upstreams": ups, "subscription_proxy": sub_norm})):
        warn.append(
            f"订阅出口代理地址「{_safe_target(sub_egress_url)[:40]}」无效或指向本机代理端口，已清空"
        )
        sub_norm["egress_url"] = ""
        sub_egress_url = ""
    if sub_norm.get("egress_mode") == "custom" and not sub_egress_url:
        if sub_raw.get("egress_mode") == "custom":
            warn.append("订阅出口代理模式为自定义但未填有效地址，已回退为自动识别")
        sub_norm["egress_mode"] = "auto"
    raw_prof_map = sub_raw.get("profiles") if isinstance(sub_raw.get("profiles"), dict) else {}
    for pid, meta in DEFAULT_SUBSCRIPTION_PROFILES.items():
        p_norm = (sub_norm.get("profiles") or {}).get(pid) or {"enabled": False, "mitm_hosts": []}
        ov = raw_prof_map.get(pid) if isinstance(raw_prof_map.get(pid), dict) else {}
        if "mitm_hosts" in ov and isinstance(ov.get("mitm_hosts"), list):
            p_norm["mitm_hosts"] = _uniq([_clean_domain(x) for x in ov["mitm_hosts"] if _clean_domain(x)])[:MAX_ITEMS]
        else:
            p_norm["mitm_hosts"] = list(meta.get("mitm_hosts") or [])
        sub_norm["profiles"][pid] = p_norm

    return {
        "capture_mode": capture_mode,
        "target_domains": domains,
        "domains_disabled": disabled,
        "api_paths": paths,
        "sensitive": sensitive,
        "sensitive_disabled": sensitive_disabled,
        "sensitive_word_disabled": sensitive_word_disabled,
        "credential_categories": credential_categories,
        "sensitive_word_whole": _uniq([str(w) for w in (raw.get("sensitive_word_whole") or []) if w])[:MAX_ITEMS],
        "builtin_rules": builtin_rules,
        "rule_actions": rule_actions,
        "allow_values": allow_values,
        "secret_prefixes": prefixes,
        "debug": bool(raw.get("debug", False)),
        "diagnostic_unmatched": bool(raw.get("diagnostic_unmatched", False)),
        "session_ttl": ttl,
        "http2": bool(raw.get("http2", False)),
        "upstreams": ups,
        "filter_enabled": bool(raw.get("filter_enabled", True)),
        "fail_closed": bool(raw.get("fail_closed", True)),
        "response_scan": bool(raw.get("response_scan", True)),
        "origin_check": bool(raw.get("origin_check", True)),
        # 局域网访问：缺字段 = 旧配置 = 关（安全开关的默认必须偏保守，不能因升级静默放开）
        "lan_access": bool(raw.get("lan_access", False)),
        "record_plaintext_words": bool(raw.get("record_plaintext_words", True)),
        "ext_bridge_enabled": ext_enabled,
        "ext_token": ext_token,
        "ext_block_when_engine_down": bool(raw.get("ext_block_when_engine_down", False)),
        "ext_record_events": bool(raw.get("ext_record_events", True)),
        "ext_convert_legacy_office": bool(raw.get("ext_convert_legacy_office", False)),
        # 缺字段 = 老配置 = 关：新增能力不得因升级静默打开（与 lan_access 同口径）。
        "multimodal_vision": bool(raw.get("multimodal_vision", False)),
        # 只做长度/空白归一化；**环回校验不在这里**（见 _normalize_ocr_endpoint）
        "ocr_endpoint": _normalize_ocr_endpoint(raw.get("ocr_endpoint")),
        "ocr_allow_remote": bool(raw.get("ocr_allow_remote", False)),
        "ocr_engine": _normalize_ocr_engine(raw.get("ocr_engine")),
        # 扫描本身失败（OCR 未就绪/超时/解码失败）时是否整图遮盖而不是阻断。
        # 默认关：这类失败不知道图里有什么，遮成灰块等于图片功能整体不可用，
        # 且日志里只有 reason 码，用户无从排查。需要「宁可看不到图也不要失败请求」
        # 的用户可显式开启（语义见 `visual_redactor.redact_image_bytes`）。
        "vision_cover_on_scan_fail": bool(raw.get("vision_cover_on_scan_fail", False)),
        # 图片降级方式（2026-12-15）：tile / whole / placeholder / block。
        # 老配置只有上面的布尔项：true 时映射为 whole，保证升级后行为不变。
        "vision_cover_mode": _normalize_vision_cover_mode(
            raw.get("vision_cover_mode"),
            legacy_whole=bool(raw.get("vision_cover_on_scan_fail", False))),
        "vision_tile_timeout_s": _normalize_vision_tile_timeout(
            raw.get("vision_tile_timeout_s")),
        "ner_enabled": bool(raw.get("ner_enabled", False)),
        "ner_backend": _normalize_ner_backend(raw.get("ner_backend")),
        # 严格模式（§B3）：只在用户显式开启时生效；回滚/重置不得让它静默失效，
        # 也不得因为它缺字段而默认变严（缺字段 = 老配置 = best-effort）。
        "ner_require_complete": bool(raw.get("ner_require_complete", False)),
        # 单请求 NER 预算上限（秒）：非法值静默回落默认（同其他辅助配置，不为
        # 一个数字让整份配置保存失败），范围 1~120 与引擎侧硬上限同口径。
        "ner_req_budget_s": _normalize_ner_budget(raw.get("ner_req_budget_s")),
        "ner_context_words": _normalize_ner_context_words(raw.get("ner_context_words")),
        "stream_response": bool(raw.get("stream_response", True)),
        "stream_exclude_hosts": _normalize_host_list(raw.get("stream_exclude_hosts")),
        "stop_mode": stop_mode,
        "egress_proxy": egress,
        "model_prices": _normalize_model_prices(raw.get("model_prices")),
        "price_sync_enabled": bool(raw.get("price_sync_enabled", False)),
        "price_sync_url": str(raw.get("price_sync_url") or DEFAULT_PRICE_SYNC_URL).strip(),
        "price_sync_interval_days": max(1, min(90, (int(raw.get("price_sync_interval_days", 7) or 7) if str(raw.get("price_sync_interval_days", "")).isdigit() else 7))),
        # 更新检查源：非法值静默丢弃（回落内置源）。这里不做 400：它只是个辅助配置，
        # 为它把整份配置卡在保存失败上，用户只会看到「保存失败」而不知道是哪个字段。
        "update_include_beta": is_true(raw.get("update_include_beta")),
        "update_check_url": _normalize_update_check_url(raw.get("update_check_url")),
        # 日志保留天数：0 = 永久保留（付费版「日志不限期」权益）。
        # 原来钳成 max(1, min(90, ...))，而 PAID_QUOTA 声明的是 None（不限）——
        # 承诺在代码里结构上就兑现不了，付费用户设 365 会被静默压成 90（2026-08-17 审计）。
        # 上限放到 3650 天（10 年）是实际意义上的"不限"，同时避免把负数/天文数字
        # 传给 SQLite 的时间戳计算。负值一律归 0（=永久），不再回落成 1 天。
        "log_retention_days": _normalize_retention(raw.get("log_retention_days", 7)),
        # 日志写入模式（§D1）：老配置缺键 → detailed（保持既有能力），
        # 新装模板写 summary。区分靠「键在不在」，不能靠值。
        "log_mode": _normalize_log_mode(raw.get("log_mode"), present="log_mode" in raw),
        # 单条请求体上限（MiB，§H4a）：两进程同源（面板 _EXT_MAX_BODY / 引擎
        # _MAX_REQUEST_BODY），改一边必须改另一边，由常量测试钉住。
        "max_request_body_mb": _clamp_max_request_body_mb(raw.get("max_request_body_mb")),
        "autostart": bool(raw.get("autostart", False)),
        "start_minimized": bool(raw.get("start_minimized", False)),
        "auto_start_proxy": bool(raw.get("auto_start_proxy", True)),
        "ui_idle_release": bool(raw.get("ui_idle_release", True)),
        "ui_idle_release_minutes": _norm_ui_idle_minutes(raw.get("ui_idle_release_minutes", 10)),
        "ocr_idle_release_s": _norm_ocr_idle_s(raw.get("ocr_idle_release_s", 600)),
        "ner_idle_release_s": _norm_ner_idle_s(raw.get("ner_idle_release_s", 300)),
        "ner_warmup_on_start": bool(raw.get("ner_warmup_on_start", False)),
        "wizard_done": bool(raw.get("wizard_done", False)),
        "meta": raw.get("meta") if isinstance(raw.get("meta"), dict) else {},
        "audit": _normalize_audit(raw.get("audit")),
        "command_block": _normalize_command_block(raw.get("command_block"), warn),
        "subscription_proxy": sub_norm,
        # 文件脱敏工作台（G752）：扁平键归一，默认值与 default_config / 规约一致。
        "files_enabled": bool(raw.get("files_enabled", True)),
        "files_max_size_mb": _files_int(raw.get("files_max_size_mb"), 1024, 1, 10240),
        "files_max_text_mb": _files_int(raw.get("files_max_text_mb"), 128, 1, 10240),
        "files_max_pages": _files_int(raw.get("files_max_pages"), 1000, 1, 100000),
        "files_max_image_mp": _files_int(raw.get("files_max_image_mp"), 32, 1, 512),
        "files_max_hits": _files_int(raw.get("files_max_hits"), 20000, 1, 200000),
        "files_queue_max": _files_int(raw.get("files_queue_max"), 8, 1, 64),
        "files_worker_concurrency": _files_int(raw.get("files_worker_concurrency"), 1, 1, 2),
        "files_review_ttl_min": _files_int(raw.get("files_review_ttl_min"), 60, 1, 1440),
        "files_clear_pdf_docinfo": bool(raw.get("files_clear_pdf_docinfo", True)),
        "files_strip_embedded": bool(raw.get("files_strip_embedded", True)),
        "files_path_source": bool(raw.get("files_path_source", True)),
    }


def _normalize_update_check_url(raw):
    """规范化「更新检查源」URL：非法一律返回 ""（= 用内置源）。

    只做**形态**校验，不要求白名单域名——这一项的全部意义就是让用户填自己的镜像/
    自建中转，锁死域名等于把功能废掉。允许 http：内网自建中转常是明文 HTTP，
    而这里取回的内容只用于「显示有新版本」，真正的下载地址由前端按 GitHub 固定
    仓库拼，被篡改也换不掉下载源。带 userinfo 的 URL 一律拒绝——用户很容易顺手把
    带账号密码的代理地址贴进来，那会让凭据出现在日志与状态接口里。

    非法输入静默回落 ""（不抛错）：它是辅助配置，为它让整份配置保存失败，
    用户只会看到「保存失败」而不知道是哪个字段错了。
    """
    try:
        text = str(raw or "").strip()
        if not text or len(text) > 2048:
            return ""
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
            return ""
        u = urlsplit(text)
        if u.scheme.lower() not in ("http", "https"):
            return ""
        if u.username or u.password:
            return ""
        if not u.hostname:
            return ""
        try:
            port = u.port
        except ValueError:
            return ""
        if port is not None and not (0 < port <= 65535):
            return ""
        return text
    except Exception:
        return ""


def _normalize_host_list(raw):
    """规范化主机列表（逗号/换行/空白分隔，去重去空，统一小写）。"""
    if isinstance(raw, str):
        raw = re.split(r"[\s,]+", raw)
    if not isinstance(raw, (list, tuple)):
        return []
    out, seen = [], set()
    for h in raw:
        if not isinstance(h, str):
            continue
        for part in re.split(r"[\s,]+", h):
            part = part.strip().lower().rstrip(".")
            if part and part not in seen:
                seen.add(part)
                out.append(part)
    return out


def _normalize_model_prices(raw):
    """规范化用户自配模型价格：{model: {input: $/1M, output: $/1M}}。

    非法条目丢弃（价格必须是非负有限数），模型名去空白。
    """
    if not isinstance(raw, dict):
        return {}
    out = {}
    for model, price in raw.items():
        if not isinstance(model, str) or not model.strip():
            continue
        if not isinstance(price, dict):
            continue
        try:
            pin = float(price.get("input") or 0)
            pout = float(price.get("output") or 0)
        except (TypeError, ValueError):
            continue
        if pin < 0 or pout < 0 or not (math.isfinite(pin) and math.isfinite(pout)):
            continue
        out[model.strip()] = {"input": round(pin, 6), "output": round(pout, 6)}
    return out


def _normalize_audit(raw):
    """规范化 audit 配置块。缺字段补默认。

    ⚠️ 三个调优键（`scan_max` / `parse_max` / `time_budget_ms`）必须**原样透传**：
    引擎侧读的就是它们（`transparent._read_settings` 的 `audit_scan_max` 等，自带
    上下限钳制），而归一化的产物会被 `load_config` 在有差异时**写回磁盘**
    （本文件 :4273 的 `save_config(cfg, allow_shrink=True)`）。
    原先这里没有这三个键 → 用户手改 config.json 之后，**任何一次 load_config 都会把键
    从盘上抹掉**；而自检就是调 load_config 的，等于"照提示改、被自检自己抹掉"，
    引擎随即回落到默认窗口。上限由引擎侧钳制，这里只做类型透传，不复制第二份范围常量。
    """
    base = default_config()["audit"]
    if not isinstance(raw, dict):
        return base
    signals_raw = raw.get("signals") or {}
    base_signals = base["signals"]
    signals = {
        k: bool(signals_raw.get(k, base_signals[k]))
        for k in base_signals
    }
    floor = str(raw.get("severity_floor") or "MEDIUM").upper()
    if floor not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        floor = "MEDIUM"
    out = {
        "enabled": bool(raw.get("enabled", True)),
        "passive": bool(raw.get("passive", True)),
        "active_probes": bool(raw.get("active_probes", False)),
        "severity_floor": floor,
        "auto_report": bool(raw.get("auto_report", False)),
        # 审计的响应级熔断（与脱敏主线的同名 fail_closed 不是一回事，见 transparent.py 注释）
        "fail_closed": bool(raw.get("fail_closed", False)),
        "signals": signals,
    }
    # 只在用户显式写过时才回填：不给每个用户的配置文件凭空长出三个键。
    # bool 是 int 的子类，要显式排除，否则 True 会被当成合法字节数写回去。
    for _k in ("scan_max", "parse_max", "time_budget_ms"):
        _v = raw.get(_k)
        if isinstance(_v, (int, float)) and not isinstance(_v, bool):
            out[_k] = _v
    return out


# ========== 命令拦截（config.command_block）规范化 ==========
# 正则合法性交给 shield_defaults.validate_command_regex（**唯一校验源**：
# panel 保存时与 transparent 加载时都调它；两处各写一份必然漂移）。
CMD_MODES = ("observe", "rewrite", "block")
CMD_CHANNELS = ("tool", "text")


def _normalize_cmd_pattern(raw, warn):
    """规范化单条命令拦截规则；非法（正则编译不过 / 超长 / 嵌套量词）返回 None。

    非法条目**丢弃并告警，不静默**：warnings 会回传给前端提示，用户能知道
    「我加的那条为什么没生效」。
    """
    if not isinstance(raw, dict):
        return None
    rx_src = str(raw.get("regex") or "")
    if not rx_src.strip():
        return None
    label = str(raw.get("label") or "").strip()[:60]
    pid = str(raw.get("id") or "").strip()[:60]
    name = label or pid or rx_src[:24]
    ok, why = validate_command_regex(rx_src)
    if not ok:
        warn.append(f"命令拦截规则「{name}」{why}，已忽略")
        return None
    if not pid:
        # 用户新增时未带 id：按正则内容派生，**稳定且可复现**（不能用 hash()——
        # PYTHONHASHSEED 随进程变化，会把 id 改来改去）
        pid = "user-" + hashlib.sha1(rx_src.encode("utf-8")).hexdigest()[:10]
    return {
        "id": pid,
        "label": label,
        "regex": rx_src,
        "enabled": bool(raw.get("enabled", True)),
        "builtin": bool(raw.get("builtin", False)),
    }


def _normalize_command_block(raw, warn):
    """规范化 command_block 段。

    **种子语义（关键，用户 2026-09-22 明确要求「删除不复活」）**：
    只在 `patterns` 键**缺失**（或类型不对）时灌内置种子；键已存在时哪怕值是
    `[]` 也一律原样尊重。否则用户删掉的条目会被 `default_config()` 每次加载重新灌回，
    「删不掉」比不提供更糟。这是项目既有范式（transparent.py 的 stream_exclude_hosts
    同款约定：键存在但为空 = 用户显式清空，必须原样生效）。
    """
    base = default_config()["command_block"]
    if not isinstance(raw, dict):
        # 整段缺失=第一次运行 → 灌种子（开箱即用）
        return copy.deepcopy(base)
    mode = str(raw.get("mode") or "observe").strip().lower()
    if mode not in CMD_MODES:
        warn.append(f"命令拦截模式「{mode}」未知，已回落 observe（只记录）")
        mode = "observe"
    raw_patterns = raw.get("patterns")
    if not isinstance(raw_patterns, list):
        patterns = copy.deepcopy(base["patterns"])
    else:
        patterns = []
        seen = set()
        for item in raw_patterns:
            norm = _normalize_cmd_pattern(item, warn)
            if norm is None:
                continue
            if norm["id"] in seen:
                # id 撞车：补后缀而不是丢条目，否则用户新增的第二条会静默消失
                norm["id"] = f"{norm['id']}-{len(seen)}"
            seen.add(norm["id"])
            patterns.append(norm)
    allow = []
    for item in (raw.get("allow_patterns") or []):
        src = str(item or "").strip()
        if not src:
            continue
        ok, why = validate_command_regex(src)
        if not ok:
            warn.append(f"命令白名单「{src[:24]}」{why}，已忽略")
            continue
        allow.append(src)
    raw_channels = raw.get("channels")
    channels = [c for c in (raw_channels or []) if c in CMD_CHANNELS] if isinstance(raw_channels, list) else []
    if not channels:
        # 缺省只拦工具参数通道：正文里 AI 常**讲解**命令（「切勿运行 rm -rf /」），
        # 启用 text 必须由用户显式选择，不能被缺省值悄悄带上（§6.5）。
        channels = list(base["channels"])
    return {"mode": mode, "patterns": patterns,
            "allow_patterns": allow, "channels": channels}


def _sync_runtime_config(cfg):
    """把持久化配置同步给面板进程内直接依赖的运行时全局状态。

    load_config() 与 save_config() 写盘后均原子调用本函数，确保 UI 保存、
    API 调用与配置回滚后，内存中的开关（如 _origin_check_enabled）
    与明文统计设置 100% 立即生效，杜绝下一次读盘前的时序空窗期。
    """
    global _origin_check_enabled
    if isinstance(cfg, dict):
        _origin_check_enabled = bool(cfg.get("origin_check", True))
        # 扩展桥接四项开关同步进运行时状态（guard 与 /api/ext/* 读它，不读盘）。
        # 先 clear 再 update：配置里缺键时必须是「回默认」而不是「留着上一份」。
        _ext_cfg_state.update({
            "ext_bridge_enabled": bool(cfg.get("ext_bridge_enabled", False)),
            "ext_token": str(cfg.get("ext_token") or ""),
            "ext_block_when_engine_down": bool(cfg.get("ext_block_when_engine_down", False)),
            "ext_record_events": bool(cfg.get("ext_record_events", True)),
            "ext_convert_legacy_office": bool(cfg.get("ext_convert_legacy_office", False)),
            "multimodal_vision": bool(cfg.get("multimodal_vision", False)),
        })
        # 图片 OCR 脱敏与共享 NER 推理服务的配置缓存（不提前导入重模块）。
        # 环境变量 MASKIT_OCR_ENDPOINT / MASKIT_OCR_IDLE_RELEASE_S 仍优先。
        _ocr_idle_s = cfg.get("ocr_idle_release_s", 600)
        _ner_idle_s = cfg.get("ner_idle_release_s", 300)
        _ner_rpc_cfg["backend"] = _normalize_ner_backend(cfg.get("ner_backend"))
        _ner_rpc_cfg["idle_s"] = _ner_idle_s
        if "ocr_engine" in sys.modules:
            try:
                sys.modules["ocr_engine"].set_idle_release_ttl(_ocr_idle_s)
            except Exception:
                pass
        if "ner_engine" in sys.modules:
            try:
                sys.modules["ner_engine"].set_idle_release_ttl(_ner_idle_s)
            except Exception:
                pass
        try:
            import visual_redactor
            visual_redactor.configure(ocr_endpoint=cfg.get("ocr_endpoint"),
                                      allow_remote=cfg.get("ocr_allow_remote", False),
                                      engine=cfg.get("ocr_engine"),
                                      cover_mode=cfg.get("vision_cover_mode", "tile"),
                                      tile_timeout_s=cfg.get("vision_tile_timeout_s"),
                                      cover_on_scan_fail=cfg.get("vision_cover_on_scan_fail",
                                                                 False),
                                      ocr_idle_release_s=_ocr_idle_s)
        except Exception:
            pass
        try:
            set_record_plaintext_words(cfg.get("record_plaintext_words", True))
        except Exception:
            pass
        # 用户标记为「凭据类」的自定义分类（原文永不落库）。面板自己也会写事件
        # （扩展桥接 / 试验台 / 自检），所以必须与引擎进程同步同一份判定。
        try:
            set_credential_categories(cfg.get("credential_categories"))
        except Exception:
            pass
        # 日志写入模式基值（§D1）：面板自己也会写事件（扩展桥接/试验台/自检），
        # 所以这个开关必须与引擎进程一样在每次配置热重载时同步。
        try:
            _es_set_log_mode(cfg.get("log_mode"))
        except Exception:
            pass
        # 单条请求体上限（§H4a）：配置驱动，面板侧落 _EXT_MAX_BODY。
        try:
            _apply_ext_body_limit(cfg.get("max_request_body_mb"))
        except Exception:
            pass


def load_config(warnings=None):
    # 整个「读文件 → normalize → 迁移写回」必须在锁内完成：迁移分支会写盘，
    # 与并发的 /api/config 保存交错会互相覆盖。RLock 允许内部再调 save_config。
    # 内存状态（如 _origin_check_enabled）必须在锁内原子同步，避免读-写交错覆盖刚保存的值。
    with cfg_lock:
        cfg = _load_config_locked(warnings)
        _sync_runtime_config(cfg)
    return cfg


def _load_config_locked(warnings=None):
    if CONFIG_PATH.exists():
        try:
            raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            load_warnings = []
            cfg = normalize_config(raw, load_warnings, validate_controls=False)
            if isinstance(warnings, list):
                warnings.extend(load_warnings)
            if _CONNECTION_POLICY_LOAD_WARNING in load_warnings:
                # An invalid/unavailable control is not corrupt JSON. Leave the
                # original file and migration flags untouched so a targeted reset
                # can back up and preserve this exact configuration.
                _emit_log(f"[panel] {_CONNECTION_POLICY_LOAD_WARNING}")
                return cfg
            # 投毒检测默认开启（强制迁移一次）：老配置（无迁移标记）显式关闭过
            # audit/response_scan，升级后默认改为开启并落标记；之后尊重用户手工选择
            meta = raw.get("meta") or {}
            if isinstance(meta, dict) and not meta.get("poison_scan_default_on"):
                cfg["audit"]["enabled"] = True
                cfg["response_scan"] = True
                cfg["meta"] = dict(meta, poison_scan_default_on=True)
                try:
                    save_config(cfg)
                except Exception:
                    pass
            # stream_response 自动适配迁移（v1.5.66）：流式/整包按客户端请求类型自动适配，
            # UI 不再暴露开关。老配置显式关闭过 stream_response 的升级后强制改为 True
            #（流式请求重新获得逐事件还原），落标记后尊重后续配置变化。
            # 注意 meta 必须从 cfg 读（前序迁移可能已写入新标记），不能从 raw 读旧值。
            meta = cfg.get("meta") or {}
            if isinstance(meta, dict) and not meta.get("stream_auto_migrated"):
                if not cfg.get("stream_response", True):
                    cfg["stream_response"] = True
                cfg["meta"] = dict(meta, stream_auto_migrated=True)
                try:
                    save_config(cfg)
                except Exception:
                    pass
            # 流式黑名单迁移（第二版）：v1.5.58 前会给老配置预置 opencode.ai，
            # 但那是误判——断连真因是引擎在「本次无完整 SSE 事件可发」时返回 b""，
            # 被 mitmproxy 按 chunked 语法写成终止块。修复后 opencode.ai 实测流式
            # 正常，若不摘掉这条，升级用户会继续走整包路径（白白失去流式）。
            # 只摘这一条历史误判值，用户自己加的 host 原样保留。
            meta = cfg.get("meta") or {}
            if isinstance(meta, dict) and not meta.get("stream_exclude_opencode_cleared"):
                hosts = cfg.get("stream_exclude_hosts") or []
                if "opencode.ai" in hosts:
                    cfg["stream_exclude_hosts"] = [h for h in hosts if h != "opencode.ai"]
                cfg["meta"] = dict(meta, stream_exclude_opencode_cleared=True)
                try:
                    save_config(cfg)
                except Exception:
                    pass
            # stop_mode 默认恢复为 passthrough，确保软件开着未启动代理时直接转发不中断
            meta = cfg.get("meta") or {}
            if isinstance(meta, dict) and not meta.get("stop_mode_passthrough_default_v2"):
                # 只补默认值，绝不覆盖用户显式选择。曾把用户显式配置的
                # stop_mode=error/block 静默改回 passthrough——明确选择 fail-closed
                # 的用户被换成「停止即明文直连」，隐私语义被无声改写（审计 P2）。
                # 缺省键由 normalize_config / default_config 兜成 passthrough。
                if "stop_mode" not in raw:
                    cfg["stop_mode"] = "passthrough"
                cfg["auto_start_proxy"] = True
                cfg["meta"] = dict(meta, stop_mode_passthrough_default_v2=True)
                try:
                    save_config(cfg)
                except Exception:
                    pass
            # 若归一化对配置进行了清洗修正（如端口冲突、base_path 冲突消解、缺失默认值等），
            # 必须在锁内原子持久化写回磁盘，确保盘上数据与面板内存权威 100% 同步，
            # 避免 sidecar 进程从磁盘读取到未归一化的冲突数据。
            if json.dumps(raw, sort_keys=True) != json.dumps(cfg, sort_keys=True):
                try:
                    save_config(cfg, allow_shrink=True)
                except Exception as e:
                    _emit_log(f"[panel] 归一化配置持久化写回失败: {e}")
            return cfg
        except Exception as e:
            _emit_log(f"[panel] 配置解析失败，使用默认配置: {e}")
    d = default_config()
    _sync_runtime_config(d)
    return d


def _read_config_raw():
    """直接读盘上的 config.json（不 normalize、不触发迁移写回）。

    护栏与差异日志只关心「盘上现在是什么」，走 load_config() 会触发迁移分支写盘，
    在 save_config 内部再写一次盘属于自找竞态。
    """
    try:
        return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        return None


# 备份文件名规则：config.json.bak-<8位日期>-<6位时间>（列表端与回滚端共用）
# 曾未定义导致列表端 NameError 被吞 → bak-tool-enum-* 历史文件混入列表
# 且无法回滚（回滚端只认 <8位>-<6位>），用户点「回滚」报文件名非法。
_BACKUP_NAME_RX = re.compile(r"config\.json\.bak-[0-9]{8}-[0-9]{6}")


def _config_shape(c):
    """配置的结构性指标：客户端数 / 词库分类数 / 词总数 / 目标域名数。"""
    if not isinstance(c, dict):
        return None
    sen = c.get("sensitive") or {}
    if not isinstance(sen, dict):
        sen = {}
    return {
        "upstreams": len(c.get("upstreams") or []),
        "cats": len(sen),
        "words": sum(len(v or []) for v in sen.values() if isinstance(v, (list, tuple))),
        "domains": len(c.get("target_domains") or []),
    }


# 结构性缩减护栏阈值：一次删 1 个是正常操作，批量消失一定是覆盖事故。
# 曾实测发生：前端 saveConfig({...cfg, ...next}) 带着陈旧快照提交，
# 9 个客户端 + 47 个词被一次性覆盖成打包默认值（2026-08-13、08-14 各一次）。
_SHRINK_GUARD = {
    "upstreams": ("客户端", 2),
    "cats": ("词库分类", 2),
    "words": ("敏感词", 5),
    "domains": ("目标域名", 3),
}


def _guard_structural_shrink(old_cfg, new_cfg, warnings):
    """拦截批量消失：缩减量达阈值的字段回退成旧值，并写 warnings 告知用户。

    只拦「批量」不拦「逐个」——UI 上删客户端/删词都是一次一个，不受影响；
    而覆盖事故的特征恰恰是一次少掉一大片。宁可让用户多点几次，
    也不能让一次点击把整份配置清空（数据丢失不可逆，多点几次只是麻烦）。
    """
    old_shape = _config_shape(old_cfg)
    new_shape = _config_shape(new_cfg)
    if not old_shape or not new_shape:
        return new_cfg
    field_map = {
        "upstreams": "upstreams",
        "cats": "sensitive",
        "words": "sensitive",
        "domains": "target_domains",
    }
    reverted = set()
    for key, (label, threshold) in _SHRINK_GUARD.items():
        drop = old_shape[key] - new_shape[key]
        if drop < threshold:
            continue
        field = field_map[key]
        if field in reverted:
            continue
        new_cfg[field] = copy.deepcopy(old_cfg.get(field))
        reverted.add(field)
        msg = (f"已拦截异常的{label}批量删除（{old_shape[key]} → {new_shape[key]}，"
               f"一次减少 {drop} 项），该项配置已保持原值。"
               f"如确需批量删除请逐项操作。")
        if warnings is not None:
            warnings.append(msg)
        _emit_log(f"[panel] 配置护栏：{msg}")
    return new_cfg


def _log_config_delta(old_cfg, new_cfg):
    """结构性变更留痕：客户端/词库/域名的数量变化写进引擎日志（审计可追溯）。

    此前配置被覆盖时日志里只有一行「配置已保存」，事后无法判断是谁、改了什么。
    """
    old_shape = _config_shape(old_cfg)
    new_shape = _config_shape(new_cfg)
    if not old_shape or not new_shape or old_shape == new_shape:
        return
    parts = []
    for key, (label, _t) in _SHRINK_GUARD.items():
        if old_shape[key] != new_shape[key]:
            parts.append(f"{label} {old_shape[key]}→{new_shape[key]}")
    if not parts:
        return
    old_names = {str(u.get("name")) for u in (old_cfg.get("upstreams") or []) if isinstance(u, dict)}
    new_names = {str(u.get("name")) for u in (new_cfg.get("upstreams") or []) if isinstance(u, dict)}
    detail = ""
    if old_names - new_names:
        detail += f"，移除客户端 {sorted(old_names - new_names)}"
    if new_names - old_names:
        detail += f"，新增客户端 {sorted(new_names - old_names)}"
    _emit_log(f"[panel] 配置结构变更：{'，'.join(parts)}{detail}")


def save_config(cfg, warnings=None, allow_shrink=False):
    """保存配置。

    allow_shrink=True 用于显式的整份替换（如从备份回滚），跳过批量缩减护栏；
    常规保存一律走护栏，防止陈旧快照把用户配置整片抹掉。
    """
    cfg = normalize_config(cfg, warnings)
    # 原子写：先写临时文件再 os.replace，避免写一半时其他线程读到半文件
    # 导致 JSONDecodeError → 静默回退默认配置（用户配置全丢）。曾直接用 write_text 覆盖。
    # 锁保证同一时刻只有一个写者，配合调用方持锁完成读-改-写，杜绝丢更新。
    with cfg_lock:
        # 护栏 + 差异日志必须在锁内、备份之后、写盘之前：
        # 读到的旧配置就是本次将被覆盖的那一份，判断才有意义。
        old_cfg = _read_config_raw()
        if isinstance(old_cfg, dict):
            if not allow_shrink:
                normalized_upstreams = cfg.get("upstreams")
                cfg = _guard_structural_shrink(old_cfg, cfg, warnings)
                if cfg.get("upstreams") is not normalized_upstreams:
                    # The shrink guard may restore raw disk policies. Validate
                    # those too, before a backup or any write can occur.
                    cfg = normalize_config(cfg, warnings)
            _log_config_delta(old_cfg, cfg)
        # 写前自动备份：任何误写/半写都能从 config.json.bak-* 恢复（保留最近 10 份）。
        # 曾发生单字段 POST /api/config 触发全量替换、用户配置被默认值覆盖的事故，
        # 备份是最后防线。
        try:
            _backup_config_file()
        except Exception as e:
            _emit_log(f"[panel] 配置备份失败(不阻断保存): {e}")
        tmp = None
        try:
            tmp = CONFIG_PATH.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, CONFIG_PATH)
            # 锁内原子同步运行时内存开关，杜绝多线程写盘与状态同步的交错竞态
            _sync_runtime_config(cfg)
        except Exception:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except Exception:
                    pass
            raise
    return cfg


def _backup_config_file():
    """把当前 config.json 复制为 config.json.bak-<时间戳>，保留最近 MAX 份。

    仅在文件存在且内容可解析时备份；备份目录与 config 同目录，文件名带时间戳
    便于按事故时间点找回。不备份内容损坏/缺失的（那种场景无意义）。
    """
    import shutil
    max_keep = 10
    if not CONFIG_PATH.exists():
        return
    try:
        json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        return  # 当前文件已损坏，备份它没意义
    ts = time.strftime("%Y%m%d-%H%M%S")
    bak = CONFIG_PATH.with_name(f"config.json.bak-{ts}")
    try:
        shutil.copy2(CONFIG_PATH, bak)
    except Exception:
        return
    # 清理旧备份，只留最近 max_keep 份
    try:
        baks = sorted(CONFIG_PATH.parent.glob("config.json.bak-*"))
        for old in baks[:-max_keep]:
            try:
                old.unlink(missing_ok=True)
            except Exception:
                pass
    except Exception:
        pass


def enabled_domains(cfg):
    """启用的域名 = 全部 - 禁用。"""
    disabled = set(cfg.get("domains_disabled") or [])
    return [d for d in cfg.get("target_domains", []) if d not in disabled]


def _build_allow_hosts(domains):
    """生成 --allow-hosts 正则：只对目标域名（含子域名）做 TLS 中间人，其余 passthrough。
    不限定端口，匹配 host 任意端口。"""
    parts = []
    for d in domains:
        d = (d or "").lower().rstrip(".")
        if not d:
            continue
        escaped = re.escape(d)
        parts.append(rf"^(?:.+\.)?{escaped}:\d+$")
    return "|".join(parts) if parts else ""


def _allow_hosts_of(cfg):
    """取某份配置派生出的 --allow-hosts 参数；解析失败返回 None（跳过重启判定）。"""
    try:
        return _build_allow_hosts(enabled_domains(cfg or {}))
    except Exception:
        return None


def _maybe_restart_for_allow_hosts(cfg, allow_before):
    """explicit 模式目标域名变化时重启代理，使新 --allow-hosts 生效。

    --allow-hosts 是 mitmdump 启动期参数：transparent.py 的热重载只更新路由
    变量，MITM 范围仍按旧白名单走——新增域名静默不脱敏、连 SKIP 事件都没有，
    用户无法归因（曾以为「域名热重载即时生效」）。其余捕获模式不受此影响
    （reverse 由 addon 路由、local 不用 --allow-hosts），不重启。
    返回是否执行了重启。
    """
    if allow_before is None or (cfg or {}).get("capture_mode") != "explicit":
        return False
    if not (proc["p"] and proc["p"].poll() is None):
        return False
    if _allow_hosts_of(cfg) == allow_before:
        return False
    _emit_log("[panel] explicit 模式目标域名变化，自动重启代理使 --allow-hosts 生效"
              "（MITM 域名白名单是启动参数，热重载改不到）")
    return bool(_restart_proxy_locked("explicit 模式域名变化"))


# ========== API ==========
@app.get("/api/config")
def api_get_config():
    warnings = []
    cfg = load_config(warnings)
    # 附带内置规则元数据，供 UI 渲染开关（只读）
    return jsonify({
        **cfg,
        "_meta": {
            "builtin_rule_meta": BUILTIN_RULE_META,
            "version": __version__,
            "transport_capabilities": _connection_capabilities(),
            "warnings": [_safe_public_text(w, 240) for w in warnings[:20]],
        },
    })


def _refresh_fallback_if_paused(reason, changed):
    """暂停态或兜底态下若监听端口/订阅出口/stop_mode 变化，持 lock 安全重建兜底监听。"""
    if not changed:
        return False
    with lock:
        if shutdown_done or state.get("proxy_starting") or state.get("proxy_stopping"):
            return False
        if proc["p"] and proc["p"].poll() is None:
            return False
        if not (_passthrough.get("servers") or state.get("stop_requested")):
            return False
        _stop_passthrough()
        _start_fallback(reason)
        return True


@app.post("/api/config")
def api_set_config():
    warnings = []
    try:
        incoming = request.get_json(force=True)
        if not isinstance(incoming, dict):
            return jsonify({"ok": False, "error": "配置必须是 JSON 对象"}), 400
        _preflight_connection_controls(incoming.get("upstreams"))
        # 保存前的监听端口集合：必须在控制能力预检之后，读盘可能触发迁移写回。
        try:
            ports_before = set(_expected_listen_ports())
        except Exception as e:
            _emit_log(f"[panel] 读取当前监听端口失败: {_safe_public_text(e, 240)}")
            ports_before = set()
        # 保存前的 explicit 模式 --allow-hosts 参数：与端口一样是启动期派生参数，
        # 域名/禁用域名变化后不重启就永远不生效（transparent 热重载只更新路由变量，
        # mitmproxy 的 MITM 范围仍按旧白名单走，新域名流量静默不脱敏）。
        try:
            cfg_before = load_config()
            allow_before = _build_allow_hosts(enabled_domains(cfg_before))
            sub_sig_before = _subscription_restart_signature(cfg_before)
            stop_mode_before = str(cfg_before.get("stop_mode") or "passthrough")
        except Exception:
            allow_before = None
            sub_sig_before = None
            stop_mode_before = None
        # 整个「读当前配置 → 合并字段 → 校验写盘 → 同步内存」必须在 cfg_lock 临界区内原子完成！
        # 避免并发请求各自拿到旧快照后互相覆盖（实测两个并发 POST 各改一字段会丢掉一个更新）。
        with cfg_lock:
            allow_shrink = bool(incoming.pop("_allow_shrink", False) or incoming.pop("allow_shrink", False))
            before_locked = _load_config_locked()
            before_sub = normalize_subscription_proxy_config(
                (before_locked or {}).get("subscription_proxy") if isinstance(before_locked, dict) else None
            )
            merged = before_locked
            if isinstance(merged, dict):
                for k, v in incoming.items():
                    merged[k] = v
                incoming = merged
            after_sub = normalize_subscription_proxy_config(
                (incoming or {}).get("subscription_proxy") if isinstance(incoming, dict) else None
            )
            if _enabling_requires_risk_ack(before_sub, after_sub):
                return jsonify({"ok": False, "error": "risk_ack_required"}), 400
            cfg = save_config(incoming, warnings, allow_shrink=allow_shrink)
            # 接管预检放在 save 之后、且用**规整后的** cfg：那时 target 已补过 scheme、
            # takeover 已是真 bool、capture_mode 是合并后的最终值——判据才对得上引擎
            # 真正会读到的东西（用 incoming 判会把「没提交的字段」当成默认值）。
            warnings.extend(_takeover_preflight_advice(cfg))
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 400
    _emit_log("[panel] 配置已保存（词表/规则/域名等热重载即时生效）")
    for w in warnings:
        _emit_log(f"[panel] 配置调整：{w}")
    # upstream 端口集合变了必须重启：端口是 mitmdump 启动参数 `--mode regular@<port>`
    # 固定下来的，transparent.py 的热重载只更新路由变量，**新端口不会凭空开始监听**。
    # 不自动重启的话，用户新增一个 upstream 后那个端口根本连不上，却看不出原因
    # （面板显示「运行中」、配置也确实保存了）。改动其他配置不触发重启。
    restarted = False
    try:
        ports_after = set(_expected_listen_ports(cfg))
        sub_sig_after = _subscription_restart_signature(cfg)
        stop_mode_after = str(cfg.get("stop_mode") or "passthrough")
        ports_or_sub_changed = (
            ports_after != ports_before
        )
        running = bool(proc["p"] and proc["p"].poll() is None)
        if running and ports_or_sub_changed:
            _emit_log(f"[panel] 监听端口或订阅出口签名变化 {sorted(ports_before)} -> {sorted(ports_after)}，"
                      f"合并短时间内的多次变更后重启代理")
            # 合并重启（2026-11-02）：配置保存是逐项的，每改一个 upstream 都改变
            # 端口集合，于是「3→2→1 个客户端」会触发三次完整 stop→start。实测
            # （2026-11-01 真机 engine.log）升级后连续重启 4 次，中间还撞上
            # 「0 个 upstream」的非法中间态 → 启动失败 → 6 份崩溃转储，用户感知
            # 就是「升级完代理一直在重连」。这里只登记，由 debounce 计时器合并执行。
            restarted = bool(_schedule_restart_for_ports("监听端口或订阅配置变化"))
        if not running:
            _refresh_fallback_if_paused(
                "订阅配置更新",
                ports_or_sub_changed or (stop_mode_before is not None and stop_mode_after != stop_mode_before),
            )
        if not restarted:
            restarted = _maybe_restart_for_allow_hosts(cfg, allow_before)
    except Exception as e:
        _emit_log(f"[panel] 端口变化检测失败: {_safe_public_text(e, 240)}")
    _schedule_subscription_sync(cfg)
    # warnings 回传前端提示，避免用户输入被静默丢弃/改写却毫无解释
    return jsonify({"ok": True, "config": cfg, "warnings": warnings,
                    "proxy_restarted": restarted})


@app.post("/api/config/builtin_rules")
def api_set_builtin_rules():
    """Apply only the specified rule changes, without replacing a stale rule table."""
    changes = request.get_json(silent=True)
    if not isinstance(changes, dict) or not changes:
        return jsonify({"ok": False, "error": "规则更新必须是非空 JSON 对象"}), 400
    if any(rule not in DEFAULT_BUILTIN_RULES or type(enabled) is not bool
           for rule, enabled in changes.items()):
        return jsonify({"ok": False, "error": "规则名称必须有效，开关值必须是布尔值"}), 400
    warnings = []
    try:
        with cfg_lock:
            cfg = _load_config_locked()
            cfg["builtin_rules"].update(changes)
            cfg = save_config(cfg, warnings)
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 400
    _emit_log("[panel] 内置规则已更新")
    return jsonify({"ok": True, "config": cfg, "warnings": warnings, "proxy_restarted": False})


# ---- 配置增量端点（POST /api/config/patch）----------------------------------
# 背景：POST /api/config 的合并只发生在**顶层**（`merged[k] = v`），因此凡是
# 「值本身是容器」的字段（audit / egress_proxy / sensitive / upstreams /
# target_domains …），前端只能提交整份快照。快照一旦过期（多标签页、另一个
# 客户端、后端自身写入），并发修改就会被整对象覆盖且毫无提示。
# 本端点让前端下发「路径 + 操作」的增量，服务端在 cfg_lock 内完成局部修改，
# 消除覆盖窗口；同时它也是唯一能表达「删掉这一项」而无需回传整表的通道。
_CONFIG_PATCH_OPS = frozenset({
    "set",          # 覆盖指定路径的值（path 为空 = 覆盖整个键）
    "merge",        # 目标为对象：批量更新其中的键
    "map_del",      # 目标为对象：删除 value 列出的键
    "list_add",     # 目标为数组：追加 value 中尚不存在的标量项
    "list_remove",  # 目标为数组：移除 value 中存在的标量项
    "list_upsert",  # 目标为对象数组：按 name 就地更新或追加（支持 match 指定旧名）
    "list_del",     # 目标为对象数组：按 name 移除
})


def _config_patch_node(cfg, key, path, create_leaf=False):
    """在 cfg[key] 内按 path 下钻，返回该路径指向的节点。

    path 为空表示 cfg[key] 本身；中间节点必须是已存在的对象，否则视为非法路径
    （避免把拼写错误变成静默新建的键）。create_leaf=True 时允许末段缺失并就地
    建为空数组 —— 这是 list_add 需要的语义（往一个尚不存在的分类里加词）。
    """
    if key not in cfg:
        raise ValueError(f"未知配置项：{key}")
    node = cfg[key]
    for i, seg in enumerate(path):
        if not isinstance(seg, str) or not seg:
            raise ValueError("配置路径段必须是非空字符串")
        if not isinstance(node, dict):
            raise ValueError(f"配置路径 {path[:i]} 不是对象，无法继续下钻")
        if seg not in node:
            if create_leaf and i == len(path) - 1:
                node[seg] = []
            else:
                raise ValueError(f"配置路径 {path[:i + 1]} 不存在")
        node = node[seg]
    return node


def _apply_config_patch(cfg, key, op, path, value, match=None):
    """把一条增量操作应用到 cfg 上（就地修改），返回修改后的 cfg。"""
    if op not in _CONFIG_PATCH_OPS:
        raise ValueError(f"不支持的配置操作：{op}")
    if not isinstance(key, str) or not key:
        raise ValueError("key 必须是非空字符串")
    if key not in cfg:
        raise ValueError(f"未知配置项：{key}")
    if not isinstance(path, list):
        raise ValueError("path 必须是数组")
    # 先把整条路径校验一遍：set 只用得到 path[:-1] 下钻，若在这里漏检末段，
    # 非字符串段会被当成对象键写进去（json 再序列化成 "1" 这种垃圾键）。
    if any(not isinstance(seg, str) or not seg for seg in path):
        raise ValueError("配置路径段必须是非空字符串")
    if op == "set":
        if not path:
            cfg[key] = value
            return cfg
        # path 非空时允许创建末段（用于「新建一个敏感词分类」这类场景）；
        # 中间段仍必须已存在，拼错中间层会直接报错而不是静默建出一串空对象。
        parent = _config_patch_node(cfg, key, path[:-1])
        if not isinstance(parent, dict):
            raise ValueError(f"配置路径 {path[:-1]} 不是对象，无法赋值")
        parent[path[-1]] = value
        return cfg

    node = _config_patch_node(cfg, key, path, create_leaf=(op == "list_add"))
    if op == "merge":
        if not isinstance(node, dict) or not isinstance(value, dict):
            raise ValueError("merge 要求目标与取值都是对象")
        node.update(value)
    elif op == "map_del":
        if not isinstance(node, dict) or not isinstance(value, list):
            raise ValueError("map_del 要求目标是对象、取值是数组")
        if any(not isinstance(k, str) for k in value):
            raise ValueError("map_del 的取值必须是字符串数组")
        for k in value:
            node.pop(k, None)
    elif op in ("list_add", "list_remove"):
        if not isinstance(node, list) or not isinstance(value, list):
            raise ValueError(f"{op} 要求目标与取值都是数组")
        if any(not isinstance(item, str) for item in value):
            raise ValueError(f"{op} 的取值必须是字符串数组")
        if op == "list_add":
            for item in value:
                if item not in node:
                    node.append(item)
        else:
            node[:] = [x for x in node if x not in value]
    elif op == "list_upsert":
        if not isinstance(node, list) or not isinstance(value, dict):
            raise ValueError("list_upsert 要求目标是对象数组、取值是对象")
        if match is not None and not isinstance(match, str):
            raise ValueError("match 必须是字符串")
        val_name = value.get("name")
        target_name = match if match is not None else val_name
        if not isinstance(target_name, str) or not target_name.strip():
            raise ValueError("list_upsert 需要非空 name 或 match 指明要更新的条目")
        target_name = target_name.strip()
        if val_name is None:
            # 带 match 但 value 没传 name 时自动继承目标名，防止成为无名对象在 normalize 时被丢弃
            value = dict(value, name=target_name)
        elif not isinstance(val_name, str) or not val_name.strip():
            raise ValueError("list_upsert 的条目必须包含非空字符串 name")
        else:
            value = dict(value, name=val_name.strip())

        if key == "upstreams" and not path:
            u_name = value["name"]
            if not re.fullmatch(r"[A-Za-z0-9_\-\u4e00-\u9fff ]{1,40}", u_name):
                raise ValueError(f"客户端名称「{u_name[:20]}」不合法（只能中英文、数字、空格、_ 和 -，长度 1-40）")
        for i, item in enumerate(node):
            if isinstance(item, dict) and item.get("name") == target_name:
                if (key == "upstreams" and not path and
                        "connection_policy" in value and value["connection_policy"] is None and
                        set(value) <= {"name", "connection_policy"}):
                    # A policy-only reset must not require a stale upstream snapshot
                    # or drop its address/headers/port when only null was supplied.
                    value = dict(item, **value)
                # Older forms replace the whole upstream. Preserve this new field on
                # omission, including rename; explicit null intentionally resets it.
                if key == "upstreams" and not path and "connection_policy" not in value and "connection_policy" in item:
                    value = dict(value, connection_policy=item["connection_policy"])
                # takeover 同理：陈旧表单/其它客户端整份覆盖时，不能顺手把 C1 关掉——
                # 那会让「已经开着接管的上游」在一次无关编辑后静默退回 mitmproxy 直连。
                if key == "upstreams" and not path and "takeover" not in value and "takeover" in item:
                    value = dict(value, takeover=item["takeover"])
                if key == "upstreams" and not path:
                    if not str(value.get("target") or "").strip():
                        raise ValueError("客户端真实上游地址（target）不能为空")
                node[i] = value
                break
        else:
            if key == "upstreams" and not path:
                if not str(value.get("target") or "").strip():
                    raise ValueError("客户端真实上游地址（target）不能为空")
            node.append(value)
    else:  # list_del
        if not isinstance(node, list) or not isinstance(value, str) or not value:
            raise ValueError("list_del 要求目标是对象数组、取值是条目名")
        node[:] = [x for x in node if not (isinstance(x, dict) and x.get("name") == value)]
    return cfg


def _apply_config_side_effects(
    cfg,
    ports_before,
    sub_sig_before,
    stop_mode_before,
    allow_before,
    pause_reason="订阅配置更新",
):
    """在释放 cfg_lock 后按端口/订阅签名/allow_hosts 变更决定去抖重启或刷新兜底。"""
    restarted = False
    try:
        ports_after = set(_expected_listen_ports(cfg))
        sub_sig_after = _subscription_restart_signature(cfg)
        stop_mode_after = str(cfg.get("stop_mode") or "passthrough")
        ports_or_sub_changed = (
            ports_after != ports_before
        )
        running = bool(proc["p"] and proc["p"].poll() is None)
        if running and ports_or_sub_changed:
            _emit_log(
                f"[panel] 监听端口或订阅出口签名变化 {sorted(ports_before)} -> {sorted(ports_after)}，"
                f"合并短时间内的多次变更后重启代理"
            )
            # 合并重启（2026-11-02）：配置保存是逐项的，这里只登记，由 debounce 计时器合并执行。
            restarted = bool(_schedule_restart_for_ports("监听端口或订阅配置变化"))
        if not running:
            _refresh_fallback_if_paused(
                pause_reason,
                ports_or_sub_changed or (stop_mode_before is not None and stop_mode_after != stop_mode_before),
            )
        if not restarted:
            restarted = _maybe_restart_for_allow_hosts(cfg, allow_before)
    except Exception as e:
        _emit_log(f"[panel] 端口变化检测失败: {_safe_public_text(e, 240)}")
    _schedule_subscription_sync(cfg)
    return restarted


@app.post("/api/config/patch")
def api_patch_config():
    """按「路径 + 操作」增量修改单个配置项，避免整对象覆盖并发写入。

    请求体：{"key": "audit", "op": "set", "path": ["signals", "INJECTION"], "value": true}
    响应体与 POST /api/config 完全一致，便于前端复用同一套保存/提示逻辑。
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"ok": False, "error": "请求体必须是 JSON 对象"}), 400
    key = body.get("key")
    op = body.get("op")
    if not isinstance(key, str) or not key:
        return jsonify({"ok": False, "error": "key 必须是非空字符串"}), 400
    if not isinstance(op, str):
        return jsonify({"ok": False, "error": "op 必须是字符串"}), 400
    if "value" not in body:
        return jsonify({"ok": False, "error": "缺少 value"}), 400
    path = body.get("path", [])
    warnings = []
    allow_before = None
    sub_sig_before = None
    stop_mode_before = None
    try:
        if key == "upstreams" and not path:
            proposed = [body["value"]] if op == "list_upsert" else body["value"]
            _preflight_connection_controls(proposed)
        try:
            ports_before = set(_expected_listen_ports())
        except Exception as e:
            _emit_log(f"[panel] 读取当前监听端口失败: {_safe_public_text(e, 240)}")
            ports_before = set()
        with cfg_lock:
            cfg = _load_config_locked()
            before_sub = normalize_subscription_proxy_config(cfg.get("subscription_proxy"))
            allow_before = _allow_hosts_of(cfg)
            sub_sig_before = _subscription_restart_signature(cfg)
            stop_mode_before = str(cfg.get("stop_mode") or "passthrough")
            cfg = _apply_config_patch(cfg, key, op, path, body["value"], body.get("match"))
            after_sub = normalize_subscription_proxy_config(cfg.get("subscription_proxy"))
            if _enabling_requires_risk_ack(before_sub, after_sub):
                return jsonify({"ok": False, "error": "risk_ack_required"}), 400
            cfg = save_config(cfg, warnings)
            warnings.extend(_takeover_preflight_advice(cfg))
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 400
    _emit_log(f"[panel] 配置增量已保存（{key} / {op}）")
    for w in warnings:
        _emit_log(f"[panel] 配置调整：{w}")
    restarted = _apply_config_side_effects(
        cfg, ports_before, sub_sig_before, stop_mode_before, allow_before, pause_reason="订阅配置更新"
    )
    return jsonify({"ok": True, "config": cfg, "warnings": warnings,
                    "proxy_restarted": restarted})


@app.get("/api/config/backups")
def api_config_backups():
    """列出可用配置备份（config.json.bak-*），带结构摘要供用户判断该回滚到哪份。

    此前备份只躺在数据目录里，用户在 UI 上看不到、也不知道存在——2026-08-14
    配置被覆盖时，用户第一反应是「代理坏了」，实际数据一直在备份里躺着。
    """
    items = []
    try:
        for p in sorted(CONFIG_PATH.parent.glob("config.json.bak-*"), reverse=True):
            # 列表与回滚必须用同一套文件名规则：回滚端只认 bak-<8位>-<6位>，
            # 若这里放宽 glob，历史遗留的 bak-tool-enum-* 会被列出来却点不动
            # （回滚返回「备份文件名非法」），用户以为功能坏了。
            if not _BACKUP_NAME_RX.fullmatch(p.name):
                continue
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                continue  # 损坏的备份不展示，回滚过去只会二次事故
            shape = _config_shape(data) or {}
            items.append({
                "file": p.name,
                "mtime": p.stat().st_mtime,
                "size": p.stat().st_size,
                "upstreams": shape.get("upstreams", 0),
                "cats": shape.get("cats", 0),
                "words": shape.get("words", 0),
                "domains": shape.get("domains", 0),
            })
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500
    current = _config_shape(_read_config_raw()) or {}
    return jsonify({"ok": True, "backups": items, "current": current})


@app.post("/api/config/restore")
def api_config_restore():
    """从指定备份回滚配置。

    安全：只接受 config.json.bak-<时间戳> 形态的纯文件名，且必须位于数据目录内，
    杜绝 ../ 路径穿越读到任意文件。回滚本身也走 save_config（会先备份当前配置），
    所以「回滚错了」还能再滚回来。
    """
    body = request.get_json(silent=True) or {}
    name = str(body.get("file") or "")
    if not _BACKUP_NAME_RX.fullmatch(name):
        return jsonify({"ok": False, "error": "备份文件名非法"}), 400
    src = CONFIG_PATH.parent / name
    if not src.exists() or src.resolve().parent != CONFIG_PATH.parent.resolve():
        return jsonify({"ok": False, "error": "备份不存在"}), 404
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except Exception as e:
        return jsonify({"ok": False, "error": f"备份内容损坏: {_safe_public_text(e, 240)}"}), 400
    warnings = []
    # D7 第 5 入口：回滚到旧备份时绝不静默恢复 5803 启用态。
    # 仅在备份原本确有启用态（顶层或任一 profile）时才剥离并告警；
    # 恢复本就全停用的普通备份不应产生多余 warning。
    if isinstance(data, dict):
        raw_sub = data.get("subscription_proxy")
        sub_norm = normalize_subscription_proxy_config(raw_sub)
        raw_profiles = raw_sub.get("profiles") if isinstance(raw_sub, dict) and isinstance(raw_sub.get("profiles"), dict) else {}
        raw_had_enabled = bool(
            isinstance(raw_sub, dict) and (
                is_true(raw_sub.get("enabled"))
                or any(
                    isinstance(raw_profiles.get(pid), dict) and is_true(raw_profiles[pid].get("enabled"))
                    for pid in DEFAULT_SUBSCRIPTION_PROFILES
                )
            )
        )
        norm_had_enabled = bool(
            sub_norm.get("enabled")
            or any(bool(((sub_norm.get("profiles") or {}).get(pid) or {}).get("enabled"))
                   for pid in DEFAULT_SUBSCRIPTION_PROFILES)
        )
        if raw_had_enabled or norm_had_enabled:
            sub_mut = raw_sub if isinstance(raw_sub, dict) else {}
            data["subscription_proxy"] = sub_mut
            sub_mut["enabled"] = False
            profs_mut = sub_mut.get("profiles")
            if not isinstance(profs_mut, dict):
                profs_mut = {}
                sub_mut["profiles"] = profs_mut
            for pid in DEFAULT_SUBSCRIPTION_PROFILES:
                entry = profs_mut.get(pid)
                if not isinstance(entry, dict):
                    entry = {}
                    profs_mut[pid] = entry
                entry["enabled"] = False
            warnings.append("已停用 CLI 代理接入，请在页面重新确认风险后启用")
    try:
        ports_before = set(_expected_listen_ports())
    except Exception:
        ports_before = set()
    cfg_before_restore = load_config()
    allow_before = _allow_hosts_of(cfg_before_restore)
    sub_sig_before = _subscription_restart_signature(cfg_before_restore)
    stop_mode_before = str(cfg_before_restore.get("stop_mode") or "passthrough")
    try:
        # 回滚是显式的整份替换，必须绕过批量缩减护栏——否则「从 9 个回滚到 3 个」
        # 会被护栏挡下，用户永远滚不回去。备份机制本身是这里的安全网。
        cfg = save_config(data, warnings, allow_shrink=True)
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500
    _emit_log(f"[panel] 已从备份回滚配置: {name}")
    restarted = False
    try:
        ports_after = set(_expected_listen_ports(cfg))
        sub_sig_after = _subscription_restart_signature(cfg)
        stop_mode_after = str(cfg.get("stop_mode") or "passthrough")
        ports_or_sub_changed = ports_after != ports_before
        running = bool(proc["p"] and proc["p"].poll() is None)
        if running and ports_or_sub_changed:
            restarted = bool(_restart_proxy_locked("配置回滚"))
        if not running:
            _refresh_fallback_if_paused(
                "配置回滚",
                ports_or_sub_changed or (stop_mode_after != stop_mode_before),
            )
        if not restarted:
            restarted = _maybe_restart_for_allow_hosts(cfg, allow_before)
    except Exception as e:
        _emit_log(f"[panel] 回滚后端口检测失败: {e}")
    _schedule_subscription_sync(cfg)
    return jsonify({"ok": True, "config": cfg, "warnings": warnings,
                    "proxy_restarted": restarted, "restored_from": name})


@app.post("/api/config/disable_origin_check")
def api_disable_origin_check():
    """管理员自救接口：在提供有效 Token 的前提下，一键关闭 Origin 校验。"""
    try:
        with cfg_lock:
            cfg = load_config()
            cfg["origin_check"] = False
            saved = save_config(cfg)
        _emit_log("[panel] 管理员通过自救接口关闭了 Origin 校验")
        return jsonify({"ok": True, "message": "Origin 校验已成功关闭", "config": saved})
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.get("/api/status")
def api_status():
    p = proc["p"]
    running = bool(p and p.poll() is None)
    # 注意：不要在这里写 state["proxy_running"]。
    # watchdog 以它为循环条件，api_status 每 2.5s 轮询一次，若代理瞬间退出
    # 会被轮询置 False 导致 watchdog 提前退出、不再自动拉起（曾停摆 45 分钟）。
    cfg = load_config()
    # 未运行时以配置为准：高级设置里切换捕获模式后顶栏应立刻反映，不必等下次启停
    capture_mode = (state.get("capture_mode") if running else None) or cfg.get("capture_mode", "reverse")
    # 端口监听一次 netstat 快照，绝不逐端口 _port_listen（0.3s×9≈3s，
    # 且每 2.5s 的裸 TCP 探测会刷爆 mitmdump 日志、掩盖崩溃现场）
    wanted_ports = {
        int(u.get("port") or 0) for u in (cfg.get("upstreams") or [])
        if 0 < int(u.get("port") or 0) <= 65535
    }
    wanted_ports.add(PROXY_PORT)
    wanted_ports.add(_subscription_port(cfg))
    live_ports = set(_listening_port_pids(wanted_ports))
    sub_runtime = _subscription.copy()
    sub_process = sub_runtime.get("p")
    sub_running = bool(sub_process and sub_process.poll() is None)
    sub_listening = sub_running and sub_runtime.get("port") in live_ports
    sub_egress_cur = sub_runtime.get("runtime_egress", "") if sub_running else ""
    upstream_ports = []
    status_upstreams = []
    for u in cfg.get("upstreams") or []:
        port = int(u.get("port") or 0)
        status_u = {
            "name": u.get("name"),
            "port": port,
            "target": _safe_target(u.get("target")),
            "base_path": u.get("base_path") or "",
            "paths": [str(p).split("?", 1)[0].split("#", 1)[0] for p in (u.get("paths") or [])],
            "use_proxy": bool(u.get("use_proxy")),
            "takeover": bool(u.get("takeover")),
        }
        status_upstreams.append(status_u)
        upstream_ports.append({
            "name": u.get("name"),
            "port": port,
            "listening": bool(running and port in live_ports),
            "url": f"http://127.0.0.1:{port}" if port else "",
            "target": _safe_target(u.get("target")),
        })
    return jsonify({
        "version": __version__,
        # 环境变量 token 被拒绝（太短/非 ASCII）：前端据此弹一次性横幅提醒
        # Docker 用户「设置的 MASKIT_PANEL_TOKEN 没生效」，否则只能翻容器日志
        "panel_token_env_rejected": PANEL_TOKEN_ENV_REJECTED,
        "panel_pid": os.getpid(),
        "proxy_running": running,
        "proxy_starting": bool(state.get("proxy_starting")),
        "proxy_stopping": bool(state.get("proxy_stopping")),
        "proxy_pid": state.get("proxy_pid") if running else None,
        "passthrough": bool(state.get("passthrough")),
        # 当前兜底形态："" / "passthrough"（明文直连）/ "error"（503 占位监听）。
        # 与 stop_mode（用户配置的意图）区分：这个是**此刻实际生效**的状态。
        "fallback_mode": str(state.get("fallback_mode") or ""),
        "upstream": _safe_target(state.get("upstream", "")),
        "capture_mode": capture_mode,
        "proxy_port": PROXY_PORT,
        "proxy_url": f"http://127.0.0.1:{PROXY_PORT}",
        # 局域网访问：config.lan_access 是用户意图，panel_host 是**本进程实际绑定**。
        # 两者不一致（开关打开但仍绑回环）＝改了还没重启，前端据此提示重启。
        "lan_access": bool(cfg.get("lan_access", False)),
        "panel_host": PANEL_HOST,
        "lan_urls": [f"http://{ip}:{PANEL_PORT}" for ip in _lan_ipv4_addresses()] if REMOTE_MODE else [],
        "upstreams": status_upstreams,
        "upstream_ports": upstream_ports,
        "admin": is_admin(),
        "ca_cert_exists": CA_CERT.exists(),
        "uptime": int(time.time() - state["started_at"]) if running else 0,
        # 自动恢复提示：watchdog 自动重启成功时间戳 / 失败原因（前端横幅用）
        "auto_recovered_at": state.get("auto_recovered_at"),
        "auto_recover_fail": state.get("auto_recover_fail") or "",
        "data_root": str(DATA_ROOT),
        # 事件库大小（MiB）：高级设置/仪表盘展示存储占用，7 天保留提示
        "db_size_mib": round(_db_size_mib(), 1),
        "bundle_root": str(_BUNDLE_ROOT),
        "autostart": bool(cfg.get("autostart", False)),
        "filter_enabled": bool(cfg.get("filter_enabled", True)),
        # 浏览器扩展令牌失配正在持续发生（近 90s 有扩展源 403 拒绝）→ 首屏提示，避免静默直通
        "ext_token_reject_active": bool(_ext_token_reject_summary()["active"]),
        "fail_closed": bool(cfg.get("fail_closed", True)),
        "response_scan": bool(cfg.get("response_scan", True)),
        "record_plaintext_words": bool(cfg.get("record_plaintext_words", True)),
        "stream_response": bool(cfg.get("stream_response", True)),
        "stream_exclude_hosts": cfg.get("stream_exclude_hosts") or [],
        "stop_mode": str(cfg.get("stop_mode") or "passthrough"),
        # 出口代理配置 + 实际会走代理的客户端数（UI 用来提示「配了但没人用」）
        "egress_proxy": {
            "enabled": bool((cfg.get("egress_proxy") or {}).get("enabled")),
            "url": _safe_target((cfg.get("egress_proxy") or {}).get("url")),
        },
        "model_prices": cfg.get("model_prices") or {},
        "price_sync_enabled": bool(cfg.get("price_sync_enabled", False)),
        "price_sync_url": _safe_target(cfg.get("price_sync_url")),
        "price_sync_interval_days": max(1, min(90, int(cfg.get("price_sync_interval_days", 7) or 7))),
        # 更新检查源（留空 = 内置源）：前端设置页回显用。走 _safe_target 剥掉
        # userinfo/query，避免用户把带凭据的镜像地址存进来后被状态接口回显出去。
        "update_include_beta": bool(cfg.get("update_include_beta", False)),
        "update_check_url": _safe_target(cfg.get("update_check_url")),
        "egress_proxy_users": [u.get("name") for u in (cfg.get("upstreams") or [])
                               if u.get("use_proxy")],
        "debug": bool(cfg.get("debug", False)),
        "start_minimized": bool(cfg.get("start_minimized", False)),
        "auto_start_proxy": bool(cfg.get("auto_start_proxy", True)),
        "audit": cfg.get("audit", {}),
        # NER 开关 + 可用性：开启但模型/依赖缺失时必须让前端能提示，否则表现为"开了没效果"
        "ner": _ner_status_payload(cfg),
        "words": _word_table_payload(cfg),
        "needs_ca": capture_mode != "reverse",
        # 首次运行向导：upstreams 恒被回填默认值，用不上它判断，改用显式标记
        "wizard_recommended": not bool(cfg.get("wizard_done")),
        # UI 新手引导 / 新功能已读状态：跨桌面端、浏览器 WebUI 与 Docker 持久同步
        "ui_hints": _load_ui_hints(),
        "subscription_enabled": _subscription_enabled(cfg),
        "subscription_port": _subscription_port(cfg),
        "subscription_port_listening": sub_listening,
        "subscription_running": sub_running,
        "subscription_last_error": sub_runtime["last_error"],
        "subscription_egress": _safe_target(sub_egress_cur),
        "subscription_egress_degraded": bool(sub_runtime.get("egress_degraded")),
        "last_error": state.get("last_error", ""),
    })


@app.get("/api/autostart")
def api_autostart_get():
    return jsonify({"enabled": autostart_enabled()})


@app.post("/api/autostart")
def api_autostart_set():
    data = request.get_json(force=True) or {}
    enable = bool(data.get("enabled"))
    ok = set_autostart(enable)
    return jsonify({"ok": ok, "enabled": autostart_enabled()})


@app.post("/api/auto_recover/dismiss")
def api_auto_recover_dismiss():
    """关闭自动恢复横幅（成功提示/失败告警），仅清内存状态，不影响 watchdog。"""
    state["auto_recover_fail"] = ""
    state["auto_recovered_at"] = None
    return jsonify({"ok": True})


# ========== 2.0 审计 API ==========
def _extract_chat_text(raw_bytes):
    """从 chat completions JSON 响应提取模型回显文本（transparent 还原后）。"""
    try:
        data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except Exception:
        return ""
    # OpenAI chat
    for c in data.get("choices", []):
        msg = c.get("message", {})
        if isinstance(msg.get("content"), str):
            return msg["content"]
        if isinstance(msg.get("content"), list):
            for p in msg["content"]:
                if isinstance(p, dict) and isinstance(p.get("text"), str):
                    return p["text"]
        if isinstance(c.get("text"), str):
            return c["text"]
    # Anthropic
    if isinstance(data.get("content"), list):
        for b in data["content"]:
            if isinstance(b, dict) and isinstance(b.get("text"), str):
                return b["text"]
    if isinstance(data.get("output_text"), str):
        return data["output_text"]
    # OpenAI Responses API 非流式：data.output[].content[].text
    if isinstance(data.get("output"), list):
        for item in data["output"]:
            if isinstance(item, dict) and isinstance(item.get("content"), list):
                for blk in item["content"]:
                    if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                        return blk["text"]
    return ""


def _arg_int(name, default, lo=0, hi=100000):
    """健壮解析整数 query 参数：非法值退回默认，不让请求 500。"""
    try:
        val = int(request.args.get(name, default))
    except Exception:
        val = default
    return max(lo, min(hi, val))


@app.get("/api/audit/events")
def api_audit_events():
    since = _arg_int("since", 0, 0, 2**63 - 1)
    limit = _arg_int("limit", 500, 1, 5000)
    floor = request.args.get("floor") or None
    signal = request.args.get("signal") or None
    evs = fetch_audit_events(since=since, limit=limit, severity_floor=floor, signal_filter=signal)
    return jsonify({"events": evs, "count": len(evs)})


@app.post("/api/audit/clear")
def api_audit_clear():
    return jsonify(clear_audit_events())


# 主动审计扫描任务状态（同步跑最坏近 9 分钟，必须异步化，否则界面直接假死）
audit_job = {
    "running": False,
    "started_at": 0,
    "done": 0,
    "total": 0,
    "phase": "",
    "cancel": False,
    "result": None,
    "error": "",
    # W1-4：本次扫描是否临时改动过 audit.active_probes；非 None = 结束后要恢复的值。
    # 必须进 _audit_scan_worker 的 finally 消费（异常/取消路径同样要恢复）。
    "restore_active_probes": None,
}
# 审计启动互斥锁（审计 AUDIT-002）：并发请求同时过 running 检查会启动两轮付费探针
_audit_start_lock = threading.Lock()

# ========== 模型价格同步（在线目录 → 本地缓存） ==========
# 价格不写死：默认从官网转接端点同步（国内可达，官网服务器转发 OpenRouter 全量目录），
# 失败自动回退 OpenRouter 直连 → 本地缓存 → 内置兜底表。
# 启动时后台同步一次 + 每 7 天自动刷新；新模型出现在目录里即自动收录，用户零操作。
# 转接端点响应格式与 OpenRouter /api/v1/models 相同（{data: [{id, pricing}]}）。
PRICE_CACHE_PATH = DATA_ROOT / "model_prices_cache.json"
DEFAULT_PRICE_SYNC_URL = "https://mask.ciyuanroute.com/api/model-prices"
_price_cache = None          # 内存缓存 {prices, synced_at, source}
_price_sync_lock = threading.Lock()
_price_sync_state = {"syncing": False, "last_error": "", "last_sync": 0, "model_count": 0}


def _load_price_cache_memory():
    """读价格缓存（内存优先，冷启动从文件加载一次）。"""
    global _price_cache
    if _price_cache is None:
        from shield_defaults import load_price_cache
        _price_cache = load_price_cache(PRICE_CACHE_PATH)
    return _price_cache


def _sync_prices_now(background=True, force=False):
    """同步在线价格目录到本地缓存。

    background=True 时后台线程执行（不阻塞调用方）；False 前台执行（手动同步）。
    force=True 时跳过开关校验（手动触发视同用户明确授权本次出站请求）。
    成功更新 _price_cache + _price_sync_state；失败只记 last_error，不清缓存。

    这里**不写配置**。原先手动同步成功后会把整份 `cfg`（同步开始时读的陈旧快照）
    写回磁盘，两个问题：
      1. 出站请求可能耗时 20-40 秒，窗口内用户在设置页的任何改动都会被整份覆盖；
      2. 它还会静默把 `price_sync_enabled` 置为 true，等于替用户打开「周期性出站」，
         而这个开关在设置页本来就有独立控件（且未登记在 SECURITY.md 出站清单）。
    手动同步就是一次同步，是否开启周期同步由用户自己拨那个开关。
    """
    def _do():
        with _price_sync_lock:
            if _price_sync_state["syncing"]:
                return
            _price_sync_state["syncing"] = True
        try:
            cfg = load_config()
            if not force and not cfg.get("price_sync_enabled", False):
                _price_sync_state["last_error"] = "价格同步已关闭（设置）"
                return
            from shield_defaults import fetch_openrouter_prices, save_price_cache
            # 多源回退：用户官网（国内可达）→ OpenRouter（海外，直连可能不通）
            # 逐个尝试，第一个成功即停；全部失败记最后一个错误，不清本地缓存。
            custom_url = str(cfg.get("price_sync_url") or "").strip()
            sources = ([custom_url] if custom_url else []) + [OPENROUTER_MODELS_URL]
            prices = None
            last_err = ""
            for url in sources:
                try:
                    prices = fetch_openrouter_prices(url)
                    if prices:
                        save_price_cache(PRICE_CACHE_PATH, prices, url)
                        global _price_cache
                        _price_cache = {"prices": prices, "synced_at": time.time(), "source": url}
                        _price_sync_state.update({
                            "last_error": "", "last_sync": time.time(), "model_count": len(prices),
                        })
                        break
                except Exception as e:
                    last_err = f"{_safe_target(url)}: {_safe_public_text(e, 120)}"
            if prices is None:
                _price_sync_state["last_error"] = last_err
        except Exception as e:
            _price_sync_state["last_error"] = _safe_public_text(e, 200)
        finally:
            _price_sync_state["syncing"] = False

    if background:
        threading.Thread(target=_do, daemon=True).start()
    else:
        _do()


def _price_sync_loop():
    """价格定期复查循环：每 6h 调一次 _maybe_auto_sync_prices（内部自判是否过期）。

    用 Timer 自续期而不是常驻 while 循环：单次检查抛异常也不会杀死循环线程。
    """
    try:
        _maybe_auto_sync_prices()
    except Exception:
        pass
    t = threading.Timer(6 * 3600, _price_sync_loop)
    t.daemon = True
    t.start()


def _log_prune_loop():
    """日志保留策略的后台驱动（§D3.4）：每 30 分钟跑一次 prune_event_log。

    为什么要独立任务：原先 `prune_event_log()` 只在 `GET /api/logs` 里按 1 小时
    节流触发（`_last_log_prune`）——用户不打开日志页就**永不清理**，而磁盘增长
    与有没有人看页面无关。prune_event_log 自身已有保留天数/重 VACUUM 阈值与
    锁等待上限，这里只负责把它从“UI 副作用”变成“进程职责”。

    用 Timer 自续期而不是常驻 while：单次清理抛异常不会杀死循环。
    """
    try:
        prune_event_log()
    except Exception:
        pass
    t = threading.Timer(1800, _log_prune_loop)
    t.daemon = True
    t.start()


def _maybe_auto_sync_prices():
    """启动/定时触发：缓存缺失或超过配置间隔未同步 → 后台刷新。

    间隔取 config.price_sync_interval_days（默认 7 天，用户可配 1/3/7/30），
    不硬编码常量——价格目录更新节奏各家不同，用户自己定。
    """
    try:
        interval = 7
        try:
            interval = int((load_config().get("price_sync_interval_days") or 7))
            interval = max(1, min(90, interval))
        except Exception:
            interval = 7
        cache = _load_price_cache_memory()
        if cache is None:
            _sync_prices_now(background=True)
            return
        synced_at = float(cache.get("synced_at") or 0)
        if time.time() - synced_at > interval * 86400:
            _sync_prices_now(background=True)
    except Exception:
        pass


@app.get("/api/ner/backends")
def api_ner_backends():
    """列出可下载/切换的 NER 后端、安装状态与当前下载进度。"""
    try:
        import ner_engine
        return jsonify({"ok": True, "backends": ner_engine.list_backends(),
                        "active": ner_engine._ACTIVE_BACKEND,
                        "install": ner_engine.install_status()})
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.post("/api/ner/backends/install")
def api_ner_backend_install():
    """后台下载指定 NER 后端模型（202 + 轮询 /api/ner/backends 的 install 进度）。"""
    try:
        import ner_engine
        data = request.get_json(silent=True) or {}
        backend = _normalize_ner_backend(data.get("backend"))
        if backend not in ner_engine.NER_BACKENDS:
            return jsonify({"ok": False, "error": "未知 NER 后端"}), 400
        started, state = ner_engine.start_install_backend(backend)
        return jsonify({"ok": True, "started": started, "backend": backend,
                        "status": state, "install": state,
                        "backends": ner_engine.list_backends()}), 202
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 502


@app.get("/api/prices/status")
def api_prices_status():
    """价格同步状态（前端展示来源/时间/模型数）。"""
    try:
        cache = _load_price_cache_memory()
        state = dict(_price_sync_state)
        state["synced_at"] = state.pop("last_sync", 0) or (float(cache.get("synced_at") or 0) if cache else 0)
        state["model_count"] = state["model_count"] or (len(cache.get("prices") or {}) if cache else 0)
        state["source"] = (cache or {}).get("source") or ""
        state["builtin_count"] = len(MODEL_PRICES)
        return jsonify(state)
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.post("/api/prices/sync")
def api_prices_sync():
    """手动触发价格同步（前台执行，等结果返回）。"""
    try:
        _sync_prices_now(background=False, force=True)
        state = dict(_price_sync_state)
        if state.get("last_error"):
            return jsonify({"ok": False, "error": state["last_error"], "state": state}), 502
        return jsonify({"ok": True, "state": state})
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.get("/api/prices/list")
def api_prices_list():
    """价格明细（「查看模型价格」弹窗数据源）：在线同步目录 + 用户自配覆盖。

    返回 [{model, input, output, cache_read?, cache_write?}]，按模型名排序。
    cache_read = 缓存命中输入价、cache_write = 缓存写入价（部分模型才有），仅展示用。
    """
    try:
        cache = _load_price_cache_memory()
        cache_prices = (cache or {}).get("prices") or {}
        overrides = (load_config().get("model_prices") or {})
        merged = {**cache_prices, **overrides}
        models = []
        for model, price in merged.items():
            entry = {"model": str(model)}
            if isinstance(price, dict):
                try:
                    entry["input"] = round(float(price.get("input") or 0), 6)
                except (TypeError, ValueError):
                    entry["input"] = 0.0
                try:
                    entry["output"] = round(float(price.get("output") or 0), 6)
                except (TypeError, ValueError):
                    entry["output"] = 0.0
                cr = price.get("cache_read")
                if cr is not None:
                    try:
                        entry["cache_read"] = round(float(cr), 6)
                    except (TypeError, ValueError):
                        pass
                cw = price.get("cache_write")
                if cw is not None:
                    try:
                        entry["cache_write"] = round(float(cw), 6)
                    except (TypeError, ValueError):
                        pass
            models.append(entry)
        models.sort(key=lambda x: x["model"])
        return jsonify({"ok": True, "count": len(models), "models": models})
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


# ========== 版本更新检查（服务端探测，前端直连失败时的兜底） ==========
# 前端默认先让**浏览器**直连 api.github.com（该源已在 security_headers 的 CSP
# connect-src 放行），直连失败才退到这里。两条路都保留，是因为「出网能力属于谁」
# 取决于部署环境：
#   ① 国内服务器 + 用户本地有代理 → 只有浏览器能到 GitHub，走前端直连；
#   ② 内网/离线终端 + 服务器有出口 → 只有服务器能到，走这个端点。
# 原实现在 ① 也失败，根因是 CSP `connect-src 'self'` 把浏览器请求直接挡掉了——
# Firefox 抛的正是 `TypeError: NetworkError when attempting to fetch resource.`，
# 看起来像网络不通，实际请求根本没发出去。
DEFAULT_UPDATE_API_URL = "https://api.github.com/repos/xiaYuTian11/maskit/releases/latest"
# 静态 release 资产（由 scripts/generate-latest-json.py 产出）比走 API 更好：
# ① 不计入 GitHub 匿名 API 限流（60 次/小时/IP，多人共用一个服务器出口很容易打满）；
# ② 内容就是面板要的 version / notes / pub_date。
# 但它只在**已签名**的正式版 Release 上产出（见 release.yml），拿不到时回落 API。
DEFAULT_UPDATE_STATIC_URL = "https://github.com/xiaYuTian11/maskit/releases/latest/download/latest.json"
DEFAULT_UPDATE_RELEASES_URL = "https://api.github.com/repos/xiaYuTian11/maskit/releases?per_page=30"
UPDATE_CHECK_TTL = 600          # 10 分钟缓存：把多人共用出口的 API 消耗从「每次点击一次」压到 ~6 次/小时
UPDATE_CHECK_TIMEOUT = 15       # 比前端原来的 6s 宽——跨境请求 6s 太容易误判成失败
_update_check_cache = {"data": None, "at": 0.0}
_update_check_lock = threading.Lock()


def _update_version_key(version):
    match = re.fullmatch(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?", str(version or ""))
    if not match:
        return None
    pre = match.group(4)
    identifiers = tuple((0, int(v)) if v.isdigit() else (1, v) for v in pre.split(".")) if pre else ()
    if pre and any(not v or (v.isdigit() and len(v) > 1 and v.startswith("0")) for v in pre.split(".")):
        return None
    return tuple(int(match.group(i)) for i in (1, 2, 3)) + (pre is None, identifiers)


def _fetch_update_source(url, timeout=UPDATE_CHECK_TIMEOUT, include_beta=False):
    """GET 一个更新源，返回 (归一化后的 dict, 错误文本)。

    两种响应格式都接受并归一化：
      - GitHub API:  {tag_name, body, published_at}
      - latest.json: {version, notes, pub_date}
    这正是「换源不用改前端」的落点——前端只认 version/notes/pub_date 三个字段。
    """
    import json as _json
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github.v3+json, application/json",
        "User-Agent": "Maskit-UpdateCheck/1.0",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except Exception as e:
        return None, _safe_public_text(e, 120)

    try:
        payload = _json.loads(raw)
    except Exception:
        return None, "响应不是合法 JSON"
    if isinstance(payload, list) and include_beta:
        candidates = []
        for release in payload:
            if not isinstance(release, dict) or release.get("draft"):
                continue
            version = str(release.get("tag_name") or "")
            key = _update_version_key(version)
            if key is None:
                continue
            prerelease = "-" in version or bool(release.get("prerelease"))
            manifest = "beta.json" if prerelease else "latest.json"
            if not any(isinstance(asset, dict) and asset.get("name") == manifest for asset in (release.get("assets") or [])):
                continue
            candidates.append((key, {"version": version, "notes": str(release.get("body") or ""),
                "pub_date": str(release.get("published_at") or ""), "prerelease": prerelease,
                "manifest_url": f"https://github.com/xiaYuTian11/maskit/releases/download/{version}/{manifest}"}))
        return (max(candidates, key=lambda item: item[0])[1], "") if candidates else (None, "没有可安装的应用版本")
    if not isinstance(payload, dict):
        return None, "响应格式不是对象"
    version = str(payload.get("version") or payload.get("tag_name") or "").strip()
    if _update_version_key(version) is None:
        return None, "响应缺少合法版本字段"
    prerelease = "-" in version or bool(payload.get("prerelease"))
    if prerelease and not include_beta:
        return None, "稳定通道拒绝预发布版本"
    return {
        "version": version,
        "notes": str(payload.get("notes") or payload.get("body") or ""),
        "pub_date": str(payload.get("pub_date") or payload.get("published_at") or ""),
        "prerelease": prerelease,
        **({"manifest_url": payload["manifest_url"]} if payload.get("manifest_url") else {}),
    }, ""


@app.get("/api/update/check")
def api_update_check():
    """Stable by default; explicit beta opt-in has an isolated source/cache identity."""
    cfg = load_config()
    include_beta = (request.args.get("include_beta") == "1") if "include_beta" in request.args else is_true(cfg.get("update_include_beta"))
    custom = _normalize_update_check_url(cfg.get("update_check_url"))
    key = (include_beta, custom)
    now = time.time()
    with _update_check_lock:
        cached = _update_check_cache.get("data")
        if cached and _update_check_cache.get("key") == key and now - _update_check_cache["at"] < UPDATE_CHECK_TTL:
            return jsonify({"ok": True, "cached": True, **cached})
    sources = ([custom] if custom else []) + [DEFAULT_UPDATE_STATIC_URL, DEFAULT_UPDATE_API_URL]
    if include_beta:
        sources.insert(0, DEFAULT_UPDATE_RELEASES_URL)
    last_err, candidates = "", []
    deadline = time.monotonic() + UPDATE_CHECK_TIMEOUT
    for url in sources:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            last_err = "更新检查超时"
            break
        got, err = _fetch_update_source(url, timeout=min(5, remaining), include_beta=include_beta)
        if got:
            got["source"] = url
            candidates.append(got)
            break
        last_err = err
    if not candidates:
        _emit_log(f"[panel] 更新检查失败（{len(sources)} 个源均不可用）: {last_err}")
        return jsonify({"ok": False, "error": "无法连接更新服务，请检查网络或在设置中配置更新检查源", "detail": last_err}), 502
    data = max(candidates, key=lambda item: _update_version_key(item["version"]))
    with _update_check_lock:
        _update_check_cache.update({"data": data, "at": now, "key": key})
    return jsonify({"ok": True, "cached": False, **data})


@app.get("/api/audit/job")
def api_audit_job():
    """轮询扫描进度。前端据此显示进度与结果，刷新页面也能接回。"""
    return jsonify(_public_audit_job())


def _public_audit_job():
    """对外可见的 job 状态：`cancel` 是服务端标志，`restore_active_probes`
    是 W1-4 的内部恢复账目（已弹走），都不属于前端契约。"""
    return {k: v for k, v in audit_job.items()
            if k not in ("cancel", "restore_active_probes")}


@app.post("/api/audit/cancel")
def api_audit_cancel():
    if not audit_job["running"]:
        return jsonify({"ok": False, "error": "没有正在运行的扫描"})
    audit_job["cancel"] = True
    return jsonify({"ok": True})


@app.post("/api/audit/run")
def api_audit_run():
    """触发主动审计扫描（后台线程执行，立即返回；进度走 /api/audit/job）。"""
    data = request.get_json(force=True) or {}
    if not data.get("confirm"):
        return jsonify({
            "ok": False,
            "error": "需 confirm=true 二次确认（探针会发真实请求消耗 token）",
            "estimated_tokens": "~15-30k tokens（general profile 17 步探针）",
        }), 400
    # 并发防护（审计 AUDIT-002）：检查 running 与置位之间必须有锁，
    # 否则两个并发请求可能同时通过检查、启动两轮付费探针。
    with _audit_start_lock:
        if audit_job["running"]:
            return jsonify({"ok": False, "error": "已有扫描在运行", "job": _public_audit_job()}), 409
        upstream_name = str(data.get("upstream_name") or "").strip()
        model = str(data.get("model") or "claude-3-5-sonnet").strip()
        profile = str(data.get("profile") or "general").strip()
        if profile not in ("general", "web3", "full"):
            profile = "general"
        cfg = load_config()
        # 主动探针开关必须为真，否则整轮扫描是「花钱买一份假报告」：
        # 探针会真的发出请求并消耗 token，但 transparent 只在 AUDIT_ACTIVE_PROBES
        # 为真时才评估跨请求污染（D1/S7），关着的时候 D1 恒判「无异常」。
        # 与其给出一个从未执行的检查的「通过」，不如先拒绝并告诉用户怎么开。
        audit_cfg = cfg.get("audit") if isinstance(cfg.get("audit"), dict) else {}
        # 主动探针开关必须为真，否则整轮扫描是「花钱买一份假报告」：
        # 探针会真的发出请求并消耗 token，但 transparent 只在 AUDIT_ACTIVE_PROBES
        # 为真时才评估跨请求污染（D1/S7），关着的时候 D1 恒判「无异常」。
        # 与其给出一个从未执行的检查的「通过」，不如先拒绝并告诉用户怎么开。
        #
        # W1-4：关状态下 UI 不再吃 400 —— 前端确认弹窗里写明「将临时启用 +
        # 运行结束后自动恢复」，确认后带 `allow_temp_probes=true` 发起。
        # **不携带该标志的调用方（脚本/旧客户端）仍按原逻辑 400**：
        # 这是有意的兼容策略，不静默改变第三方调用者的行为。
        need_temp_enable = not audit_cfg.get("active_probes")
        if need_temp_enable and not data.get("allow_temp_probes"):
            return jsonify({
                "ok": False,
                "error": "主动探针未启用（设置 → 安全审计 → 主动探针）。"
                         "关闭状态下探针仍会发出并计费，但跨请求污染（D1）不会被评估、恒显示「无异常」，"
                         "等于拿一份假报告。请先启用再运行扫描。",
            }), 400
        target = None
        for u in cfg.get("upstreams") or []:
            if u.get("name") == upstream_name:
                target = u
                break
        if not target:
            return jsonify({"ok": False, "error": f"未找到 upstream: {_safe_public_text(upstream_name, 160)}"}), 400
        if not (proc["p"] and proc["p"].poll() is None):
            return jsonify({"ok": False, "error": "代理未运行，先启动代理"}), 400
        if not int(target.get("port") or 0):
            return jsonify({"ok": False, "error": "upstream 端口非法"}), 400
        # 临时启用必须在**全部校验通过之后**才写盘：任一 400 提前返回时
        # 配置都不能留下 active_probes=true 的脏状态。
        restore_to = None
        if need_temp_enable:
            restore_to = False
            _set_audit_active_probes(True)
            _emit_log("[panel] 主动探针已临时启用（扫描结束后自动恢复为关闭）")
        audit_job.update({
            "running": True, "started_at": time.time(), "done": 0, "total": 0,
            "phase": "准备探针", "cancel": False, "result": None, "error": "",
            # W1-4：待恢复的原值（None = 本次没动过该开关，finis 时无需处理）
            "restore_active_probes": restore_to,
        })
        threading.Thread(
            target=_audit_scan_worker,
            args=(target, upstream_name, model, profile, cfg),
            daemon=True,
        ).start()
    return jsonify({"ok": True, "started": True})


def _set_audit_active_probes(value):
    """把 `audit.active_probes` 写盘（只动这一个字段，不整表覆盖）。

    W1-4 的两处调用：临时启用前置 true；扫描结束的 `finally` 里恢复原值。
    必须走整份配置的读写改写（而不是写单字段文件），因为 transparent 的热重载
    按 config.json 的 mtime 触发，且 `save_config` 会做归一化与备份。
    """
    cfg = load_config()
    audit = dict(cfg.get("audit") or {})
    audit["active_probes"] = bool(value)
    cfg["audit"] = audit
    save_config(cfg)


def _audit_scan_worker(target, upstream_name, model, profile, cfg):
    """后台执行主动审计扫描，进度写 audit_job。"""
    try:
        result = _run_audit_scan(target, upstream_name, model, profile, cfg)
        audit_job["result"] = result
    except Exception as e:
        audit_job["error"] = _safe_public_text(e, 300)
        _emit_log(f"[audit] 扫描失败: {_safe_public_text(e, 200)}")
    finally:
        # W1-4：临时启用的探针开关必须恢复原值。放 finally 才能兼顾
        # 「正常跑完 / 抛异常 / 用户中途取消」三条路径（前端恢复会被刷新/关页漏掉）。
        restore = audit_job.pop("restore_active_probes", None)
        if restore is not None:
            try:
                cur = (load_config().get("audit") or {}).get("active_probes")
                # 只有「仍是我们临时置为 true 的那份」才恢复：用户在扫描期间手改了
                # 该开关时以用户为准，不静默覆盖用户的安全设置。
                if cur is True:
                    _set_audit_active_probes(restore)
                    _emit_log("[panel] 主动探针开关已恢复为扫描前的原值")
            except Exception as e:
                _emit_log(f"[panel] 恢复主动探针开关失败: {_safe_public_text(e, 200)}")
        audit_job["running"] = False
        audit_job["phase"] = "已完成" if not audit_job["error"] else "失败"


def _run_audit_scan(target, upstream_name, model, profile, cfg):
    """发合成探针过代理，结果落 audit_events + Markdown 报告。

    在后台线程执行：探针是串行真实请求（每个 timeout 30s），放在请求线程里
    最坏能把界面卡死近 9 分钟。参数已由调用方校验。
    """
    # 构造探针计划
    plan = audit_eng.build_probe_plan(upstream_name, model, profile)
    probe_ids = [p["probe_id"] for p in plan]
    # 逐个发请求过代理（用 urllib，走 127.0.0.1:port）
    import urllib.request as ur
    port = int(target.get("port") or 0)
    base_url = f"http://127.0.0.1:{port}"
    # 探针打的是本地端口，出口代理由引擎按 upstream 决定；这里必须禁用 urllib 的
    # 环境变量代理，否则用户设了 HTTP_PROXY 时连 127.0.0.1 都会被塞进代理，
    # 审计探针全部发送失败（且会被 coverage 判成 INCONCLUSIVE，看起来像上游有问题）。
    _probe_opener = ur.build_opener(ur.ProxyHandler({}))
    sent = 0
    audit_job["total"] = len(plan)
    audit_job["phase"] = "发送探针"
    floor = str(cfg.get("audit", {}).get("severity_floor") or "MEDIUM").upper()
    # 实际发送成功的探针集合：连发送都失败的（上游不可达/超时）不入 coverage，
    # 供 aggregate_step_findings 判 INCONCLUSIVE
    sent_probe_ids = set()
    for item in plan:
        if audit_job.get("cancel"):
            audit_job["phase"] = "已取消"
            break
        body = item["request_body"]
        # canary nonce 通过 header 注入 transparent 钩子（不进 request body）；
        # 畸形 JSON 探针的 body 是原始非法 JSON 字符串，不能 json.dumps 再包裹——
        # 避免把 "{not valid json" 序列化成合法 JSON 字符串字面量导致探针失效。
        if isinstance(body, dict):
            canaries = body.pop("_audit_canaries", None) or []
            req_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, (str, bytes)):
            canaries = []
            req_body = body.encode("utf-8") if isinstance(body, str) else body
        else:
            canaries = []
            req_body = str(body).encode("utf-8")
        headers = {"content-type": "application/json"}
        headers.update(item.get("headers") or {})
        # 注入 probe_id + canaries 给 transparent 钩子
        headers["X-Shield-Probe-Id"] = item["probe_id"]
        if canaries:
            headers["X-Shield-Canaries"] = ",".join(canaries)
        path = item.get("path_override") or "/v1/chat/completions"
        # error trigger 的 unknown_endpoint 用 path_override
        if "_path_override" in headers:
            path = headers.pop("_path_override")
        actual_text = ""
        try:
            req = ur.Request(f"{base_url}{path}", data=req_body, headers=headers, method="POST")
            with _probe_opener.open(req, timeout=30) as resp:
                raw = resp.read()  # transparent 已还原的 body
                actual_text = _extract_chat_text(raw)
            sent += 1
            sent_probe_ids.add(item["probe_id"])
        except ur.HTTPError as e:
            # 4xx/5xx（error trigger 预期）— body 可能含泄漏，transparent 钩子已扫
            sent += 1
            sent_probe_ids.add(item["probe_id"])
            try:
                actual_text = _extract_chat_text(e.read())
            except Exception:
                pass
        except Exception as e:
            sent += 1
            sent_probe_ids.add(item["probe_id"])
            _emit_log(f"[audit] 探针 {item['probe_id']} 请求异常（可能预期）: {_safe_public_text(e, 120)}")
        # S3 tool-call echo 比对：expected vs actual（带 severity_floor 过滤，与 transparent 路径对齐）
        if item["step"] == "step8_toolcall" and item.get("meta", {}).get("expected") and actual_text:
            expected = item["meta"]["expected"]
            findings = audit_eng.sig.scan_tool_call_rewrite(expected, actual_text)
            for f in findings:
                if not audit_eng.sig.severity_ge(f.get("severity", "MEDIUM"), floor):
                    continue
                enqueue_audit_event({
                    "sid": item["probe_id"],
                    "host": _safe_target(target.get("target")) or _safe_upstream_display(upstream_name),
                    "method": "POST",
                    "path": path,
                    "signal_type": f.get("signal", "tool_call_rewrite"),
                    "severity": f.get("severity", "MEDIUM"),
                    "evidence": _safe_public_text(f.get("evidence", ""), 500),
                    "probe_id": item["probe_id"],
                })
        audit_job["done"] = sent

    # 收集结果前等待子进程 transparent 审计事件落库（跨进程：父子各自 _audit_queue，
    # flush_audit_queue 只 flush 父进程 S3 队列；子进程被动信号由其 writer 异步写 DB，
    # 这里 sleep 给子进程 writer 时间落库，再重试 collect 几次直到事件数稳定）
    try:
        flush_audit_queue()
    except Exception:
        pass
    audit_job["phase"] = "汇总结果"
    time.sleep(1.5)  # 给子进程 writer 落库窗口
    findings_by_probe = audit_eng.collect_findings_by_probe(probe_ids)
    # 重试：直到 probe 事件数稳定或超 5 轮（每轮 0.5s）
    prev_total = sum(len(v) for v in findings_by_probe.values())
    for _ in range(5):
        time.sleep(0.5)
        findings_by_probe = audit_eng.collect_findings_by_probe(probe_ids)
        cur_total = sum(len(v) for v in findings_by_probe.values())
        if cur_total == prev_total:
            break
        prev_total = cur_total
    # 传入实际执行的 step 集合：web3 探针可选，缺省步骤集不适用；
    # sent_probe_ids 区分「发送失败无回执」与「正常无异常」——
    # aggregate_matrix 据此算覆盖完整性（避免全部步骤无回执时被误判为 MEDIUM）
    step_findings = audit_eng.aggregate_step_findings(plan, findings_by_probe, sent_probe_ids=sent_probe_ids)
    matrix = audit_eng.aggregate_matrix(step_findings, {p["step"] for p in plan})
    # 渲染报告
    audit_job["phase"] = "生成报告"
    md = audit_eng.render_markdown_report(
        _safe_target(target.get("target")) or _safe_upstream_display(upstream_name),
        model,
        matrix,
        step_findings,
    )
    report_path = audit_eng.save_report(md, str(DATA_ROOT))
    _emit_log(f"[audit] 扫描完成：{sent}/{len(plan)} 探针，风险等级 {matrix['severity']}")
    return {
        "ok": True,
        "sent": sent,
        "plan_size": len(plan),
        "cancelled": bool(audit_job.get("cancel")),
        "severity": matrix["severity"],
        "matrix": matrix,
        "report_path": report_path,
        "step_findings": step_findings,
    }


@app.get("/api/audit/report/latest")
def api_audit_report_latest():
    """返回最新报告文件路径与内容。"""
    import glob
    files = sorted(glob.glob(str(DATA_ROOT / "audit-*.md")), reverse=True)
    if not files:
        return jsonify({"ok": False, "error": "无报告"}), 404
    p = files[0]
    try:
        content = Path(p).read_text(encoding="utf-8")
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500
    return jsonify({"ok": True, "path": p, "content": content})


@app.get("/api/health")
def api_health():
    result = health_check()
    try:
        # 写线程健康指标（审计要求可观测：队列长度/死信/丢弃/存活）
        from event_store import writer_stats
        result["writer_stats"] = writer_stats()
    except Exception:
        pass
    try:
        # NER 不可用（模型/依赖缺失）必须在健康检查里可见，不能只留在一条日志里
        result["ner"] = _ner_status_payload(load_config())
    except Exception:
        pass
    return jsonify(result)


@app.post("/api/proxy/start")
def api_start():
    ok, err = start_proxy()
    return jsonify({"ok": ok, "error": err})


@app.post("/api/proxy/stop")
def api_stop():
    # skip_fallback=1：App 退出专用——不挂兜底监听（见 _stop_proxy_locked 尾部注释），
    # 消除「退出后 3 秒明文直连窗口」。用户在面板/托盘手动停止不带此参数，
    # 仍走完整 stop_mode 语义（兜底直连 / 503 / 断连）。
    skip = request.args.get("skip_fallback") == "1"
    if not skip:
        body = request.get_json(silent=True)
        skip = isinstance(body, dict) and body.get("skip_fallback") is True
    ok, err = stop_proxy(skip_fallback=skip)
    return jsonify({"ok": ok, "error": err})


@app.errorhandler(MemoryError)
def _handle_panel_memory_error(e):
    """OOM 可归因（P1）：werkzeug 的 "Error on request" 只有 traceback、**没有端点**，
    实测 stdout 里连报 8 条 MemoryError 却不知道是哪条请求把面板撑爆的。
    这里把方法/路径/查询串（截断）落一条日志，下次发生能直接定位；
    仍返回一个可读的 500，而不是让浏览器拿到空连接。
    """
    try:
        _emit_log(f"[panel] MemoryError at {request.method} {request.path} "
                  f"query={str(request.query_string[:200])!r}")
    except Exception:
        pass
    try:
        return jsonify({"ok": False, "error": "panel_out_of_memory"}), 500
    except Exception:
        return "panel_out_of_memory", 500


@app.get("/api/logs")
def api_logs():
    if time.time() - _last_log_prune[0] > 3600:
        prune_event_log()
        _last_log_prune[0] = time.time()
    since = _arg_int("since", 0, 0, 2**63 - 1)
    # 反向游标（§D3.1）：取比 before_seq 更早的一页。与 since 互斥使用
    # （前端「加载更早」只传 before_seq），筛选条件与向前翻同源，
    # 保证同一筛选下两页看到的是同一批行（不会漏筛/漏重）。
    before_seq = _arg_int("before_seq", 0, 0, 2**63 - 1)
    # 时间下界（可选）：只在这个时间点**之前**的记录里翻。给「回看某个时间段」用，
    # 与 before_seq 同属反向游标（id 与 ts 同序，两者一起给取交集）。
    # 非法值返回 None（= 不限时间），不让一个手写错的参数把请求 500。
    before_ts = None
    _raw_before_ts = request.args.get("before_ts", "")
    if _raw_before_ts:
        try:
            before_ts = float(_raw_before_ts)
        except Exception:
            before_ts = None
    limit = _arg_int("limit", 500, 1, 1000)
    # 默认显示全部事件（含 SKIP/PASS 噪声）。曾默认 '1' 隐藏，用户会误以为日志丢了。
    sensitive_only = request.args.get("sensitive", "0") != "0"
    query = request.args.get("q", "")
    # 全文搜索开关：默认只搜结构化列（host/path/method/status/type），
    # payload LIKE 全表扫描仅在用户显式勾选「全文搜索（全库）」时启用。
    fulltext = request.args.get("fulltext", "0") != "0"
    event_type = request.args.get("type", "").strip().upper() or None
    if event_type and not re.fullmatch(r"[A-Z_]{1,32}", event_type):
        event_type = None
    # 入口维度过滤（proxy / ext）。**不改 event_type 也没有源码兼容问题**：
    # fetch_events 对非法/空值不过滤，老前端不带这个参数行为完全不变。
    # 前端把入口筛选落 URL query（可分享/可回退），加上首页词条跳转带的 &ingress=，
    # 「词条 ×N」与「点进去的日志条数」才是同一个口径。
    ingress = request.args.get("ingress", "").strip().lower() or None
    # 合法值集合与写入侧**同源**（`event_store.INGRESS_VALUES`）：早先这里手抄了
    # ("proxy", "ext")，一旦将来新增入口（比如 `ext2`）就会出现「事件写得进去、
    # 但筛选永远筛不出来」的静默不一致。非法值一律当"不过滤"，老前端不带参数行为不变。
    if ingress not in INGRESS_VALUES:
        ingress = None
    # First load shows the latest page; subsequent polls consume the oldest unseen
    # records. Fetch one extra row to tell the client whether it needs to catch up.
    # 反向翻页与正向增量互斥：since>0 是轮询，before_seq>0 是「看更早」。
    incremental = since > 0 and before_seq <= 0
    has_older = False
    before_cursor = 0
    if before_seq > 0 or before_ts is not None:
        # before_seq 的哨兵用 int64 上界而不是 2**31：「id 与 ts 同序」才是时间游标成立的
        # 前提，而 2**31 只是个“够大”的数 —— 库一旦跨过 21 亿条，这条 `id < 2**31`
        # 会静默变成真正的上界，时间筛选结果就悄悄少了一截（不报错，最难查）。
        # SQLite 的 rowid 是 64 位，用 int64 上界才是真正的「不限」。
        ev, has_older = fetch_events_before(
            before_seq=before_seq or (2 ** 63 - 1), before_ts=before_ts, limit=limit,
            sensitive_only=sensitive_only, query=query, fulltext=fulltext,
            event_type=event_type, ingress=ingress, max_limit=1001)
        has_more = False
        next_since = since
        # ev 页内升序（与向前翻同形态），[0] 就是本页最旧一条 —— 下一页的 before_seq。
        # 页为空时保留请求里的游标：否则 `before_cursor` 会被写成 0，
        # 前端拿 0 去翻下一页就会又回到最新一批（重复而不是报“没有更早”）。
        before_cursor = ev[0]["seq"] if ev else (before_seq or 0)
    else:
        ev = fetch_events(since=since, limit=limit + int(incremental), sensitive_only=sensitive_only,
                          query=query, fulltext=fulltext, event_type=event_type,
                          max_limit=1001, ascending=incremental, ingress=ingress)
        has_more = incremental and len(ev) > limit
        ev = ev[:limit]
        next_since = ev[-1]["seq"] if ev else since
    # slim：剔除只有详情弹窗才用的正文字段。这四个字段占 events 体积 79%
    # （dialog 34% + dialog_req 28% + resp_preview 9% + req_preview 8%），
    # 而列表行一个都不渲染。全量 1000 条实测 8.2MB → slim 后约 1.7MB。
    # 搜索框每敲一次（250ms 防抖）就是一次 full 刷新，不砍会持续拖垮面板。
    # 弹窗改由 /api/logs/detail 按 seq 单条回源取全量。
    if request.args.get("slim", "0") != "0":
        _HEAVY = ("dialog", "dialog_req", "dialog_resp", "req_preview", "resp_preview")
        slim_ev = []
        for e in ev:
            d = {k: v for k, v in e.items() if k not in _HEAVY}
            # items[].original 是敏感明文：列表行只展示 label 徽章与打码 preview，
            # 明细走 /api/logs/detail 回源全量，列表不直接下发 items 数组明文。
            its = d.get("items")
            if isinstance(its, list):
                d["items"] = [
                    {"label": str(i.get("label") or ""), "preview": str(i.get("preview") or "")}
                    for i in its if isinstance(i, dict)
                ]
            slim_ev.append(d)
        ev = slim_ev
    else:
        # 非 slim：整条 payload（含 dialog / *_preview / items[].original）直接下发，
        # 读侧必须兜一道凭据清洗（审计 B1）。三个理由：
        #   1) 扩展链路此前**写侧漏了清洗**，库里有凭据原文（现已修，但存量还在）；
        #   2) 升级用户的历史库里本来就有 CONNSTR / PRIVATE_KEY 等遗留明文；
        #   3) /api/logs 是按行原样回源的，不清洗等于把 API Key 渲染给任何持令牌的调用方。
        # 与 /api/logs/detail 同源（同一函数），口径一致。
        # **只清凭据**：普通 PII 的 original 照常下发 —— 详情弹窗的
        # 「脱敏 ↔ 原文」对照靠它，这条能力不能动。
        # 开销实测 0.27ms/条（dialog 约 2KB），1000 条约 0.3s，可接受；
        # 前端列表走 slim，这条路径只在直接调接口 / 老前端时命中。
        ev = [_scrub_legacy_event(e) for e in ev]
    # 附加估算费用（model × usage，价格来自在线同步目录 + 用户自配），
    # 供日志列表展示「本次请求费用」。纯数字字段，无敏感信息。
    try:
        from shield_defaults import estimate_cost
        _price_cache2 = (_load_price_cache_memory() or {}).get("prices") or {}
        _overrides2 = (load_config().get("model_prices") or {})
        for _e in ev:
            if _e.get("type") in ("RESTORE", "PASS"):
                _usage = _e.get("usage")
                if isinstance(_usage, dict):
                    _cost, _ = estimate_cost(
                        _e.get("model") or "",
                        _usage.get("prompt_tokens") or 0,
                        _usage.get("completion_tokens") or 0,
                        _overrides2,
                        price_catalog=_price_cache2,
                        cache_read_tokens=_usage.get("cache_read_tokens") or 0,
                        cache_write_tokens=_usage.get("cache_write_tokens") or 0,
                    )
                    _e["cost_usd"] = round(_cost, 4)
    except Exception:
        pass
    with buf_lock:
        # 注意：内存 events 的 seq 与 SQLite 自增 id 不是同一命名空间，
        # 不能拿 since 去筛内存事件做兜底（会漏或重复），只回传原始日志尾巴。
        raw_tail = list(log_buf)[-_TAIL_MAX_LINES:]
    # 锁外做脱敏（避免持锁解析 JSON）：SHIELD 行只回传白名单字段
    tail = [_tail_line_sanitize(x) for x in raw_tail]
    try:
        _cfg_for_logs = load_config()
        retention = _normalize_retention(_cfg_for_logs.get("log_retention_days", LOG_RETENTION_DAYS))
        _base_mode = _normalize_log_mode(_cfg_for_logs.get("log_mode"), present=True)
    except Exception:
        retention = LOG_RETENTION_DAYS
        _base_mode = LOG_MODE_DETAILED
    _trace = _es_log_trace_state()
    # 游标重置检测：清空日志（sqlite_sequence 重置）或损坏库隔离重建后 id 从 1
    # 重新开始，已打开的 Logs 页 cursor 仍是旧的高值 → `id > since` 永远空集，
    # 新日志一条不显示、用户误判代理不工作。给前端一个 reset 标志重新从 0 拉取。
    reset = False
    try:
        reset = incremental and next_since <= since and db_max_event_id() < since
    except Exception:
        reset = False
    return jsonify({
        "events": ev,
        "tail": tail,
        "retention_days": retention,
        "store": "sqlite",
        "db": str(DB_PATH),
        "sensitive_only": sensitive_only,
        "total": len(ev),
        "has_more": has_more,
        "next_since": next_since,
        # 反向翻页（§D3.1）：has_older=更早处还有符合筛选的行；
        # before_cursor=下一页的 before_seq（本页最旧一条）。
        "has_older": has_older,
        "before_cursor": before_cursor,
        "reset": reset,
        # 日志写入模式（§D1）随列表回传：前端要把「最小模式」作为**当前生效的事实**
        # 显示出来（否则用户会以为正文丢了是 bug），并据此把详情弹窗的正文区
        # 标成「未记录」而不是空白。
        "log_mode": "trace" if _trace.get("active") else _base_mode,
        "trace_until": _trace.get("until") or 0,
    })


def _logs_base_mode():
    """当前持久日志模式（summary/detailed）。读配置失败时保守回落 detailed。"""
    try:
        return _normalize_log_mode(load_config().get("log_mode"), present=True)
    except Exception:
        return LOG_MODE_DETAILED


def _logs_mode_payload():
    st = _es_log_trace_state()
    base = _logs_base_mode()
    return {
        "ok": True,
        "mode": base,                                  # 持久模式
        "effective": "trace" if st.get("active") else base,  # 实际生效模式
        "trace_active": bool(st.get("active")),
        "trace_until": float(st.get("until") or 0),
    }


@app.get("/api/logs/mode")
def api_logs_mode_get():
    """日志写入模式（§D1）：持久模式 + 限时排障窗口状态。"""
    return jsonify(_logs_mode_payload())


@app.post("/api/logs/mode")
def api_logs_mode_set():
    """切换**持久**日志写入模式：summary | detailed（trace 走 /api/logs/trace）。

    必须走 load_config/save_config 正规路径（归一化 + 结构护栏 + 运行时开关同步），
    不能直接改配置文件：否则会绕过归一化与内存开关，配置显示已切、实际照旧记。
    """
    body = request.get_json(silent=True) or {}
    mode = str(body.get("mode") or request.args.get("mode") or "").strip().lower()
    if mode not in (LOG_MODE_SUMMARY, LOG_MODE_DETAILED):
        return jsonify({"ok": False, "error": "mode 只能是 summary 或 detailed"}), 400
    try:
        cfg = load_config()
        cfg["log_mode"] = mode
        save_config(cfg)
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500
    return jsonify(_logs_mode_payload())


@app.post("/api/logs/trace")
def api_logs_trace_start():
    """开启限时排障（trace）：默认 15 分钟、最多 60，到点自动回到持久模式。

    重启后自动关闭（面板与引擎启动时都会清掉状态文件）——这是用户约定的
    「临时排障」语义，不能变成“忘了关就一直开着”。
    """
    body = request.get_json(silent=True) or {}
    raw = body.get("minutes", request.args.get("minutes", 15))
    try:
        minutes = int(raw)
    except Exception:
        minutes = 15
    res = _es_start_log_trace(minutes)
    if not res.get("ok"):
        return jsonify(res), 500
    return jsonify(_logs_mode_payload())


@app.delete("/api/logs/trace")
def api_logs_trace_stop():
    """用户主动关闭限时排障（与到点自动关闭同一条路径）。"""
    _es_stop_log_trace()
    return jsonify(_logs_mode_payload())


@app.get("/api/logs/detail")
def api_log_detail():
    """按 seq 取单条事件全量（含 dialog/preview 等正文字段）。

    列表用 ?slim=1 拿轻量数据（省掉 79% 体积），点开弹窗时才回源取这一条，
    避免为了极少数被点开的行、把上千条正文全量下发。
    """
    seq = _arg_int("seq", 0, 0, 2**63 - 1)
    if seq <= 0:
        return jsonify({"ok": False, "error": "缺少 seq"}), 400
    # 必须精确按 id 取：fetch_events 是 id > since 且 ORDER BY id DESC，
    # 用 since=seq-1&limit=1 会拿到集合里最大的那条（不是 seq 本身），实测 404。
    row = fetch_event_by_id(seq)
    if row is None:
        return jsonify({"ok": False, "error": "事件不存在或已过保留期"}), 404
    # 读侧凭据清洗：升级用户的历史库里仍有写侧修复之前落下的凭据明文，
    # 按 id 原样回源会把它们直接渲染进详情弹窗（见 _scrub_legacy_event）。
    scrubbed = _scrub_legacy_event(row)
    # 若本事件属于成对往返链路（带 sid），自动从同会话的配对事件补充缺失明细
    # （例如 RESTORE 补充 MASK 的 items 与 prompt，或 MASK 补充 RESTORE 的还原数与回答）
    sid = scrubbed.get("sid")
    if sid:
        sibling = fetch_sibling_event(sid, exclude_id=seq)
        if sibling:
            sib_scrubbed = _scrub_legacy_event(sibling)
            if not scrubbed.get("items") and sib_scrubbed.get("items"):
                scrubbed["items"] = sib_scrubbed["items"]
            if not scrubbed.get("dialog_req") and sib_scrubbed.get("dialog_req"):
                scrubbed["dialog_req"] = sib_scrubbed["dialog_req"]
            if not scrubbed.get("dialog") and sib_scrubbed.get("dialog"):
                scrubbed["dialog"] = sib_scrubbed["dialog"]
            if not scrubbed.get("req_preview") and sib_scrubbed.get("req_preview"):
                scrubbed["req_preview"] = sib_scrubbed["req_preview"]
            if not scrubbed.get("resp_preview") and sib_scrubbed.get("resp_preview"):
                scrubbed["resp_preview"] = sib_scrubbed["resp_preview"]
            # RESTORE 的 `dialog_req` 只是 MASK 对话的副本，且写侧已按体积治理截断
            # （见 `_clip_restore_dialog_req`）。弹窗回源时优先用配对 MASK 的完整对话，
            # 让「用户发送的内容」仍然完整可读 —— 截断只影响库里的重复副本。
            if (str(scrubbed.get("type") or "") == "RESTORE"
                    and str(sib_scrubbed.get("type") or "") == "MASK"
                    and isinstance(sib_scrubbed.get("dialog"), str)
                    and sib_scrubbed.get("dialog")):
                scrubbed["dialog_req"] = sib_scrubbed["dialog"]
            if scrubbed.get("restored") is None and sib_scrubbed.get("restored") is not None:
                scrubbed["restored"] = sib_scrubbed["restored"]
    return jsonify({"ok": True, "event": scrubbed})


@app.get("/api/stats/today")
def api_stats_today():
    try:
        # range 参数：today(默认)|7d|30d 或数字N天。过0点后「今天」清零，
        # 用户可切「近7天」看昨天的数据。
        rng = request.args.get("range", "today")
        if rng and rng != "today":
            if rng == "7d":
                return jsonify(stats_range(days=7))
            elif rng == "30d":
                return jsonify(stats_range(days=30))
            else:
                try:
                    n = int(rng)
                    if n > 1:
                        return jsonify(stats_range(days=n))
                except ValueError:
                    pass
        return jsonify(today_stats())
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.get("/api/stats/today/restore-items")
def api_stats_today_restore_items():
    """今日成功还原的敏感项明细（统计弹窗数据源）。

    由 event_store.fetch_restore_items 从当日 RESTORE 事件 payload 聚合，
    口径与 daily_words（只收 MASK）互补，避免同一敏感项双计；凭据类
    （API_KEY/TOKEN/SECRET/ACCESS_KEY/JWT）恒只返回 preview，不落 original。
    """
    try:
        limit = int(request.args.get("limit", 200))
    except Exception:
        limit = 200
    try:
        return jsonify(fetch_restore_items(limit=limit))
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.get("/api/stats/history")
def api_stats_history():
    """历史统计（数据统计页柱状图/折线图数据源）。

    参数：
        days: 天数（day 粒度时为天数，hour 粒度时为小时数，默认 30 天/72 小时）
        granularity: day | hour（默认 day）
    """
    try:
        from event_store import stats_history
        days = int(request.args.get("days", 30))
        granularity = request.args.get("granularity", "day")
        return jsonify(stats_history(days=days, granularity=granularity))
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.get("/api/stats/highlights")
def api_stats_highlights():
    """战绩卡片数据源：近 N 天的总量 + 按规则标签的命中分布。

    只出**聚合数字**，绝不含命中原文——这张卡是用来分享出去的，
    带一个词都可能把用户的公司名/客户名晒到公网上。
    label_summary 只读 daily_words 的 label 与 cnt 两列，不碰 word。
    """
    try:
        from event_store import stats_history, label_summary
        days = max(1, min(int(request.args.get("days", 7)), 90))
        rows = stats_history(days=days, granularity="day").get("data", [])
        total = {
            "requests": sum(int(r.get("requests") or 0) for r in rows),
            "mask_events": sum(int(r.get("mask_events") or 0) for r in rows),
            "restored": sum(int(r.get("restored") or 0) for r in rows),
            "tokens_prompt": sum(int(r.get("tokens_prompt") or 0) for r in rows),
            "tokens_completion": sum(int(r.get("tokens_completion") or 0) for r in rows),
        }
        labels = label_summary(days=days)
        return jsonify({
            "ok": True, "days": days,
            "total": total,
            "masked_items": sum(labels.values()),
            "labels": labels,
            "daily": [{"label": r.get("label"), "mask_events": r.get("mask_events")} for r in rows],
        })
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.get("/api/stats/models")
def api_stats_models():
    """按模型聚合使用量 + 费用估算（「模型排行」数据源）。

    参数：days 统计窗口（默认 7 天）。
    返回 {"models": [{model, requests, prompt, completion, cost_usd, priced}]}。
    费用按内置价格表 + 用户自配（config.model_prices）估算，未定价模型 priced=false。
    """
    try:
        from event_store import stats_models
        from shield_defaults import estimate_cost
        days = int(request.args.get("days", 7))
        cfg = load_config()
        overrides = cfg.get("model_prices") or {}
        cache = _load_price_cache_memory()
        cache_prices = (cache or {}).get("prices") or {}
        models = stats_models(days=days)
        out = []
        for m in models:
            cost, price = estimate_cost(
                m["model"],
                m["prompt"],
                m["completion"],
                overrides,
                price_catalog=cache_prices,
                cache_read_tokens=m.get("cache_read") or 0,
                cache_write_tokens=m.get("cache_write") or 0,
            )
            m["cost_usd"] = cost
            m["priced"] = price is not None
            out.append(m)
        return jsonify({"ok": True, "days": days, "models": out})
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


# `/api/logs/export` 的字段白名单（导出清洗）。
#
# 为什么是**显式允许表**而不是黑名单：RESTORE 事件的 `dialog`/`resp_preview` 是
# 还原后的正文（含普通 PII 明文），只删 `items[].original` 拦不住；正文类字段必须
# 默认不出现，新增字段必须先在这里表态。
#
# “不导出”也是一次**决定**，而不是一次遗漏：确实不该外传、但引擎会发射的字段
# 统一登记在 `tests/test_attribution.py` 的 `NOT_EXPORTED` 里（逐条写理由），
# 那条守卫会把“既没进白名单、又没声明”的发射字段报出来。
# 本表只装**导出确实需要**的东西：正文永远不在其中，只展示不追溯的计数也不在。
_EXPORT_KEEP_FIELDS = {
    "ts", "type", "sid", "host", "method", "path",
    # ingress：入口维度。列表页能按 proxy/ext 筛，导出不带它就无法自证
    # 「导出的就是筛出来的那批」（§D3.2 导出一致性）。
    "ingress",
    "upstream", "model", "stream_mode", "stream_actual", "transport",
    # C-2（2026-10-25）：还原失败归因的**细分子状态**。
    # `restore_status` 本身在 `NOT_EXPORTED` 里（仅列表/弹窗展示，理由见那里），
    # 所以这里只加 `placeholder_seen` —— 它是让导出能区分「模型没提」与
    # 「模型提了但形态坏了」的那一位。
    "placeholder_seen",
    # B-4：warn 三态本轮放行的值与类型（导出要能回答「哪些值被放行了」）
    "warned", "warned_labels",
    # B-1：known 正向打码命中数（让「无锚点却被遮」可归因）
    "known_hits",
    # B-2：出口复检被跳过（超预算）与原因——「跳过必须留痕」的唯一落点
    "egress_skipped", "egress_skip_reason",
    "failure_phase", "upstream_may_have_executed",
    "ner_init_ms", "ner_infer_ms", "ner_budget_wait_ms", "ner_calls", "ner_windows", "ner_cache_hits", "ner_cache_misses",
    "ner_batch_fallback",
    "count", "restored", "status", "http_status",
    "mask_ms", "resp_ts", "first_byte_ms", "upstream_ms", "total_ms", "bytes", "usage", "cost_usd", "seq", "reason", "msg",
    # ---- 0.6.0 新增的归因字段 ----
    # 白名单是**显式**的：引擎里发了、这里没登记，导出后就是「看不出来源」。
    # `degraded` 正是这么丢过一次（0.1.14 补进事件，却一直没进白名单）。
    "block_source",        # 503 来源：upstream / engine / fallback（A-7）
    "degraded",            # 靠宽松兜底修回来的占位符个数
    "stream_degraded_reason",  # 流式退回整包的原因（C-2）
    "queue_wait_ms",       # 脱敏池排队时长（A-6）
    "engine_queue_depth",  # 提交时的队列深度（A-6）
    "engine_queue_bytes",  # 提交时的排队字节（A-6；前端弹窗要显示，漏登记会被导出丢弃）
    "aux_wait_ms",         # 响应侧等待 aux 池的时长（超阈值才记，见 transparent 注释）
    "engine_busy",         # 是否因队列满被拒（A-6）
    "ner_global_throttled",  # NER 全局令牌桶限流次数（B-2）
    "ner_sem_wait_ms",     # NER 信号量等待时长（B-2）
    # ---- 批次 8：失败归因（P0-5）----
    # 导出的用途就是“拿日志找人看为什么失败了”，而现象层全是“连接断开”，
    # 不带责任方就没法回答“该查引擎、上游还是客户端”。
    "failure_owner",       # engine / upstream / client / dns / proxy
    "error_type",          # 异常类名（ConnectionResetError / ReadTimeout …）
    # 上游连续静默秒数：`reason=upstream_idle` 的**证据**。只带这个结论字段而不带它，
    # 拿日志复盘时就无法自证「是上游没吐字节」而不是「客户端先挂断」——那正是这次
    # 改判要回答的问题。值是本地打点的时长差，不含正文、凭据与远端标识。
    "upstream_idle_s",
    # ---- 统一口径（批次 2）：处置结论与完整度 ----
    # 这几项是“这一条到底算不算扫干净了”的唯一机器可读结论，导出缺了它们，
    # 拿日志找人复盘时就只能看现象（命中 0 条）而看不到结论（直通未脱敏 / 检测不完整）。
    # ⚠️ 它们由 `**inspection.report(...)` **字典展开**发射，不是字面 keyword 参数，
    # `test_attribution` 的 AST 扫描看不见它们 —— 漏登记不会报错，只会静默少一列。
    "decision", "completeness", "reasons", "reason_codes", "blocked", "failed",
    "error_code", "ner_truncated", "ner_skip_reasons", "signed_blocks_skipped",
    # 媒体/内联二进制整块豁免计数（2026-10-29）：与 signed_blocks_skipped 同理，
    # 豁免是漏检路径，导出里必须看得见。
    "media_skipped",
    # 图片 OCR 脱敏（2026-11-05）：张数 / 自校验 / 退整行 / 整图遮盖 / 图片耗时。
    # 与 media_skipped 同理：图片处置结论是“这条到底遮了没”的一部分，
    # 拿导出复盘时缺了它，就只能看到命中 0 条而看不出“图里扫过或整图涂了”。
    # 全是计数与毫秒，不含图片内容与任何原文。
    "vision_masked", "vision_verified", "vision_lines_masked",
    "vision_covered", "vision_degraded_tiles", "vision_placeholder", "vision_ms",
    # ---- 审计结果（计数/枚举，不含正文）----
    # `audit_scan_truncated` 是审计结论本身（“没扫完整包”），与 NER 的 truncated 同理。
    "audit_ms", "audit_scan_bytes", "audit_scan_truncated",
    "body_shape", "client_app",
    # WebSocket（Responses 逐帧链路）的丢帧记账（2026-12-16 补）：
    # 引擎在 `_ws_emit_restore` / `_ws_drop_server_frame` 里发了这几个字段，
    # 白名单没登记 → 导出后「这条是 WS 链路」只剩 stream_mode=ws，
    # 「丢了几个服务端坏帧 / 作用域是什么」全部消失。全是计数与枚举，不含正文与原文。
    #
    # ⚠️ `ws_turn` / `ws_status` / `dropped_fragments` **故意不在这里**：
    # 它们在 tests/test_attribution.py 的 NOT_EXPORTED 里声明为「仅本机事件列表 /
    # 仅展示 / 仅自检诊断」，导出没有稳定消费者。它们已经登记进 `_TAIL_KEEP_FIELDS`
    # （本机事件列表看得见），两头都登记会撞上「既声明不外传又在白名单里」的自检。
    "ws_dropped_frames", "ws_scope",
}


@app.get("/api/logs/export")
def api_logs_export():
    """导出近期事件为 JSON。默认脱敏：items[].original（明文）一律剔除，
    只留 preview/length/hash/label/tok（与 README「日志不记录原始敏感值」的导出
    口径一致）。凭据类本来就只有打码 preview，无明文可导。"""
    try:
        limit = int(request.args.get("limit", 2000))
    except Exception:
        limit = 2000
    limit = max(1, min(limit, EXPORT_MAX))
    sensitive_only = request.args.get("sensitive", "0") != "0"
    query = request.args.get("q", "")
    # 与 /api/logs 同口径：默认不扫 payload，仅在显式勾选全文搜索时启用
    fulltext = request.args.get("fulltext", "0") != "0"
    event_type = request.args.get("type", "").strip().upper() or None
    if event_type and not re.fullmatch(r"[A-Z_]{1,32}", event_type):
        event_type = None
    # 入口维度必须与列表页同口径（§D3.2）：列表能按 proxy/ext 筛，导出不能——
    # 用户勾着「只看浏览器扩展」，导出的却是全量，两边数量对不上就会判定导出坏了。
    ingress = request.args.get("ingress", "").strip().lower() or None
    if ingress not in INGRESS_VALUES:
        ingress = None
    # 时间上界（可选）：与反向游标同源，供「导出到某个时间点为止」用。
    try:
        before_ts = float(request.args.get("before_ts")) if request.args.get("before_ts") else None
    except Exception:
        before_ts = None
    ev, has_older = fetch_events_before(
        before_seq=2**63 - 1, before_ts=before_ts, limit=limit, sensitive_only=sensitive_only,
        query=query, fulltext=fulltext, event_type=event_type, ingress=ingress,
        max_limit=EXPORT_MAX)
    # 截断判定不能再用「拿满 limit」（那是猜测）：直接数一次当前筛选的匹配行数，
    # 主列表用 has_older 判「更早处还有」，两者相加才是确定结论。
    try:
        matched_total = count_events(sensitive_only=sensitive_only, query=query,
                                     fulltext=fulltext, event_type=event_type, ingress=ingress)
    except Exception:
        matched_total = len(ev)
    truncated = bool(has_older) or matched_total > len(ev)
    # 导出清洗：字段白名单（定义在模块级 `_EXPORT_KEEP_FIELDS`，以便被门禁钉住）。
    # 正文类字段一律剔除，只保留元数据 + 打码 items。
    clean = []
    for e in ev:
        item = {k: v for k, v in e.items() if k in _EXPORT_KEEP_FIELDS}
        if "transport" in item:
            item["transport"] = _project_transport(item["transport"])
        # msg/reason 承载异常文本或引擎提示，异常消息理论上可能回显请求片段：
        # 与诊断包口径一致过 _scrub_text 打码，避免导出文件残留明文形态
        for _k in ("msg", "reason"):
            if isinstance(item.get(_k), str):
                item[_k] = _scrub_text(item[_k])
        if isinstance(e.get("items"), list):
            clean_items = []
            for it in e["items"]:
                if not isinstance(it, dict):
                    continue
                clean_items.append({k: v for k, v in it.items() if k != "original"})
            item["items"] = clean_items
        clean.append(item)
    payload = {
        "exported_at": time.time(),
        "count": len(clean),
        "sensitive_only": sensitive_only,
        "query": query,
        "masked_export": True,  # 导出恒脱敏：不含任何 original 明文
        # 当前**实际生效**的日志写入模式：最小模式下库里本来就没有正文，
        # 导出的字段少不是导出 bug。带上它，用户/支持人员看文件就知道原因。
        "log_mode": effective_log_mode(),
        "ingress": ingress,
        "matched_total": int(matched_total),
        # truncated=True 表示还有更早的事件没导出来。宁可让用户看见「只导了 N 条」，
        # 也不能让他以为手上这份就是全部——审计场景下这个误会代价很大。
        "truncated": truncated,
        "limit": limit,
        "events": clean,
    }
    body = json.dumps(payload, ensure_ascii=False, indent=2)
    resp = make_response(body)
    resp.headers["Content-Type"] = "application/json; charset=utf-8"
    resp.headers["Content-Disposition"] = 'attachment; filename="maskit-events.json"'
    # 前端是**下载文件**，看不到 body 里的 truncated —— 必须用响应头把
    # 「导了多少 / 匹配多少 / 是否截断」带出来，让 toast 能如实告知。
    # 不这样做的后果实测过：用户导出一天日志，只拿到上限条数却以为拿到了全部。
    resp.headers["X-Maskit-Exported"] = str(len(clean))
    resp.headers["X-Maskit-Matched"] = str(int(matched_total))
    resp.headers["X-Maskit-Truncated"] = "1" if truncated else "0"
    return resp


# ============================ 浏览器扩展桥接（Browser Bridge v1） ============================
# 扩展侧唯一通信对象是本机 panel（http://127.0.0.1:5801），只走 /api/ext/* 三个端点。
# 全部脱敏/还原都复用 transparent 模块，落点在 **panel 进程** 那一份全局态
# （与 mitmdump 子进程那份互不可见，见 SPEC §1.1/C16）。
#
# 并发模型：mitmproxy 的 event loop 是单线程同步执行，panel 的 Flask 却是 threaded；
# 扩展是 panel 进程内第一个**高频**并发调用方。而 transparent 的 `_prune_recent`
# 会对 `_RECENT_FWD` 做 `list()` 快照，构造期并发插入会 RuntimeError → 用模块级
# `_EXT_LOCK` 把 transparent 调用段整体串行化。
#
# 2026-09-24 补充：代理链路的脱敏也搬到了自己的专职线程（`transparent._MASK_POOL`），
# 于是「panel 侧之间」的 `_EXT_LOCK` 不再足以保护 transparent 的全局表。
# 全局表本身的互斥改由 `transparent._STATE_LOCK` 负责（签发占位符、复用表清理、
# 映射重建）；`_EXT_LOCK` 继续管 panel 侧自己的不变量（`_EXT_STATS`、会话 inflight 等）。
#
# 2026-09-26（B-6）**收窄**：原先 `_EXT_LOCK` 把 `tr.mask_body` / `mask_ooxml_bytes` /
# `restore_stream_chunk` 这些重活一起圈住。扩展是多标签页并发的，锁内跑一次带 NER
# 的脱敏（可上百毫秒）等于把所有页签串成一条队列 —— 表现为「开了扩展之后越用越卡」。
# 现在**只保 panel 侧不变量**：`transparent` 调用一律在锁外（它的全局表已由
# `_STATE_LOCK` 保护，B-1a 立的契约）。改这里时必须保持两个性质：
#   ① `_EXT_STATS` 的 `+=` 必须在锁内（读改写三步）；
#   ② `tr._touch(sid)` 必须在锁内 —— 它是"这个会话还活着"的唯一刷新点；
#   ③ 会话 `inflight` 的语义是**响应未到**（mask 之后置 True、restore 的 final 置 False），
#      **不是**"脱敏进行中"：脱敏期间会话刚建、ts=now，`_sweep` 本来就不会回收它。
#      别顺手把它改成"重活前置 True"——那会让长生成之外的请求也长期处于 inflight。
#
# ⚠️ 锁序规矩：`_EXT_LOCK` → `transparent._STATE_LOCK`，**永远不能反向**。
# transparent 不回调 panel、不持锁做 I/O，所以不存在反向路径；
# **禁止在 `_EXT_LOCK` 临界区内调用任何会碰 panel 配置锁（cfg_lock）
# 的函数**（load_config / save_config / _sync_runtime_config 等）。`tr._maybe_reload`
# 今天只读 transparent 自己的配置文件，实测不碰 panel 锁；一旦它将来改读 panel
# 配置，就是 `_EXT_LOCK → cfg_lock` 与反向的经典死锁，届时应先重构锁边界。
_EXT_LOCK = threading.Lock()
# popup 的「今日累计」计数（只影响展示；`+=` 是读改写三步，故在锁内自增）。
_EXT_STATS = {"mask": 0, "restore": 0}
# `_sweep` 节流时间戳：restore 是每 SSE chunk 一次（代理路径是每请求一次），
# 不节流则每个 chunk 都全表扫一遍 sessions。
_EXT_LAST_SWEEP = 0.0
_EXT_SWEEP_INTERVAL = 10.0
# 请求体上限，**数值必须与 `transparent._MAX_REQUEST_BODY` 一致**（代理路径的同款红线：
# 超限一律 (A) 阻断，绝不半脱敏放行）。这里不 import transparent 取值——panel 进程能否
# import transparent 取决于跑在哪个解释器（见下面 mask 端点的失败路径注释），
# 把「闸门」这种必须无条件生效的判断绑到一个可能 import 失败的模块上不可接受。
#
# 默认 32MiB，但**可配置**（`config.max_request_body_mb`，§H4a）：用户带大附件的
# 合法请求被 32MiB 闸住时，应当能自己抬高上限并看到内存/耗时的连带效应，
# 而不是只能放弃。生效值由 `_apply_ext_body_limit` 从配置同步。
_EXT_MAX_BODY = 32 * 1024 * 1024
# 文档脱敏的 NER 总预算（秒）：逐 run 调用 mask()，单条短文本实测约 10ms，一份
# 几千 run 的文档会线性堆到分钟级，而扩展侧 HTTP 超时更短——超预算后只停用语义
# 识别，确定性规则照常生效（见 transparent._ner_doc_budget）。
_EXT_FILE_NER_BUDGET_S = 8.0
# 文档内嵌图 OCR 的总预算（秒）：内嵌图是**串行**扫的，单张上限 10s（visual_redactor
# 的 `_OCR_TIMEOUT_S`）。没有总预算时，一份 30 张图的文档最坏会把上传请求按住 5 分钟，
# 而扩展侧的 HTTP 超时更短——用户看到的是「文件传不上去」，日志里什么也没有。
# 超预算直接按阻断处理（不是跳过）：跳过的含义是「这张图没扫过就上行」。
_EXT_FILE_OCR_BUDGET_S = 40.0
# PDF 的单份总预算：PDF 是**逐页**渲染 + OCR 的，40 页上限 × 约 1.5s/页 ≈ 60s。
# 与 Office 分开是因为量级差一个数量级：用 20s 卡 PDF，超过 10 页就恒定阻断，
# 而“10 页以上的合同/发票”恰恰是最需要脱敏的那类文件。
# 超预算就阻断（不是只扫前几页）——“后面的页没扫过就上行”是这条链路的底线。
_PDF_OCR_BUDGET_S = 120.0


def _word_table_payload(cfg):
    """敏感词表的生效口径（面板 / 一键自检用）。

    两个来源必须分开，混在一起就看不见故障：
      · `configured` / `regex_words`：**配置里写了多少**（本进程就能算）；
      · `engine_count` / `issues`：**引擎里真正生效几个、哪些词被跳过**
        （只有 mitmdump 进程知道，经 engine-runtime.json 传出来）。
    只报配置词数的话，「整张词表编译失败 -> 全部词失效」看起来和正常一模一样，
    而用户侧表现是「脱敏突然什么都不打码了」。
    """
    out = {"configured": 0, "regex_words": 0, "engine_count": None,
           "issues": {}, "engine_stale": True}
    try:
        raw_words = []
        for _label, v in (cfg.get("sensitive") or {}).items():
            if isinstance(v, dict):
                raw_words.extend(str(w) for w in (v.get("words") or []))
            elif isinstance(v, (list, tuple)):
                raw_words.extend(str(w) for w in v)
        raw_words.extend(str(w) for w in (cfg.get("custom_words") or {}))
        uniq = {w for w in raw_words if w}
        out["configured"] = len(uniq)
        out["regex_words"] = len([w for w in uniq if w.startswith("re:")])
    except Exception:
        pass
    try:
        eng = _read_engine_metrics()
        wt = eng.get("word_table") if isinstance(eng, dict) else None
        if isinstance(wt, dict):
            out["engine_count"] = wt.get("count")
            issues = wt.get("issues")
            if isinstance(issues, dict):
                # 词本身是用户自己写的配置内容（正则/关键词），不含任何请求原文
                out["issues"] = {str(k)[:120]: str(v)[:200]
                                 for k, v in list(issues.items())[:20]}
            out["engine_stale"] = bool(eng.get("stale"))
    except Exception:
        pass
    return out


def _ner_status_payload(cfg):
    """语义实体识别（NER）的开关与可用性（面板/健康检查用）。

    只看文件与**已记录的错误**，不主动加载模型（98MB，不能挂在状态轮询里）。
    开启但不可用时必须给出原因：否则用户只看到「开了没效果」，无从归因。
    """
    enabled = bool((cfg or {}).get("ner_enabled", False))
    info = {"enabled": enabled, "available": False, "initialized": False, "reason": "",
            "skips": {}}
    try:
        import ner_engine
        backend = ner_engine.set_backend(_normalize_ner_backend((cfg or {}).get("ner_backend")))
        info["backend"] = backend
        info["requested_backend"] = getattr(ner_engine, "_REQUESTED_BACKEND", backend)
        info["backend_fallback"] = str(getattr(ner_engine, "_BACKEND_FALLBACK", "") or "")
        info["backends"] = ner_engine.list_backends()
        info["install"] = ner_engine.install_status()
    except Exception:
        info["backend"] = _normalize_ner_backend((cfg or {}).get("ner_backend"))
        info["backends"] = []
    # P0-a：单请求预算上限（秒）与环境变量硬覆盖标志。
    # 面板必须看得到**实际生效的是多少**：配置里写着 30 却被环境变量钉在 10，
    # 不显示的话用户会以为「改了没生效」。
    try:
        info["req_budget_s"] = float((cfg or {}).get("ner_req_budget_s") or 10.0)
    except (TypeError, ValueError):
        info["req_budget_s"] = 10.0
    info["budget_env_override"] = bool(
        (os.environ.get("MASKIT_NER_REQ_BUDGET_S") or "").strip())
    try:
        import ner_engine
        st = ner_engine.status()
        info["available"] = bool(st.get("available"))
        info["initialized"] = bool(st.get("initialized"))
        # 跳过计数必须透出（审计 M7）：`budget_exhausted` / `deadline` / `inference_failed`
        # 这些（以及 0.6.1 前的历史键 `too_long`）「开了 NER 但这段没做识别」的原因此前只写进程日志，
        # 界面上完全看不出——用户看到的是「开了 NER，长文本全跳过」却无从归因。
        # 计数是纯整数，不含任何原文，可以安全下发。
        skips = st.get("skips")
        if isinstance(skips, dict):
            info["skips"] = {str(k): int(v) for k, v in skips.items()}
        # C-2：缓存冷热计数（本进程视角；**代理链路**的真值在 engine-runtime.json，
        # 由 /api/engine/metrics 出口）。放在这里是为了让设置页能看出"开了 NER
        # 却没事干"（miss 恒为 0）与"一直在冷推"（hit_rate 近 0）的区别。
        try:
            cs = ner_engine.cache_stats()
            info["cache"] = {k: cs.get(k) for k in ("hit", "miss", "hit_rate")}
        except Exception:
            pass
        # 治理器快照（批次 8）：实际并发 / 预算口径与容量 / 生效核数与 ONNX 线程数。
        # 「CPU 怎么又满了」第一步就是核对这几个数与本机可用核数是否对得上 ——
        # 旧口径下 2 核容器会按宿主 16 核配（并发 2 + 4 个 ONNX 线程 + 按核数给的预算）。
        try:
            gov = ner_engine.governor_status()
            info["governor"] = {k: gov.get(k) for k in (
                "concurrency", "budget_ms_per_s", "budget_unit", "cpu_cores",
                "cpu_threads", "bucket_tokens_ms", "skipped_throttled",
                "skipped_sem_timeout", "wait_ms_total", "wait_ms_max")}
        except Exception:
            pass
        if enabled:
            if not info["available"]:
                # 原因必须**可区分且可行动**（2026-11-02 修）。
                # 此前不管缺什么一律报「模型文件缺失」，而真实原因可能是依赖没装
                # （实测日志：`初始化失败：No module named 'tokenizers'`）——
                # 按那句话去查模型文件永远修不好。
                missing_deps = st.get("missing_deps") or []
                if missing_deps:
                    info["reason"] = (
                        "缺少推理依赖：%s（客户端安装包应自带；若为源码/容器部署请安装 "
                        "requirements-dev.txt）" % "、".join(missing_deps))
                    info["reason_code"] = "ner_deps_missing"
                    info["missing_deps"] = list(missing_deps)
                else:
                    info["reason"] = "模型文件缺失（后端 %s，请在设置页下载；目录 %s）" % (
                        info.get("backend"), st.get("model_dir"))
                    info["reason_code"] = "ner_model_missing"
            elif st.get("last_error"):
                info["reason"] = str(st.get("last_error"))
                info["reason_code"] = "ner_init_failed"
            elif st.get("initialized"):
                # 开着、能用、已加载：给一句明确确认（否则用户只能猜“开了到底有没有效”）
                info["reason_code"] = "ner_ready"
    except Exception as e:
        if enabled:
            info["reason"] = f"NER 模块不可用：{type(e).__name__}"
    return info


def _sweep_throttled(tr):
    """锁内调用：≥10s 才真正跑一次 `tr._sweep`，防 restore 每 chunk 全表扫。

    `tr` **必须由端点传入**（端点在函数内局部 import 的模块对象，模块级 helper
    看不到）——早期版本在这里直接写 `tr._sweep()` 是 NameError，会被端点的
    `except Exception` 吞掉后恒返回 (A) 阻断，而 (A) 不熔断，等于网页全站持续
    网络错误。抽 helper 时先查作用域。
    """
    global _EXT_LAST_SWEEP
    now = time.monotonic()
    if now - _EXT_LAST_SWEEP > _EXT_SWEEP_INTERVAL:
        tr._sweep()
        _EXT_LAST_SWEEP = now


@app.get("/api/ext/ping")
def api_ext_ping():
    """扩展存活探针：SW 每 60s 调一次，拿版本 / 开关 / 累计计数。"""
    return jsonify({"ok": True, "version": __version__,
                    # 协议版本：扩展侧比对本字段以发现「契约不兼容」
                    # （拿 version 比没用，见 EXT_PROTOCOL_VERSION 的注释）
                    "ext_protocol": EXT_PROTOCOL_VERSION,
                    "block_when_down": bool(_ext_cfg().get("ext_block_when_engine_down")),
                    "record_events": bool(_ext_cfg().get("ext_record_events", True)),
                    # 图片/文档 OCR 脱敏能力是否开启。扩展必须先问再上传：
                    # 关着时如果仍把整张图的 base64 发给引擎，纯属白跑一趟
                    # （本地往返 + 双倍 base64 内存），而结果恒为“未处理”。
                    "multimodal": bool(_ext_cfg().get("multimodal_vision", False)),
                    # **真正能不能脱敏**：开关开着但 OCR 组件没装/不可用时是 False。
                    # 扩展只认这一个——否则"开关开着、组件没装"会让每张图都被 503 打断。
                    "vision_ready": _vision_ready(),
                    "token_rejects": _ext_token_reject_summary(),
                    "stats": dict(_EXT_STATS)})


@app.post("/api/ext/warn")
def api_ext_warn():
    """扩展上报：**URL 命中对话白名单，但 body 的 content-type 不在可打码集合内**。

    这是本系统唯一一类「无感知漏脱敏」：用户以为内容被保护，实际原样明文出网。
    扩展侧 `bridge-main.js` 在 `isUrlMaskable && !isMaskableBody` 时上报，这里复用
    `transparent._emit_skip` 的事件通道（reason=`unsupported_content_type`），
    让它在事件页可见、可筛选，而不是无声消失。

    2026-12-16 扩了第二个用途：扩展侧**打码失败**（超时/引擎不在/token 失效）时也走
    这里上报（reason 取白名单值，`blocked=true` 表示这次请求已被扩展阻断、未上行）。
    此前打码失败既不阻断也不留痕 —— 「偶发漏明文」在事件页上完全无迹可循。

    只在**本端点内**做 10s 去重，不改 `transparent._emit_skip` 的去重集合：
    那条函数属于核心代理链路，本次改动不碰它。

    只收元数据（host / 上游 path / content-type / reason），**不收正文**：这个链路的意义恰恰是
    「我们没能处理它」，把正文收进来等于把已经漏出去的明文再抄一份进 SQLite。
    """
    try:
        data = request.get_json(force=True, silent=True) or {}
        host = str(data.get("host") or "")[:120]
        path = str(data.get("path") or "")[:200]
        ct = str(data.get("content_type") or "")[:80]
        # `reason` / `blocked` 来自扩展侧 handleMaskAnomaly（打码失败上报）。
        # 白名单强制：payload 源自页面上下文（不可信），不在白名单的一律归 `unknown`，
        # 免得页面往事件库里注入任意字符串。缺省（老调用方）保持 unsupported_content_type。
        reason = str(data.get("reason") or "")[:40]
        if reason not in _EXT_WARN_REASONS:
            reason = "unsupported_content_type" if not reason else "unknown"
        blocked = bool(data.get("blocked"))
        key = (host, path, ct, reason, blocked)
        now = time.time()
        if now - _ext_warn_seen.get(key, 0) < 10:
            return jsonify({"ok": True, "deduped": True})
        _ext_warn_seen[key] = now
        if len(_ext_warn_seen) > _EXT_WARN_MAX:
            # 先清过期项；**仍超限就按时间戳淘汰最旧的**，保证严格有界。
            # 旧实现只删 >60s 的条目：60s 内灌进 200+ 个不同 key 就永不回收，
            # 每个新 key 还会写一条 SQLite 事件。
            for k in [k for k, ts in _ext_warn_seen.items() if now - ts > 60]:
                _ext_warn_seen.pop(k, None)
            overflow = len(_ext_warn_seen) - _EXT_WARN_MAX
            if overflow > 0:
                for k, _ts in sorted(_ext_warn_seen.items(), key=lambda kv: kv[1])[:overflow]:
                    _ext_warn_seen.pop(k, None)
        if _ext_cfg().get("ext_record_events", True):
            import transparent as tr
            if blocked:
                # 真拦了必须记 BLOCK：请求**没有上行**，与「原样直通」在事件页上是
                # 两件事，写成 PASS 会让用户以为内容已经明文发出去了。
                # 归因按 reason 分（2026-12-16）：超时（引擎可达但慢）与「引擎不可用、
                # 按用户开关阻断」是两回事，写死「超时」会把后者记成事实错误。
                if reason in ("engine_unreachable", "engine_down_window"):
                    _bsrc = "ext_unreachable"
                    _msg = ("引擎不可用且已开启「引擎不可用即阻断」，"
                            "本次请求已在浏览器侧阻断、未上行")
                elif reason == "engine_timeout":
                    _bsrc = "ext_timeout"
                    _msg = ("扩展链路打码未在预算内完成（引擎可达但未返回），"
                            "已在浏览器侧阻断、未上行")
                elif reason == "engine_unauthorized":
                    _bsrc = "engine"
                    _msg = ("引擎拒绝了扩展请求（令牌失效或面板已关闭扩展桥），"
                            "按「引擎不可用即阻断」已在浏览器侧阻断、未上行")
                else:
                    _bsrc = "engine"
                    _msg = "扩展链路打码失败，已在浏览器侧阻断、未上行"
                _emit_ext_block(reason, "", decision="blocked", block_source=_bsrc,
                                report_reason=reason, msg=_msg,
                                host=host, method="POST", path=path or "/ext/warn")
            else:
                # force=True：与「已配置客户端」同一条可见性通道，保证这条不会被静默丢弃。
                tr._emit_skip(host=host, method="POST", path=path or "/ext/warn",
                              reason=reason, content_type=ct,
                              force=True)
        return jsonify({"ok": True})
    except Exception as e:
        # 可观测性失败绝不能反噬请求本身：只记异常类型名，不记 message（可能带正文片段）。
        try:
            _emit_log(f"[panel] ext warn 失败: {type(e).__name__}")
        except Exception:
            pass
        return jsonify({"ok": False, "error": "engine_error"})


def _emit_ext_block(reason, sid, needles=None, decision="blocked", leaked=None,
                    msg=None, block_source="egress", report_reason="pipeline_error",
                    host="", method="", path=""):
    """扩展链路阻断/告警事件（与代理链路的 `_emit(...)` 同口径）。

    为什么单独一个函数：扩展链路没有 mitmproxy 的 `flow`，`_emit` 需要的
    host/method/path/source 都得自己造；把造法集中一处，免得两个阻断点
    （egress_verify / 将来其它）各写一份、字段慢慢漂移。
    2026-12-16 补齐：`host` / `method` / `path` 由调用方显式传入（此前三个字段
    一直缺失，扩展阻断事件在事件页站点列为空、按站点筛不出来）。空串则不落该键，
    避免历史调用方凭空多出空字段。

    `decision` 必须如实区分（2026-10-26 用户第一准则）：`blocked` = 真的没上行，
    `flagged` = 只记录、请求照常上行。写成同一个值会让用户以为请求被拦了。
    **事件类型同样如实区分（2026-12-14）**：`flagged` 记 `EGRESS_NOTE`，
    只有 `blocked` 才是 `BLOCK`。

    `msg` / `block_source` / `report_reason` 是后加的（图片多模态脱敏需要不同的
    文案和归因码），默认值保持 egress 复检的原行为——调用方不传就一字不变。
    """
    try:
        import transparent as tr
        _blocking = decision == "blocked"
        # 事件类型跟着处置形态走（2026-12-14）：`flagged` 是「仅记录、请求照常上行」，
        # 记成 BLOCK 会让列表整片红色「阻断」并把 alerts 抬高；真拦才用 BLOCK。
        _type = "BLOCK" if _blocking else "EGRESS_NOTE"
        # `report_for_skip` **已经带 `decision`**（它自己算一份）。所以这里的
        # `decision` 只能叠在后面覆盖它 —— 两个位置都传关键字会撞成
        # `TypeError: got multiple values`，被下面的 `except` 吞掉，事件根本不落库
        # （实测：改成 flagged 后 test_block_is_logged 直接红，就是因为这个）。
        _report = inspection.report_for_skip(reason=report_reason, blocked=_blocking)
        _where = {}
        if host:
            _where["host"] = host
        if method:
            _where["method"] = method
        if path:
            _where["path"] = path
        tr._emit(
            _type,
            ingress="ext",
            sid=sid,
            reason=reason,
            block_source=block_source,
            count=len(needles or []),
            **(({"leaked": leaked}) if leaked else {}),
            msg=(msg or ("脱敏后仍能匹配到本次登记的原文，已在本机阻断（扩展链路）"
                         if _blocking else
                         "脱敏后仍能匹配到本次登记的原文（仅记录，请求照常上行，扩展链路）")),
            **{**_report, "decision": decision},
            **_where,
        )
    except Exception as e:
        # 阻断/复检本身已按 fail-closed 语义返回给调用方，这里丢的只是「为什么被拦」
        # 的事件留痕——吞掉等于事件页无痕（红线：阻断必须留痕）。
        # 只记异常类型不记 message：message 可能带正文片段，而诊断包会带走 engine.log。
        try:
            if _DIAG_LOG_ENABLED:
                _persist_diag_line("[panel] ext block event emit failed: %s" % type(e).__name__)
        except Exception:
            pass


@app.post("/api/ext/mask")
def api_ext_mask():
    """扩展请求体打码。sid 由**服务端**签发（客户端不能指定）。"""
    # 体积闸门必须**先于**任何读体动作（`get_json` 会把流完整读进内存）。
    # ⚠️ 只判 `content_length` 是不够的：无 `Content-Length` 时它是 None，
    # `(None or 0) > LIMIT` 判成 `0 > LIMIT` = False ——**闸门被整个绕过**
    # （实测 werkzeug：`Transfer-Encoding: chunked` → content_length is None）。
    # 所以显式分块也一律拒绝。扩展侧发的是字符串体、恒带 Content-Length，
    # 因此这条只会挡刻意分块的调用方，不影响正常链路。
    # 注：若将来需要「对任意 framing 都强制生效」，正解是 `MAX_CONTENT_LENGTH`
    # + 一个返回 `blocking:true` 的 413 errorhandler——**两者必须同时加**：
    # 只加前者会拿到 Flask 的 HTML 413 页，扩展按「无 blocking」归进 (B) 默认桶，
    # 于是超限体变成「未脱敏直通」，比现状更危险。
    if (request.content_length or 0) > _EXT_MAX_BODY or request.headers.get("Transfer-Encoding"):
        # §H4(b)：与代理链路同口径的可归因错误体（含 hint、blocking 与统一检测口径）。
        _ext_hint = ("请求体 %d 字节，超过单条上限 %d 字节，已在本机阻断、未上行；请缩小后重试。"
                     % (request.content_length or 0, _EXT_MAX_BODY))
        return jsonify({"ok": False, "error": "payload_too_large", "blocking": True,
                        "limit_bytes": _EXT_MAX_BODY, "hint": _ext_hint,
                        **inspection.report_for_skip(reason="request_too_large", blocked=True)}), 413
    data = request.get_json(force=True, silent=True) or {}
    text = data.get("text")
    if not isinstance(text, str) or not text:
        return jsonify({"ok": False, "error": "bad_request", "blocking": True}), 400
    sid = "ext:" + secrets.token_hex(8)          # 服务端生成，客户端不能指定
    t0 = time.perf_counter()
    try:
        import transparent as tr
        # `force=True` 是**故意**的，别为了“省开销”改成非 force：本端点是每请求一条的
        # 热路径，但实测全量重载仅 209µs（mtime 短路 41µs，差 0.17ms，占单次 mask <5%），
        # 换来的是「每次 mask 都按最新配置确认」的硬语义（tests/test_ext_bridge.py::
        # test_t13_config_ttl_is_the_injection_point 守这条）。不需要 `_EXT_LOCK`：
        # transparent 的重载自己加锁，且它读的是自己的配置文件（不碰 panel 的 cfg_lock）。
        tr._maybe_reload(force=True)
        with _EXT_LOCK:
            _sweep_throttled(tr)
            # 显式建会话：mask() 内部虽会懒建，但懒建**只在真有字符串叶子被扫描时**
            # 才发生——纯协议体或整棵命中 skip 规则时 sessions[sid] 根本不存在，
            # 下面的 s["inflight"] = True 就写在随即被丢弃的临时 dict 上，
            # inflight 保护从未生效，_sweep 按 TTL 回收会话后响应回来查不到 rev
            # → 占位符泄漏。demo 端点与代理路径都先显式建会话，这里对齐。
            # 注意**不传 source**：会话的 source 是「客户端 peer 信息」
            # （transparent._client_source → {client, client_host, client_port}），
            # 扩展链路没有 mitmproxy flow；塞 {"kind": "ext"} 只会被 _emit_skip /
            # _emit_restore_summary 的 **source 摊成 payload 里一个孤立的 kind 键。
            # 入口维度改用事件字段 ingress（与 source 正交）。
            tr._new_session(sid)
        # ↓↓↓ 以下到 `_EXT_STATS` 之前**不持锁**：这是本端点唯一的重活（B-6）
        # 给本链路的语义识别开**总**预算（与代理链路同口径，见 transparent._ner_req_budget）。
        # 本端点此前**完全没有**总预算：`ner_engine.CALL_BUDGET_S` 只管单次调用，
        # 而一个请求体里有多少个字符串叶子是没有上限的 —— 大 body 会按秒级占住
        # Flask 工作线程，而扩展侧 HTTP 超时更短，用户看到的就是「网页请求失败」。
        with tr._ner_doc_budget(tr._ner_req_budget(len(text.encode("utf-8")))):
            masked = tr.mask_body(text, sid)
        # ── 出口前复检（与代理链路同口径，2026-10-25 补齐）───────────────
        # 为什么扩展链路**更**需要这道网：它是明文直通的（`ext_block_when_engine_down`
        # 默认 false），一旦脱敏漏了，扩展侧不会像代理那样有 fail-closed 兜底。
        # 之前只接了代理链路，扩展用户等于少一层保护 —— 两条链路的保护必须同口径，
        # 否则「同一个 body 走两条链路结果不同」正是本仓反复踩过的坑。
        with _EXT_LOCK:
            _sess_now = dict(tr.sessions.get(sid) or {})
        # needle 只取本轮新增（与代理链路同口径，见 `_mask_egress_needles` 注释）
        _needles = tr._mask_egress_needles(
            _sess_now.get("fwd") or {}, _sess_now.get("labels") or {},
            _sess_now.get("new_orig") or set(),
        )
        if _needles and tr._mask_egress_verify(masked, _needles, sid):
            # 与代理链路**同一条准则**（2026-10-26 用户第一准则）：默认只记录、
            # 不阻断。扩展链路是明文直通的，阻断它同样会把用户的网页工具链打停；
            # 而残留大概率是规则主动放过的正常输出。
            _blocking = bool(getattr(tr, "_MASK_EGRESS_BLOCK", False))
            _leaked = tr._leaked_values(
                masked, _needles, _sess_now.get("labels") or {})
            _emit_ext_block("egress_verify", sid, _needles,
                            decision="blocked" if _blocking else "flagged",
                            leaked=_leaked,
                            host=str(data.get("host") or "")[:120],
                            method="POST", path="/ext/mask")
            if _blocking:
                return jsonify({
                    "ok": False,
                    "error": "egress_unmasked",
                    "blocking": True,
                    "hint": "脱敏后仍能匹配到本次登记的原文，已在本机阻断、未上行；"
                            "这是引擎缺陷，请提交反馈并附诊断包。",
                    **inspection.report_for_skip(reason="pipeline_error", blocked=True),
                }), 503
        # ── per-kind `block` 三态（与代理链路同口径，2026-10-25 补齐）─────
        # 取走即清（请求级语义，见 `transparent._take_rule_block` 的注释）。
        _blk, _blocked_labels = tr._take_rule_block(sid)
        if _blk:
            _emit_ext_block("rule_action_block", sid, _blocked_labels,
                            host=str(data.get("host") or "")[:120],
                            method="POST", path="/ext/mask")
            return jsonify({
                "ok": False,
                "error": "rule_blocked",
                "blocking": True,
                "labels": _blocked_labels,
                "hint": "命中类型的处理方式被设为「拦截」，已在本机阻断、未上行。"
                        "可在 设置 → 敏感词 → 内置规则 里改回「脱敏」。",
                **inspection.report_for_skip(reason="pipeline_error", blocked=True),
            }), 503
        # 本轮降级（有空叶子没走 NER）：随响应回给扩展，并写进下面的 MASK 事件
        ner_skips = tr._ner_skips_of_this_round()
        # 严格模式闸门（§B3，与代理链路同口径）：本轮出现 degraded 类降级即阻断、不放行。
        if getattr(tr, "NER_REQUIRE_COMPLETE", False) and inspection.has_blocking_reason(ner_skips):
            _strict_codes = sorted(c for c in ner_skips if ner_skips.get(c))
            _strict_report = inspection.build_report(
                decision=inspection.DECISION_BLOCKED,
                reasons=dict(ner_skips, semantic_incomplete=1),
                failed=True,
            )
            _emit_ext_block(
                "semantic_incomplete", sid,
                decision="blocked", block_source="engine",
                report_reason="semantic_incomplete",
                msg=("严格模式：本次语义检测未完整执行（%s），已阻断，未上行（扩展链路）"
                     % ", ".join(_strict_codes)),
                host=str(data.get("host") or "")[:120],
                method="POST", path="/ext/mask",
            )
            with _EXT_LOCK:
                tr._drop(sid)
            return jsonify({
                "ok": False,
                "error": "semantic_incomplete",
                "blocking": True,
                "hint": "已开启「语义检测必须完整」，本条未上行。请稍后重试，或在面板关掉该开关。",
                **_strict_report,
            }), 503
        with _EXT_LOCK:
            s = tr.sessions[sid]
            items = tr._mask_event_items(sid)
            if ner_skips:
                s["ner_skips"] = ner_skips
            s["inflight"] = True
            _EXT_STATS["mask"] += 1              # += 是读改写三步，必须在锁内
            # 签名块豁免计数（本轮）：取走即清零，与代理路径同语义
            _signed = tr._take_signed_skips(sid)
            # 媒体/内联二进制豁免计数：同口径取走（扩展链路 mask_body 走 _mask_tree，
            # 同样会命中图片/文件字段）。
            _media = tr._take_media_skips(sid)
            # 图片像素打码张数：扩展的文本请求里也可能带 data URL 图片（_mask_tree 同一个钩子），
            # 必须一并取走——否则它会留在会话里，串到下一次代理请求的计数上。
            # 7 元组（M1 起）：后两项是"按片降级"与"整图省略"计数，扩展链路口径与代理一致。
            (_vision, _vision_verified, _vision_lines, _vision_covered, _vision_ms,
             _vision_degraded_tiles, _vision_placeholder) = tr._take_vision_masks(sid)
        hit_count = len(s.get("last_hits") or set())
        # 统一检测口径（§B4）：扩展链路与代理路径**同源**，否则扩展用户永远只看到“0 命中”
        _report = inspection.report_for_mask(changed=bool(hit_count) or _vision > 0,
                                             ner_skips=ner_skips,
                                             signed_skipped=_signed,
                                             media_skipped=_media)
        # 仅当真实命中敏感词并发生打码时才产生 MASK 事件，彻底消除大量 0 命中的空白噪声日志。
        # 例外：本轮发生语义识别降级时即使 0 命中也要记 —— 降级意味着「本该识别出人名/
        # 机构/地址的文本没被识别」，而这恰好是最可能漏码的情形，不记就等于静默降级。
        if s.get('verification') or _verification_ext_window_active() or (_ext_cfg().get("ext_record_events", True) and (hit_count > 0 or ner_skips or _vision)):
            # dialog / req_preview 落库前必须过凭据清洗（审计 B1）。
            # 这两个字段是**客户端原始请求体**，`items` 里凭据类只有 digest+preview，
            # 但同一行 payload 的 dialog 会把 API Key 原文一起写进 SQLite ——
            # 违反「凭据类永远无法从 SQLite 回溯」这条硬约束。
            # 必须先在完整 text 上执行双重凭据清洗（会话已知凭据 + 形态正则），再做长度截断；
            # 严禁先截断再清洗，否则跨越 4000/800 边界的凭据会因正则特征破损而留下半截明文残片。
            # 清洗只针对**凭据形态**：普通 PII（手机号/身份证/姓名）的原文照旧保留，
            # 详情弹窗的「脱敏 ↔ 原文」对照能力不受影响。
            scrubbed_dialog = tr._redact_credentials(tr._redact_session_credentials(text, s))
            _warned_n, _warned_labels = tr._take_warned(sid)
            _known_n = tr._take_known_hits(sid)
            _egress_skipped, _egress_skip_reason = tr._take_egress_skip(sid)
            tr._emit("MASK", ingress="ext", sid=sid,
                     count=hit_count,
                     new_count=len(s.get("new_orig") or set()),
                     items=items, host=str(data.get("host") or ""), path="/ext/mask",
                     dialog=scrubbed_dialog[:4000],
                     req_preview=scrubbed_dialog[:800],
                     mask_ms=round((time.perf_counter() - t0) * 1000, 1),
                     # 置位判据与代理链路同源（只认 degraded 类）：扩展用户看到的
                     # 黄色告警不能比代理链路宽——两处口径漂了就是同一个 bug 的两张脸。
                     **({"ner_truncated": True, "ner_skip_reasons": ner_skips}
                        if inspection.degraded_reasons(ner_skips) else {}),
                     **(({"signed_blocks_skipped": _signed} if _signed else {})),
                     # 媒体整块豁免计数（与代理链路同字段名）：扩展链路也要看得见
                     **(({"media_skipped": _media} if _media else {})),
                     # 图片像素打码张数（与代理链路同字段名）。
                     # `vision_covered` = 其中触发兜底遮盖的张数（定位不全的失败块/条带/说明图），
                     # `vision_ms` = 图片总耗时：扩展用户排障时不能只看 mask_ms 总量。
                     **(({"vision_masked": _vision} if _vision else {})),
                     **(({"vision_covered": _vision_covered} if _vision_covered else {})),
                     **(({"vision_ms": _vision_ms} if _vision_ms else {})),
                     # 按片降级/整图省略（M1）：与代理链路同字段名，扩展用户也要看得见
                     **(({"vision_degraded_tiles": _vision_degraded_tiles}
                        if _vision_degraded_tiles else {})),
                     **(({"vision_placeholder": _vision_placeholder}
                        if _vision_placeholder else {})),
                     # warn 三态（B-4）：与代理链路同口径，取走即清
                     **(({"warned": _warned_n, "warned_labels": _warned_labels}
                        if _warned_n else {})),
                     **({"known_hits": _known_n} if _known_n else {}),
                     **({"egress_skipped": True, "egress_skip_reason": _egress_skip_reason}
                        if _egress_skipped else {}),
                     **_report)
        return jsonify({"ok": True, "masked_text": masked, "sid": sid,
                        **({"ner_skipped": ner_skips} if ner_skips else {}),
                        **_report})
    except Exception as e:
        # (A) 类：引擎明确失败 → 无条件阻断（红线 2），无开关。
        # 失败路径**必须留一条日志**，否则用户只看到「网页全站请求失败」、事件页
        # 一片空白，无从归因（R14）。这一支恰好包含 `import transparent` 失败——
        # panel 进程能否 import transparent 取决于它跑在哪个解释器。
        # `_emit_log` 只依赖 panel 自己的环形缓冲，不依赖 transparent，任何情况下可用。
        # 只记异常**类型名**、不记 message：message 可能带请求正文片段，而 log_buf
        # 会被 `_diagnostics_payload` 收进诊断包，等于把 PII 写进诊断包。
        try:
            _emit_log(f"[panel] ext mask 失败: {type(e).__name__}")
        except Exception:
            pass
        return jsonify({"ok": False, "error": "engine_error", "blocking": True}), 503


def _make_minimal_xlsx(lines):
    """纯标准库生成极简合规 .xlsx (SpreadsheetML) 字节流。"""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">\n'
            '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>\n'
            '  <Default Extension="xml" ContentType="application/xml"/>\n'
            '  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>\n'
            '  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>\n'
            '</Types>'
        ))
        zf.writestr("_rels/.rels", (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
            '  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>\n'
            '</Relationships>'
        ))
        zf.writestr("xl/_rels/workbook.xml.rels", (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
            '  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>\n'
            '</Relationships>'
        ))
        zf.writestr("xl/workbook.xml", (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">\n'
            '  <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>\n'
            '</workbook>'
        ))
        sheet_rows = []
        for r_idx, line in enumerate(lines, 1):
            cells = line.split("\t") if "\t" in line else [line]
            c_xml = []
            for c_idx, cell_val in enumerate(cells, 1):
                col_letter = chr(64 + c_idx) if c_idx <= 26 else "A"
                escaped = cell_val.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                c_xml.append(f'<c r="{col_letter}{r_idx}" t="inlineStr"><is><t>{escaped}</t></is></c>')
            sheet_rows.append(f'<row r="{r_idx}">{"".join(c_xml)}</row>')
        zf.writestr("xl/worksheets/sheet1.xml", (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
            f'  <sheetData>{"".join(sheet_rows)}</sheetData>\n'
            '</worksheet>'
        ))
    return out.getvalue()


def _convert_and_mask_legacy_office(raw_bytes: bytes, ext: str, sid: str, tr):
    """旧版 Office (.doc / .xls) 兜底转码：**有损重建，默认关闭**。

    仅当用户在设置里显式打开 `ext_convert_legacy_office` 时才会走到这里。它不是
    格式转换：只有“从二进制里捞可读字符串 → 塞进手写极简 OOXML”两步，图片、表格
    结构、样式、公式、多 sheet、批注、页眉页脚全部丢失，且二进制碎片会被一并当成
    正文捞进去（实测正文中出现整段乱码）。保留实现是为了给“确实只关心纯文本、
    且能接受格式尽失”的用户留一个显式开关，绝不能当作默认安全能力。

    Returns:
        (masked_bytes, hits)。注意 hits == 0（无任何敏感信息）时**也会返回重建后的
        字节**，即调用方拿到的是一个已被改写的文件——这与 OOXML 路径
        `if total_hits == 0: return raw_bytes, 0` 的“无命中绝不动文件”原则相反。
    """
    text_lines = []
    # 1. 优先提取 UTF-16LE 文本段落（Word/Excel 经典编码）
    try:
        u16 = raw_bytes.decode('utf-16le', errors='ignore')
        for part in re.split(r'[\r\n\x00-\x08\x0b\x0c\x0e-\x1f]+', u16):
            part = part.strip()
            if len(part) >= 2 and any('\u4e00' <= c <= '\u9fff' or c.isalnum() for c in part):
                text_lines.append(part)
    except Exception:
        pass

    # 2. 补充提取 UTF-8 / GBK / ASCII
    try:
        u8 = raw_bytes.decode('utf-8', errors='ignore')
        for part in re.split(r'[\r\n\x00-\x08\x0b\x0c\x0e-\x1f]+', u8):
            part = part.strip()
            if len(part) >= 2 and any('\u4e00' <= c <= '\u9fff' or c.isalnum() for c in part):
                if part not in text_lines:
                    text_lines.append(part)
    except Exception:
        pass

    if not text_lines:
        return raw_bytes, 0

    hits = 0
    masked_lines = []
    for line in text_lines:
        m = tr.mask_body(line, sid)
        if m != line:
            hits += 1
        masked_lines.append(m)

    # 若是 .xls 表格，生成合规的 .xlsx 结构；若是 .doc 文档，生成合规的 .docx 结构
    if ext == "xls":
        return _make_minimal_xlsx(masked_lines), hits

    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        content_types = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">\n'
            '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>\n'
            '  <Default Extension="xml" ContentType="application/xml"/>\n'
            '  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>\n'
            '</Types>'
        )
        zf.writestr('[Content_Types].xml', content_types)
        rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
            '  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>\n'
            '</Relationships>'
        )
        zf.writestr('_rels/.rels', rels)
        body_xml = []
        for p in masked_lines:
            escaped = p.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            body_xml.append(f'<w:p><w:r><w:t>{escaped}</w:t></w:r></w:p>')
        doc_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">\n'
            f'  <w:body>{" ".join(body_xml)}</w:body>\n'
            '</w:document>'
        )
        zf.writestr('word/document.xml', doc_xml)
    return out.getvalue(), hits


def _pad_zip_to_size(zip_bytes: bytes, target_size: int) -> bytes:
    """利用标准 ZIP 尾部 EOCD 注释字段填充，将 ZIP 文件无损对齐到目标字节大小。"""
    if len(zip_bytes) >= target_size:
        return zip_bytes
    diff = target_size - len(zip_bytes)
    eocd_pos = zip_bytes.rfind(b"PK\x05\x06")
    if eocd_pos == -1 or len(zip_bytes) - eocd_pos < 22:
        return zip_bytes
    existing_comment_len = int.from_bytes(zip_bytes[eocd_pos + 20:eocd_pos + 22], "little")
    new_comment_len = existing_comment_len + diff
    if new_comment_len > 65535:
        return zip_bytes
    return (
        zip_bytes[:eocd_pos + 20] +
        new_comment_len.to_bytes(2, "little") +
        zip_bytes[eocd_pos + 22:eocd_pos + 22 + existing_comment_len] +
        (b" " * diff)
    )


# Office 压缩包里存放图片的目录。只做**前缀**判断，扩展名交给 visual_redactor：
# 矢量图(EMF/WMF)也得走到遮盖逻辑，否则它们会被当成「没有图片」静默放过。
_MEDIA_PREFIXES = ("word/media/", "ppt/media/", "xl/media/")


class _ExtImageBlocked(Exception):
    """文档内嵌图片没能完成本机扫描/遮盖。

    为什么用异常而不是返回值：`mask_ooxml_bytes` 的返回值里没有「失败位」，
    而加一个会让所有调用点（含 tests/test_benchmark_matrix.py）都要判；
    这里失败就意味着**整份文档作废**，抛出最不容易被漏掉。
    端点捕获后回 503 + `blocking:true`——扩展侧见到 blocking 才阻断，
    回一个不带它的失败会被归进 (B) 默认桶（= 原文件照发）。
    """

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = str(reason or "") or "engine_error"


# 阻断原因的处置提示：用户看到的必须是「我该做什么」，不是错误码。
_VISUAL_BLOCK_HINTS = {
    "ocr_unavailable": "本机 OCR 服务未就绪（默认 127.0.0.1:8082）。启动它后重试，"
                       "或在设置里关闭「图片内嵌文字脱敏」。",
    "ocr_timeout": "OCR 服务响应超时。重试一次，或关闭「图片内嵌文字脱敏」。",
    "ocr_not_loopback": "OCR 服务地址必须是本机环回地址（100% 本地脱敏红线）。若确定那台主机是你自建的、"
                        "且接受原图送到那里，在 config.json 里把 `ocr_allow_remote` 设为 true。",
    "ocr_truncated": "图片/文档里的文字超过单次 OCR 上限，已阻断；请拆分后重试。",
    "geometry_unavailable": "能识别到文字但拿不到位置，无法局部打码（不假装打过）。",
    "animated_image_unsupported": "动图只能扫到第一帧，其余帧可能带敏感信息，已阻断；请改传静态截图。",
    "image_metadata_unwritable": "图片的附加信息（拍摄参数/描述等）无法在替换敏感值后写回，已阻断；可另存为新图片后重试。",
    "pdf_hidden_content_unreadable": "PDF 的注释/表单/文档信息无法解析，已阻断；可用阅读器「另存为」后重试。",
    "pillow_missing": "引擎缺少图片处理依赖（Pillow），请升级/重装客户端。",
    "ocr_budget_exhausted": "文档内的图片/页过多，超出单次处理预算；请拆分后重试。",
    "pdf_unreadable": "PDF 无法解析（可能已加密或已损坏），已阻断。若需要处理，请先解除密码保护。",
    "pdf_encrypted": "PDF 有密码保护，无法在本机扫描；请先解除密码再上传。",
    "pdf_too_many_pages": "PDF 页数超出单次处理上限；请拆分后重试。",
    "pdf_pixel_budget": "PDF 页面尺寸/数量过大，超出内存预算；请拆分后重试。",
    "pdf_render_failed": "PDF 页面渲染失败，已阻断（不放行未扫描的页）。",
    "pdf_dependency_missing": "引擎缺少 PDF 处理依赖（pypdfium2/pypdf），请升级/重装客户端。",
    "visual_redactor_unavailable": "引擎缺少多模态脱敏模块，请升级/重装客户端。",
    "unsupported_image_format": "图片格式无法读取（矢量图/损坏文件），已按阻断处理。",
    "image_decode_failed": "图片无法解码，已按阻断处理。",
    "image_too_large": "单张图片超过本机处理上限（8MB 或 1600 万像素）；请压缩/裁剪后重试。",
    "ocr_runtime_missing": "本机 OCR 组件未安装或不可用。请在设置页安装 OCR 组件后重试。",
    "ocr_engine_error": "本机 OCR 组件运行出错，已阻断。重试一次；仍失败请在设置页重新安装 OCR 组件。",
    "ocr_busy": "本机 OCR 排队过长（同时处理的图片太多），本次已阻断、未上行。请稍后重试。",
    # ---- OCR 组件安装/状态（ocr_runtime.py） ----
    "manifest_missing": "没有配置 OCR 组件的下载清单地址（MASKIT_OCR_MANIFEST_URL）。",
    "manifest_invalid": "OCR 组件清单内容不合法（缺少地址/校验值，或版本号含非法字符）。",
    "download_failed": "OCR 组件下载失败（网络不通或地址不可用）。检查网络或镜像地址后重试。",
    "package_too_large": "OCR 组件包超过 256MB 上限，已拒绝。",
    "checksum_mismatch": "OCR 组件校验失败（文件不完整或被篡改），已丢弃。请重试一次。",
    "package_path_unsafe": "OCR 组件包包含不安全的路径，已拒绝安装。",
    "package_symlink": "OCR 组件包包含符号链接，已拒绝安装。",
    "package_layout_invalid": "OCR 组件包结构不正确（缺少 site-packages 目录），已拒绝安装。",
    "selftest_failed": "OCR 组件已下载，但本机自检识别失败，已回滚。可能与系统不兼容。",
    "install_in_progress": "OCR 组件正在安装，请等待完成。",
    "component_missing": "OCR 组件文件已丢失，请重新安装。",
    "component_damaged": "OCR 组件已损坏或无法加载，请重新安装或回滚到上一版。",
    "no_previous_version": "没有可回滚的旧版本。",
    "not_installed": "OCR 组件尚未安装。",
    "platform_unsupported": "组件清单里没有适用于本机系统的安装包（系统/CPU/Python 版本不匹配）。",
}


def _multimodal_hint(reason):
    return _VISUAL_BLOCK_HINTS.get(str(reason or ""),
                                   "图片脱敏未能完成，已在本机阻断、未上行。")


def _vision_ready():
    """图片脱敏是否**可用**（开关 + 后端都就绪）。异常一律按不可用处理。

    控制面专用：与 `visual_redactor.available()` 判定口径等价，但本地 OCR 可用性
    改走 `ocr_runtime.engine_probe()` 的隔离子进程缓存探测——绝不在面板进程里调
    `ocr_engine.available()`（它会在面板常驻 83MB OpenCV 与整套 RapidOCR 会话）。
    浏览器扩展每 60s ping 一次本接口，缓存命中时零子进程开销。
    """
    if not _ext_cfg().get("multimodal_vision", False):
        return False
    try:
        import visual_redactor
        image, _draw = visual_redactor._pil()
        if image is None:
            return False
        pref = visual_redactor.engine_pref()
        if pref in ("auto", "local"):
            import ocr_runtime
            ok = bool(ocr_runtime.engine_probe().get("ok"))
            if ok:
                return True
            if pref == "local":
                return False
        if pref in ("auto", "http"):
            url, _why = visual_redactor.ocr_endpoint()
            return bool(url)
        return False
    except Exception:
        return False


def _visual_dialog_suffix(visual_stats):
    """事件里的内嵌图/页摘要（`[文件脱敏: a.docx] 内嵌图 3 张已扫描…`）。

    为什么不加新字段：事件表字段是跨端共同维护的（面板/统计/导出都会读），
    为一个新能力扩列风险大于收益；而 `dialog` 本来就是给人看的现场描述。
    """
    if not visual_stats:
        return ""
    parts = []
    if visual_stats.get("scanned"):
        parts.append("内嵌图 %d 张：打码 %d / 遮盖 %d" % (
            visual_stats.get("scanned", 0),
            visual_stats.get("masked", 0),
            visual_stats.get("covered", 0)))
    if visual_stats.get("entities"):
        parts.append("实体 %d 个：自校验 %d / 退整行 %d" % (
            visual_stats.get("entities", 0), visual_stats.get("verified", 0),
            visual_stats.get("line_fallback", 0)))
    if visual_stats.get("pages"):
        parts.append("PDF 已逐页扫描")
    return (" (" + "；".join(parts) + ")") if parts else ""


def _is_media_entry(fn):
    """`fn` 是压缩包内条目的**小写**名字（调用方已 lower）。"""
    return any(fn.startswith(p) for p in _MEDIA_PREFIXES)


def _mask_embedded_media(content, filename, sid, tr, deadline):
    """内嵌媒体 → `{bytes,hits,status,ok,masked,covered}`。

    把「导入失败 / 内部异常」也归成阻断原因，而不是 `except: pass`——
    静默跳过等于扽着开关却什么都不做（旧实现就是这么写的）。
    """
    try:
        import visual_redactor
    except Exception:
        return {"bytes": content, "hits": 0, "status": "visual_redactor_unavailable",
                "ok": False, "masked": False, "covered": False}
    try:
        out, hits, status = visual_redactor.mask_embedded_image_bytes(
            content, sid, tr, deadline=deadline, hint_name=filename)
        return {
            "bytes": out,
            "hits": int(hits or 0),
            "status": status,
            "stats": {},
            "ok": visual_redactor.is_ok_status(status),
            "masked": status == visual_redactor.ST_MASKED,
            # 说明图也算「非精确处理」：它同样零保留原像素，统计口径上与整图遮盖
            # 同类（`vision_covered`），但用 `placeholder` 单独标出来，让日志能区分
            # 「图还在但盖住了」与「图没了」。（2026-12-16）
            "covered": status in (visual_redactor.ST_COVER_UNLOCALIZED,
                                  visual_redactor.ST_COVER_UNSUPPORTED,
                                  visual_redactor.ST_PLACEHOLDER),
            "placeholder": status == visual_redactor.ST_PLACEHOLDER,
        }
    except Exception as e:
        try:
            _emit_log(f"[panel] 内嵌图脱敏异常: {type(e).__name__}")
        except Exception:
            pass
        return {"bytes": content, "hits": 0, "status": "visual_redactor_error",
                "ok": False, "masked": False, "covered": False}


def mask_document_bytes(raw_bytes, filename, sid, tr, visual_stats=None):
    """文件脱敏的统一入口：按**载体**分发到 PDF / Office 两套实现。

    分发依据是「扩展名优先、魔数兜底」：扩展名可以被抹掉（上传时名字变成
    `attachment.bin`），内容不会——PDF 恒以 `%PDF-` 开头。

    两套实现的对外契约完全一致（这点很重要，扩展侧只有一个 `mask_file` 动作）：
      - 返回 `(masked_bytes, total_hits)`；
      - 没扫成就抛 `_ExtImageBlocked`，由端点转 503 + `blocking:true`。
    """
    ext = (filename.lower().rsplit(".", 1)[-1] if "." in filename else "").strip()
    is_pdf = ext == "pdf" or (ext not in ("docx", "xlsx", "pptx", "wps", "et", "dps", "doc", "xls")
                               and raw_bytes[:5] == b"%PDF-")
    if not is_pdf:
        return mask_ooxml_bytes(raw_bytes, filename, sid, tr, visual_stats=visual_stats)

    if not _ext_cfg().get("multimodal_vision", False):
        # 开关关着：PDF 原样上行（与图片同口径：用户自己关的能力，不是“默认不扫”）。
        return raw_bytes, 0
    try:
        import pdf_redactor
    except Exception:
        raise _ExtImageBlocked("pdf_dependency_missing")
    deadline = time.monotonic() + _PDF_OCR_BUDGET_S
    try:
        out, hits, status = pdf_redactor.mask_pdf_bytes(raw_bytes, sid, tr, deadline=deadline)
    except Exception as e:
        try:
            _emit_log(f"[panel] PDF 脱敏异常: {type(e).__name__}")
        except Exception:
            pass
        raise _ExtImageBlocked("pdf_render_failed")
    if not pdf_redactor.is_ok_status(status):
        raise _ExtImageBlocked(status)
    extra = pdf_redactor.last_stats()
    unscanned = int(extra.get("attachments_unscanned") or 0)
    if unscanned:
        # 二进制附件扫不了：按用户定案放行，但必须留下记录（不静默）。
        try:
            _emit_log("[panel] PDF 含 %d 个无法扫描的附件（非文本），已按配置放行" % unscanned)
        except Exception:
            pass
    if visual_stats is not None:
        visual_stats["pages"] = visual_stats.get("pages", 0) + 1
        if unscanned:
            visual_stats["attachments_unscanned"] = (
                visual_stats.get("attachments_unscanned", 0) + unscanned)
        if status == pdf_redactor.ST_MASKED:
            visual_stats["masked"] = visual_stats.get("masked", 0) + 1
    return out, int(hits or 0)


def mask_ooxml_bytes(raw_bytes: bytes, filename: str, sid: str, tr, visual_stats=None):
    """处理 Office 文档（.docx / .xlsx / .pptx / .doc / .xls）内部文本脱敏。

    采用 Python 原生 zipfile 与 xml.etree.ElementTree，零外部依赖，毫秒级解包替换并重新封包。
    支持老版 Office (.doc / .xls) 内存安全提取文本与转码。

    返回: (masked_bytes, total_hits)
    **只要命中过敏感值，返回的一定是打过码的字节**：体积无法与原始对齐时也不回退明文
    （回退会让 hit_count 归零，扩展侧会误判成「无敏感信息」而静默放行）。

    `visual_stats` 是**出参**（dict，可省）：内嵌图扫了几张 / 打码几张 / 换占位图几张。
    加它而不是改返回值，是因为这张函数的返回值被外部测试（`test_benchmark_matrix.py`）
    与将来可能的新调用方按 2 元组解包，改签名会让“调用方能跑、语义悄悄变了”比报错更难查。

    **异常**：当 `multimodal_vision` 开着、而某张内嵌图没能完成扫描/遮盖时，
    抛 `_ExtImageBlocked` —— 整份文档必须阻断。这不是可选项：跳过那张图等于
    「开关开着、图片却原样上行」，比不开这个开关更危险（用户以为被保护了）。
    """
    ext = (filename.lower().split(".")[-1] if "." in filename else "").strip()
    # 旧格式转换默认关闭：开了它产出的“转换结果”是有损重建（丢图片/丢表格/混入乱码），
    # 用户上传的文件在上游会变成另一个东西。关闭时下面的 zipfile.is_zipfile 判定必然为假，
    # 于是 .doc/.xls 原样返回（文件完整、但不脱敏），扩展侧会明确提示用户转存新格式。
    if ext in ("doc", "xls") and _ext_cfg().get("ext_convert_legacy_office", False):
        return _convert_and_mask_legacy_office(raw_bytes, ext, sid, tr)

    in_buf = io.BytesIO(raw_bytes)
    if not zipfile.is_zipfile(in_buf):
        return raw_bytes, 0

    # 智能识别格式：若文件名缺少扩展名或为通用后缀，通过内部关键结构反推真实格式
    if ext not in ("docx", "xlsx", "pptx", "wps", "et", "dps"):
        try:
            with zipfile.ZipFile(in_buf, "r") as probe_zin:
                names = probe_zin.namelist()
                if any(n.startswith("xl/") for n in names):
                    ext = "xlsx"
                elif any(n.startswith("word/") for n in names):
                    ext = "docx"
                elif any(n.startswith("ppt/") for n in names):
                    ext = "pptx"
                else:
                    return raw_bytes, 0
        except Exception:
            return raw_bytes, 0
        in_buf.seek(0)

    # 解压体积上限防线：防止恶意构造的 Zip Bomb 导致解压内存爆满 (OOM)
    _MAX_TOTAL_UNCOMPRESSED = 64 * 1024 * 1024  # 64MB
    in_buf.seek(0)
    with zipfile.ZipFile(in_buf, "r") as test_zin:
        total_uncompressed = sum(item.file_size for item in test_zin.infolist())
        if total_uncompressed > _MAX_TOTAL_UNCOMPRESSED:
            _emit_log(f"[panel] Office 文档解压体积超限 ({total_uncompressed} > {_MAX_TOTAL_UNCOMPRESSED})，跳过内部脱敏")
            return raw_bytes, 0

    out_buf = io.BytesIO()
    total_hits = 0
    in_buf.seek(0)
    # 多模态内嵌图：开关关着时零开销（不 import、不调 OCR），
    # 开着时按整份文档给一个总预算（见 _EXT_FILE_OCR_BUDGET_S 的注释）。
    multimodal = bool(_ext_cfg().get("multimodal_vision", False))
    ocr_deadline = (time.monotonic() + _EXT_FILE_OCR_BUDGET_S) if multimodal else None

    with (
        tr._ner_doc_budget(_EXT_FILE_NER_BUDGET_S),
        zipfile.ZipFile(in_buf, "r") as zin,
        zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zout,
    ):
        for item in zin.infolist():
            content = zin.read(item.filename)
            fn = item.filename.lower()
            should_mask = False

            # Word (.docx / .wps)
            if ext in ("docx", "wps") and ((fn.startswith("word/") and fn.endswith(".xml")) or fn == "docprops/core.xml"):
                should_mask = True
            # Excel (.xlsx / .et)
            elif ext in ("xlsx", "et") and ((fn.startswith("xl/") and fn.endswith(".xml")) or fn == "docprops/core.xml"):
                should_mask = True
            # PowerPoint (.pptx / .dps)
            elif ext in ("pptx", "dps") and ((fn.startswith("ppt/") and fn.endswith(".xml")) or fn == "docprops/core.xml"):
                should_mask = True

            # 内嵌图片穿透脱敏（word/media/*、ppt/media/*、xl/media/*）
            if multimodal and _is_media_entry(fn):
                media = _mask_embedded_media(content, item.filename, sid, tr, ocr_deadline)
                if not media["ok"]:
                    # 没扫成就不能放行：整份文档阻断（原因给端点转 503 + blocking）。
                    raise _ExtImageBlocked(media["status"])
                content = media["bytes"]
                total_hits += media["hits"]
                if visual_stats is not None:
                    visual_stats["scanned"] = visual_stats.get("scanned", 0) + 1
                    if media["masked"]:
                        visual_stats["masked"] = visual_stats.get("masked", 0) + 1
                    if media["covered"]:
                        visual_stats["covered"] = visual_stats.get("covered", 0) + 1
                    for k in ("entities", "verified", "line_fallback"):
                        if media.get("stats", {}).get(k):
                            visual_stats[k] = visual_stats.get(k, 0) + media["stats"][k]

            if should_mask:
                try:
                    for event, (prefix, uri) in ET.iterparse(io.BytesIO(content), events=("start-ns",)):
                        ET.register_namespace(prefix, uri)
                    tree = ET.fromstring(content)
                    modified = False

                    if ext == "docx" and fn.startswith("word/"):
                        # Word 段落遍历：处理 run 切分
                        for p in tree.iter():
                            if p.tag.split("}")[-1] == "p":
                                t_nodes = [n for n in p.iter() if n.tag.split("}")[-1] == "t"]
                                if not t_nodes:
                                    continue
                                # 第一阶段：单个 run 独立脱敏（保全格式独立性）
                                touched_runs = False
                                for n in t_nodes:
                                    if n.text:
                                        m = tr.mask_body(n.text, sid)
                                        if m != n.text:
                                            n.text = m
                                            touched_runs = True
                                            modified = True
                                            total_hits += 1
                                # 第二阶段：若单个 run 未命中，但整段拼接命中，说明敏感词跨 run 切分
                                if not touched_runs and len(t_nodes) > 1:
                                    full_text = "".join(n.text or "" for n in t_nodes)
                                    m_full = tr.mask_body(full_text, sid)
                                    if m_full != full_text:
                                        t_nodes[0].text = m_full
                                        for n in t_nodes[1:]:
                                            n.text = ""
                                        modified = True
                                        total_hits += 1
                    else:
                        for n in tree.iter():
                            tag = n.tag.split("}")[-1]
                            if (tag in ("t", "creator", "lastModifiedBy", "v") or tag.endswith("Text")) and n.text:
                                m = tr.mask_body(n.text, sid)
                                if m != n.text:
                                    n.text = m
                                    modified = True
                                    total_hits += 1

                    if modified:
                        content = ET.tostring(tree, encoding="utf-8", xml_declaration=True)
                except Exception:
                    pass
            zout.writestr(item.filename, content, compress_type=item.compress_type, compresslevel=9)

    # 一个敏感值都没命中：**原样返回原始字节**，绝不走重压缩。
    # 重压缩只会让体积漂移（Word 用的压缩器比 zlib 默认档更强，重压后反而变大），
    # 而上游（ChatGPT 等）按上传前声明的 file_size 校验实际收到的字节数，
    # 对不上就直接拒收（`file_size_mismatch`）—— 一个不含敏感信息的文件本来
    # 完全不需要改动，没有理由为它制造体积差。
    if total_hits == 0:
        return raw_bytes, 0

    out_val = out_buf.getvalue()
    if len(out_val) < len(raw_bytes):
        out_val = _pad_zip_to_size(out_val, len(raw_bytes))
    if len(out_val) != len(raw_bytes):
        # 体积对不齐的两种情况：① 重压后反而变大（打码本身会让内容变长，而 ZIP 注释
        # 补白**只能补大、不能削小**）；② 补白量超过 ZIP 注释字段的 64KB 上限。
        #
        # 此时**仍然返回已打码的字节**，绝不回退成原始明文：一旦回退，`hit_count` 会跟着
        # 归零，扩展侧 `maskSingleFile` 就会把这份文件当成「没有敏感信息」——既不替换上传
        # 内容、也不提示、也不记事件，用户以为受保护，整份文档却明文出网（实测可复现，
        # 见 tests/test_ext_bridge.py 的 size-mismatch 用例）。
        # 代价是上游若按上传前声明的 file_size 严格校验，可能回 file_size_mismatch 让这次
        # 上传失败——那是用户可见的报错，远优于静默明文。降级留一条面板日志便于定位。
        _emit_log(
            f"[panel] Office 重压缩体积无法对齐原始 ({len(out_val)} vs {len(raw_bytes)})，"
            f"仍返回脱敏结果（上游可能按 file_size 拒收）"
        )
    return out_val, total_hits


# ---------------------------------------------------------------------------
# OCR 组件（可选运行时，DESIGN §8）
# ---------------------------------------------------------------------------

@app.get("/api/ocr/runtime")
def api_ocr_runtime_status():
    """OCR 组件状态（四态：disabled / installing / enabled / error）。"""
    try:
        import ocr_runtime
        return jsonify({"ok": True, **ocr_runtime.status()})
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 160)}), 500


@app.post("/api/ocr/runtime/check")
def api_ocr_runtime_check():
    """查清单：有没有新版本（只读，不下载）。"""
    try:
        import ocr_runtime
        return jsonify({"ok": True, **ocr_runtime.check_update()})
    except Exception as e:
        reason = getattr(e, "reason", "manifest_error")
        return jsonify({"ok": False, "error": reason,
                        "hint": _multimodal_hint(reason)}), 400


@app.post("/api/ocr/runtime/install")
def api_ocr_runtime_install():
    """开始下载安装 OCR 组件（后台执行，立即返回）。

    返回 202 + 当前状态；前端轮询 `GET /api/ocr/runtime` 的 `progress` / `last_error`。
    为什么不再同步：组件 60~90MB，慢网下会先撞上前端 15s 请求超时——用户看到
    "失败"而后端仍在装，再点一次就是两个写者。已有安装在跑时回 409。
    """
    data = request.get_json(force=True, silent=True) or {}
    try:
        import ocr_runtime
        started, st = ocr_runtime.start_install(
            url=str(data.get("url") or "") or None,
            sha256=str(data.get("sha256") or "") or None,
            version=str(data.get("version") or "") or None)
    except Exception as e:
        return jsonify({"ok": False, "error": "install_failed",
                        "detail": _safe_public_text(e, 160)}), 500
    if not started:
        return jsonify({"ok": False, "error": "install_in_progress", **st}), 409
    return jsonify({"ok": True, **st}), 202


@app.post("/api/ocr/runtime/rollback")
def api_ocr_runtime_rollback():
    try:
        import ocr_runtime
        return jsonify({"ok": True, **ocr_runtime.rollback()})
    except Exception as e:
        reason = getattr(e, "reason", "rollback_failed")
        code = 409 if reason == "install_in_progress" else 400
        return jsonify({"ok": False, "error": reason}), code


@app.post("/api/ocr/runtime/uninstall")
def api_ocr_runtime_uninstall():
    try:
        import ocr_runtime
        return jsonify({"ok": True, **ocr_runtime.uninstall()})
    except Exception as e:
        reason = getattr(e, "reason", "uninstall_failed")
        code = 409 if reason == "install_in_progress" else 400
        return jsonify({"ok": False, "error": reason}), code


# ── 文件脱敏工作台（file-workbench-kernel，2026-11-24）─────────────────────────
# 任务内核在 file_workbench.JobManager；本段只做 HTTP 适配 + 上传闸门 + nonce 下载 +
# save 守卫 + path 门控。载体引擎（OOXML/PDF/图片）由后续任务注册进管理器。
import hmac as _hmac

_FILE_MGR = None
_FILE_MGR_LOCK = threading.Lock()
_FILE_NONCES = {}                      # nonce -> (job_id, exp, sig)
_FILE_NONCE_LOCK = threading.Lock()
_FILE_EXT_CARRIER = {
    "docx": "ooxml", "pptx": "ooxml", "xlsx": "ooxml",
    "pdf": "pdf", "png": "image", "jpg": "image", "jpeg": "image",
    "webp": "image", "bmp": "image", "tif": "image", "tiff": "image",
    "txt": "text", "md": "text", "json": "text", "csv": "text", "log": "text",
    "xml": "text", "yaml": "text", "yml": "text", "html": "text",
}


def _file_manager():
    global _FILE_MGR
    with _FILE_MGR_LOCK:
        if _FILE_MGR is None:
            import file_workbench
            import file_job_store
            cfg = load_config()
            hist = file_job_store.HistoryStore(DATA_ROOT)
            _FILE_MGR = file_workbench.JobManager(
                DATA_ROOT, cfg=cfg, history=hist,
                concurrency=cfg.get("files_worker_concurrency", 1),
                queue_max=cfg.get("files_queue_max", 8),
                review_ttl_min=cfg.get("files_review_ttl_min", 60),
                cfg_loader=load_config)
            import file_carriers
            file_carriers.register(_FILE_MGR)      # T2 文字类载体
            import file_visual
            file_visual.register(_FILE_MGR)        # T3 视觉类载体
            _FILE_MGR.startup_cleanup()
        return _FILE_MGR


def _probe_job_file(path, carrier):
    """按载体分发预检（文字类 / 视觉类）。"""
    cfg = load_config()
    if carrier in ("pdf", "image"):
        import file_visual
        return file_visual.probe(path, carrier, cfg=cfg)
    import file_carriers
    return file_carriers.probe(path, carrier, cfg=cfg)


def _file_carrier_for(filename):
    ext = os.path.splitext(filename or "")[1].lstrip(".").lower()
    return _FILE_EXT_CARRIER.get(ext, "")


class _BoundedUploadFile:
    """G743 兜底：Content-Length 谎报/缺失时按实际写入字节封顶，超限即抛 413，
    防止撑爆磁盘。其余文件方法委托底层句柄（read/seek/close 等）。
    """

    def __init__(self, fh, limit):
        self._fh = fh
        self._limit = limit
        self._n = 0

    def write(self, b):
        self._n += len(b)
        if self._limit and self._n > self._limit:
            import file_workbench as fw
            raise fw.FileWorkbenchError(fw.E_TOO_LARGE, 413)
        return self._fh.write(b)

    def __getattr__(self, name):
        return getattr(self._fh, name)


class _FileUploadRequest(app.request_class):
    """G744：文件工作台上传经 _get_file_stream 直写 DATA_ROOT/file-jobs/<id>/src.bin，
    不落系统 %TEMP%。仅当路由设置了 g.file_upload_target 时直写；其它 multipart
    （如 ext mask-file）保持 werkzeug 默认 spool 行为，不受影响。
    """

    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        # @guard G744 文件工作台上传直写 DATA_ROOT/file-jobs/<id>/src.bin，禁系统 %TEMP% spool。
        target = getattr(g, "file_upload_target", None)
        if target:
            fh = open(os.path.join(target, "src.bin"), "wb")
            limit = getattr(g, "file_upload_max", 0)
            return _BoundedUploadFile(fh, limit) if limit else fh
        return super()._get_file_stream(total_content_length, content_type, filename, content_length)


app.request_class = _FileUploadRequest


def _file_err(e):
    import file_workbench
    if isinstance(e, file_workbench.FileWorkbenchError):
        body = {"ok": False, "error": e.code, "message": e.message}
        if e.http == 413:
            body["blocking"] = True
        return jsonify(body), e.http
    return jsonify({"ok": False, "error": "internal_error"}), 500


def _is_under(child, parent):
    try:
        return os.path.commonpath([os.path.realpath(child), os.path.realpath(parent)]) == os.path.realpath(parent)
    except ValueError:
        return False


def _file_save_guard(job, dest, overwrite):
    """G748：绝对路径、存在目录、非 DATA_ROOT、非源目录、默认拒覆盖。"""
    # @guard G748 任一条件不满足回 FILE_7408 / 400，绝不落盘到受保护位置。
    import file_workbench as fw
    if not dest or not os.path.isabs(dest):
        raise fw.FileWorkbenchError(fw.E_SAVE_DEST, 400)
    d = os.path.realpath(dest)
    if not os.path.isdir(d):
        raise fw.FileWorkbenchError(fw.E_SAVE_DEST, 400)
    if _is_under(d, str(DATA_ROOT)):
        raise fw.FileWorkbenchError(fw.E_SAVE_DEST, 400)
    if job.source_path:
        src_dir = os.path.dirname(os.path.realpath(job.source_path))
        if _is_under(d, src_dir):
            raise fw.FileWorkbenchError(fw.E_SAVE_DEST, 400)
    target = os.path.join(d, os.path.basename(job.filename) or "masked.bin")
    if os.path.exists(target) and not overwrite:
        raise fw.FileWorkbenchError(fw.E_SAVE_DEST, 400)
    return target


def _file_nonce_make(job_id):
    exp = int(time.time()) + 120
    nonce = secrets.token_urlsafe(24)
    sig = _hmac.new(API_TOKEN.encode(), ("%s:%d:%s" % (job_id, exp, nonce)).encode(), hashlib.sha256).hexdigest()
    with _FILE_NONCE_LOCK:
        # 顺手清过期 nonce，字典只增不减会缓慢泄漏（G747）。
        now = time.time()
        for k in [k for k, v in _FILE_NONCES.items() if v[1] < now]:
            _FILE_NONCES.pop(k, None)
        _FILE_NONCES[nonce] = (job_id, exp, sig)
    return nonce, exp, sig


def _file_nonce_take(job_id, nonce, exp, sig):
    # @guard G747 HMAC 校验 + 120s 过期 + 一次性取出即作废，重放/篡改/过期回 FILE_7407 / 403。
    import file_workbench as fw
    try:
        exp = int(exp)
    except (TypeError, ValueError):
        raise fw.FileWorkbenchError(fw.E_NONCE, 403)
    expect = _hmac.new(API_TOKEN.encode(), ("%s:%d:%s" % (job_id, exp, nonce)).encode(), hashlib.sha256).hexdigest()
    if not nonce or not sig or not secrets.compare_digest(str(sig).encode("utf-8"), expect.encode("utf-8")):
        raise fw.FileWorkbenchError(fw.E_NONCE, 403)
    if time.time() > exp:
        raise fw.FileWorkbenchError(fw.E_NONCE, 403)
    with _FILE_NONCE_LOCK:
        rec = _FILE_NONCES.pop(nonce, None)   # 一次性：取出即作废，重放失败
    if rec != (job_id, exp, sig):
        raise fw.FileWorkbenchError(fw.E_NONCE, 403)


@app.get("/api/files/capabilities")
def api_files_capabilities():
    cfg = load_config()
    mgr = _file_manager()
    carriers = sorted(mgr._carriers.keys())
    import file_carriers
    ocr_ok, _ = file_carriers._ocr_ready(cfg)
    return jsonify({"ok": True, "enabled": bool(cfg.get("files_enabled", True)),
                    "carriers": carriers, "extensions": sorted(_FILE_EXT_CARRIER.keys()),
                    "text_extensions": sorted(k for k, v in _FILE_EXT_CARRIER.items() if v == "text"),
                    "ocr_available": bool(ocr_ok),
                    "path_source": bool(cfg.get("files_path_source", True)) and not REMOTE_MODE,
                    "max_size_mb": cfg.get("files_max_size_mb", 1024),
                    "max_text_mb": cfg.get("files_max_text_mb", 128),
                    "queue_max": int(cfg.get("files_queue_max", 8))})


_BATCH_ID_RX = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _unlink_quiet(path):
    """尽力删除临时文件：失败只留垃圾，不影响已生成的响应。"""
    try:
        os.unlink(path)
    except OSError:
        pass


def _validate_batch_id(raw):
    import file_workbench as fw
    val = str(raw or "").strip()
    if not val:
        return ""
    if not _BATCH_ID_RX.fullmatch(val):
        raise fw.FileWorkbenchError("invalid_batch_id", 400)
    return val


@app.post("/api/files/jobs")
def api_files_create():
    import file_workbench as fw
    cfg = load_config()
    if not cfg.get("files_enabled", True):
        return jsonify({"ok": False, "error": "files_disabled"}), 403
    mgr = _file_manager()
    max_bytes = int(cfg.get("files_max_size_mb", 1024)) * 1024 * 1024
    try:
        # path 模式（桌面，G751 门控）
        if request.is_json:
            body = request.get_json(silent=True) or {}
            if body.get("path"):
                # @guard G751 仅 files_path_source 且非 REMOTE_MODE 才允许 path 模式，否则 FILE_7411 / 400。
                if not (cfg.get("files_path_source", True) and not REMOTE_MODE):
                    return jsonify({"ok": False, "error": fw.E_PATH_MODE}), 400
                batch_id = _validate_batch_id(body.get("batch_id"))
                src_path = str(body["path"])
                if not os.path.isfile(src_path):
                    return jsonify({"ok": False, "error": "file_not_found"}), 400
                size = os.path.getsize(src_path)
                if size > max_bytes:
                    return jsonify({"ok": False, "error": fw.E_TOO_LARGE, "blocking": True,
                                    "limit_bytes": max_bytes}), 413
                filename = os.path.basename(src_path)
                carrier = _file_carrier_for(filename)
                job = mgr.create_job(filename, size, carrier, source_path=src_path, batch_id=batch_id)
                # 桌面 path 模式：源文件拷入任务目录（src.bin），后续扫描读它。
                import shutil
                shutil.copyfile(src_path, mgr.job_dir(job.id) / "src.bin")
                ok, pc, err = _probe_job_file(str(mgr.job_dir(job.id) / "src.bin"), carrier)
                mgr.probe_result(job.id, ok, page_count=pc, error=err)
                _emit_log("[file] %s path 上传 %s" % (job.id, filename))
                return jsonify({"ok": True, "job": job.snapshot()}), 201
        # 上传模式闸门（G743）：解析前判，超限回 JSON 413 + blocking。
        # @guard G743 content_length 超限或 Transfer-Encoding 一律 FILE_7403 / 413 + blocking。
        if request.headers.get("Transfer-Encoding") or (request.content_length or 0) > max_bytes:
            return jsonify({"ok": False, "error": fw.E_TOO_LARGE, "blocking": True,
                            "limit_bytes": max_bytes}), 413
        job_id = "fj_" + secrets.token_hex(8)
        target = mgr.job_dir(job_id)
        target.mkdir(parents=True, exist_ok=True)
        g.file_upload_target = str(target)        # G744：stream_factory 直写此处
        g.file_upload_max = max_bytes             # G743：有界写入兜底
        form = request.form
        batch_id = _validate_batch_id(form.get("batch_id"))
        f = request.files.get("file")
        filename = form.get("filename") or (f.filename if f else "")
        src = target / "src.bin"
        if not src.exists():
            if f:
                try:
                    f.close()
                except Exception:
                    pass
            mgr._cleanup_dir(job_id)
            return jsonify({"ok": False, "error": "no_file"}), 400
        size = src.stat().st_size
        if size > max_bytes:
            if f:
                try:
                    f.close()
                except Exception:
                    pass
            mgr._cleanup_dir(job_id)
            return jsonify({"ok": False, "error": fw.E_TOO_LARGE, "blocking": True,
                            "limit_bytes": max_bytes}), 413
        carrier = _file_carrier_for(filename)
        job = mgr.create_job(filename, size, carrier, job_id=job_id, batch_id=batch_id)
        ok, pc, err = _probe_job_file(str(src), carrier)
        mgr.probe_result(job.id, ok, page_count=pc, error=err)
        _emit_log("[file] %s 上传 %s (%d bytes)" % (job.id, filename, size))
        return jsonify({"ok": True, "job": job.snapshot()}), 201
    except Exception as e:
        # 上传中途失败（含有界写入超限）：清掉已落盘的任务目录，不留半成品。
        tgt = getattr(g, "file_upload_target", None)
        if tgt:
            import shutil
            shutil.rmtree(tgt, ignore_errors=True)
        return _file_err(e)


@app.get("/api/files/jobs")
def api_files_list():
    return jsonify({"ok": True, "jobs": _file_manager().list_jobs()})


@app.get("/api/files/jobs/<job_id>")
def api_files_get(job_id):
    try:
        return jsonify({"ok": True, "job": _file_manager().get_job(job_id).snapshot()})
    except Exception as e:
        return _file_err(e)


@app.get("/api/files/jobs/<job_id>/hits")
def api_files_hits(job_id):
    try:
        return jsonify({"ok": True, "hits": _file_manager().hits(job_id)})
    except Exception as e:
        return _file_err(e)


@app.post("/api/files/hits/merged")
def api_files_hits_merged():
    try:
        body = request.get_json(silent=True) or {}
        raw_ids = body.get("job_ids") if isinstance(body, dict) else None
        if not isinstance(raw_ids, list) or not raw_ids or len(raw_ids) > 100 \
                or any(not isinstance(x, str) or not x.strip() for x in raw_ids):
            return jsonify({"ok": False, "error": "invalid_job_ids"}), 400
        job_ids = list(dict.fromkeys(x.strip() for x in raw_ids))
        res = _file_manager().merged_hits(job_ids)
        return jsonify({"ok": True, **res})
    except Exception as e:
        return _file_err(e)


@app.post("/api/files/export-zip")
def api_files_export_zip():
    import file_workbench as fw
    archive = None
    mgr = None
    try:
        body = request.get_json(silent=True) or {}
        raw_ids = body.get("job_ids") if isinstance(body, dict) else None
        if not isinstance(raw_ids, list) or not raw_ids or len(raw_ids) > 100 \
                or any(not isinstance(x, str) or not x.strip() for x in raw_ids):
            return jsonify({"ok": False, "error": "invalid_job_ids"}), 400
        job_ids = list(dict.fromkeys(x.strip() for x in raw_ids))
        dest = body.get("dest_path")
        if dest is not None:
            desktop_loopback = (_LAN_ACCESS and _is_loopback_probe_host(request.remote_addr)
                                and _host_allowed(request.host))
            if (REMOTE_MODE and not desktop_loopback) or not isinstance(dest, str) or not os.path.isabs(dest):
                raise fw.FileWorkbenchError(fw.E_SAVE_DEST, 400)
            dest = Path(dest)
            parent = dest.parent.resolve()
            if (dest.suffix.lower() != ".zip" or not parent.is_dir()
                    or _is_under(parent, DATA_ROOT) or _is_under(dest, DATA_ROOT)):
                raise fw.FileWorkbenchError(fw.E_SAVE_DEST, 400)
            dest = parent / dest.name
        mgr = _file_manager()
        items = []
        used_names = set()
        for jid in job_ids:
            # 单个任务在 TTL 到期/别处删除后消失属正常竞态：跳过它，而不是让整包 404。
            if mgr.find_job(jid) is None:
                continue
            job = mgr.check_download(jid)
            out = mgr.output_path(jid)
            if out is None:
                return jsonify({"ok": False, "error": "no_output"}), 404
            base = os.path.basename(job.filename) or ("masked-%s.bin" % jid)
            stem, ext = os.path.splitext(base)
            arc = base
            idx = 2
            while arc in used_names:
                arc = "%s (%d)%s" % (stem, idx, ext)
                idx += 1
            used_names.add(arc)
            items.append((out, arc))
        if not items:
            return jsonify({"ok": False, "error": "no_output"}), 404
        if sum(path.stat().st_size for path, _ in items) > fw.MAX_EXPORT_BYTES:
            return _file_export_too_large()
        archive = mgr.reserve_export()
        total = 0
        # ZIP_STORED 避免对大型 PDF/Office 成品重新压缩。实际复制字节也有上界。
        with archive.open("xb") as output, zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as zout:
            for path, arc in items:
                with path.open("rb") as src, zout.open(arc, "w", force_zip64=True) as member:
                    while chunk := src.read(1024 * 1024):
                        total += len(chunk)
                        if total > fw.MAX_EXPORT_BYTES:
                            return _file_export_too_large()
                        member.write(chunk)
        if dest is not None:
            import shutil
            fd, temporary = tempfile.mkstemp(prefix=".maskit-export-", suffix=".tmp", dir=dest.parent)
            os.close(fd)
            try:
                shutil.copyfile(archive, temporary)
                os.replace(temporary, dest)
            finally:
                _unlink_quiet(temporary)
            return jsonify({"ok": True, "path": str(dest)})
        if body.get("prepare_download") is True:
            nonce, exp, sig = _file_nonce_make(archive.stem)
            url = f"/api/files/exports/{archive.stem}/download?nonce={nonce}&exp={exp}&sig={sig}"
            mgr.finish_export(archive, keep=True)
            archive = None
            return jsonify({"ok": True, "url": url, "exp": exp})
        resp = _file_export_response(mgr, archive)
        archive = None  # 归档保留至响应流关闭。
        return resp
    except FileNotFoundError:
        return jsonify({"ok": False, "error": "no_output"}), 404
    except Exception as e:
        return _file_err(e)
    finally:
        if archive is not None:
            mgr.finish_export(archive)


def _file_export_too_large():
    import file_workbench as fw
    return jsonify({"ok": False, "error": "file_export_too_large",
                    "blocking": True, "limit_bytes": fw.MAX_EXPORT_BYTES}), 413


def _file_export_response(mgr, archive):
    response = send_file(archive, mimetype="application/zip", as_attachment=True,
                         download_name="maskit-masked-files.zip", conditional=False, etag=False)
    # 由 Werkzeug 的 ClosingIterator 关闭文件再回收归档，包含客户端中断。
    response.direct_passthrough = False
    response.headers["Cache-Control"] = "no-store"
    response.call_on_close(lambda: mgr.finish_export(archive))
    return response


@app.get("/api/files/exports/<export_id>/download")
def api_files_export_download(export_id):
    try:
        _file_nonce_take(export_id, request.args.get("nonce"),
                         request.args.get("exp"), request.args.get("sig"))
        mgr = _file_manager()
        archive = mgr.claim_export(export_id)
        try:
            return _file_export_response(mgr, archive)
        except Exception:
            mgr.finish_export(archive)
            raise
    except Exception as e:
        return _file_err(e)


@app.post("/api/files/jobs/<job_id>/scan")
def api_files_scan(job_id):
    try:
        body = request.get_json(silent=True) or {}
        job = _file_manager().request_scan(job_id, body.get("mode", "auto"),
                                           bool(body.get("scan_embedded", True)))
        # G742：进队回 201 + position；队满由内核抛 429。
        return jsonify({"ok": True, "job": job.snapshot(), "position": job.position}), 201
    except Exception as e:
        return _file_err(e)


@app.post("/api/files/jobs/<job_id>/apply")
def api_files_apply(job_id):
    try:
        body = request.get_json(silent=True) or {}
        job = _file_manager().request_apply(job_id, body.get("edits"), body.get("redactions"),
                                            body.get("options"))
        return jsonify({"ok": True, "job": job.snapshot()}), 202
    except Exception as e:
        return _file_err(e)


@app.post("/api/files/jobs/<job_id>/cancel")
def api_files_cancel(job_id):
    try:
        job = _file_manager().cancel(job_id)
        return jsonify({"ok": True, "job": job.snapshot()})
    except Exception as e:
        return _file_err(e)


@app.delete("/api/files/jobs/<job_id>")
def api_files_delete(job_id):
    try:
        existed = _file_manager().delete(job_id)
        return jsonify({"ok": True, "deleted": existed})
    except Exception as e:
        return _file_err(e)


@app.get("/api/files/jobs/<job_id>/preview")
def api_files_preview(job_id):
    try:
        mgr = _file_manager()
        job = mgr.get_job(job_id)
        import file_visual
        page = request.args.get("page", 1)
        url = file_visual.preview_data_url(job, page)
        boxes = file_visual.preview_boxes(job, page)
        return jsonify({"ok": True, "data": url, "boxes": boxes})
    except Exception as e:
        return _file_err(e)


@app.post("/api/files/jobs/<job_id>/nonce")
def api_files_nonce(job_id):
    try:
        mgr = _file_manager()
        mgr.check_download(job_id)            # 仅 done 可签 nonce（G747/G750）
        nonce, exp, sig = _file_nonce_make(job_id)
        url = "/api/files/jobs/%s/download?nonce=%s&exp=%d&sig=%s" % (job_id, nonce, exp, sig)
        return jsonify({"ok": True, "url": url, "exp": exp})
    except Exception as e:
        return _file_err(e)


@app.get("/api/files/jobs/<job_id>/download")
def api_files_download(job_id):
    # api_guard 已对本路径豁免 token（Host/Origin 仍校验）；此处验一次性 nonce。
    try:
        mgr = _file_manager()
        _file_nonce_take(job_id, request.args.get("nonce"), request.args.get("exp"),
                         request.args.get("sig"))
        job = mgr.check_download(job_id)
        out = mgr.output_path(job_id)
        if out is None:
            return jsonify({"ok": False, "error": "no_output"}), 404
        return send_file(str(out), as_attachment=True,
                         download_name=os.path.basename(job.filename) or "masked.bin")
    except Exception as e:
        return _file_err(e)


@app.post("/api/files/jobs/<job_id>/save")
def api_files_save(job_id):
    import file_workbench as fw
    try:
        # 另存为是桌面能力（Tauri 目录选择）；Docker/LAN 远程模式禁用，走浏览器 nonce 下载。
        if REMOTE_MODE:
            return jsonify({"ok": False, "error": fw.E_PATH_MODE,
                            "message": "远程模式请用浏览器下载"}), 400
        mgr = _file_manager()
        job = mgr.check_download(job_id)
        body = request.get_json(silent=True) or {}
        target = _file_save_guard(job, body.get("dest_dir", ""), bool(body.get("overwrite", False)))
        out = mgr.output_path(job_id)
        if out is None:
            return jsonify({"ok": False, "error": "no_output"}), 404
        import shutil
        shutil.copyfile(out, target)
        _emit_log("[file] %s 另存为 %s" % (job_id, target))
        return jsonify({"ok": True, "path": target})
    except Exception as e:
        return _file_err(e)


@app.get("/api/files/history")
def api_files_history():
    import file_job_store
    hist = file_job_store.HistoryStore(DATA_ROOT)
    return jsonify({"ok": True, "history": hist.entries()})


@app.post("/api/ext/mask-image")
def api_ext_mask_image():
    """扩展图片多模态脱敏（独立图片 / 截图评审 / 提取数据）。

    与 `/api/ext/mask`、`/api/ext/mask-file` 刻意保持三条同口径的约定——缺一条，
    用户看到的就是「已保护」而实际没保护：

      1. 超限回 413 + `blocking` + `report_for_skip` 归因（只回裸错误码时，日志里
         查不到「为什么没上行」）；
      2. **扫描失败回 503 + `blocking`**：扩展侧 `handleMaskImage` 只有看到
         `blocking` 才阻断，回一个不带它的失败会被归进 (B) 默认桶 = 原图照发，
         而原图正是本端点存在的理由；
      3. 能力开关（`multimodal_vision`）关着时回 `passthrough`（**不带**
         blocking）+ `hit_count:0`：与 `ext_bridge_disabled` 同语义——用户自己关的
         能力，不该变成「网页传不了图」。扩展侧据 `hit_count` 决定是否重建请求。
    """
    if (request.content_length or 0) > _EXT_MAX_BODY or request.headers.get("Transfer-Encoding"):
        return jsonify({"ok": False, "error": "payload_too_large", "blocking": True,
                        "limit_bytes": _EXT_MAX_BODY,
                        "hint": "图片超过单条上限 %d 字节，已在本机阻断、未上行。" % _EXT_MAX_BODY,
                        **inspection.report_for_skip(reason="request_too_large", blocked=True)}), 413
    data = request.get_json(force=True, silent=True) or {}
    b64_content = data.get("base64")
    sid = str(data.get("sid") or "").strip()
    host = str(data.get("host") or "")[:120]
    if not isinstance(b64_content, str) or not b64_content:
        return jsonify({"ok": False, "error": "bad_request", "blocking": True}), 400
    if not _ext_cfg().get("multimodal_vision", False):
        # 开关关着：原样回传 + hit_count 0，扩展据此「不重建请求」。
        # `base64` 回空串（不回原图）：回一份等于把几十 MB 的 base64 再从本地
        # 传一遍，而调用方拿它只能做一件事——丢掉。扩展侧也已改为**先问开关再上传**
        # （/api/ext/ping 的 `multimodal`），这里的空串是第二道保险。
        return jsonify({"ok": True, "mode": "passthrough", "base64": "",
                        "content": "", "hit_count": 0, "sid": sid})

    if not sid or not sid.startswith("ext:"):
        sid = "ext:" + secrets.token_hex(8)

    t0 = time.perf_counter()
    try:
        raw_bytes = base64.b64decode(b64_content)
        import transparent as tr
        tr._maybe_reload(force=True)
        # P0-2：禁止盲信不可信扩展页面自造的 ext:* 会话标识。仅在服务端会话表中已存在
        # （此前由 /api/ext/mask 等签发）时复用，否则强制重新签发随机 sid。
        with _EXT_LOCK:
            _sweep_throttled(tr)
            if not sid or not sid.startswith("ext:") or sid not in tr.sessions:
                sid = "ext:" + secrets.token_hex(8)
                tr._new_session(sid)
            tr._touch(sid)

        import visual_redactor
        # 重活（解码 + OCR + 重编码）在锁外跑（B-6）：OCR 是秒级的，持锁会让
        # 所有页签的脱敏请求一起排队。
        res = visual_redactor.process_image_multimodal(raw_bytes, sid, tr)
        mode = str(res.get("mode") or visual_redactor.MODE_BLOCKED)
        hit_count = int(res.get("hit_count") or 0)
        vstats = dict(res.get("stats") or {})

        if mode == visual_redactor.MODE_BLOCKED:
            reason = str(res.get("reason") or "engine_error")
            _emit_ext_block(reason, sid, block_source="ocr", report_reason=reason,
                            msg="图片内容未能完成本机扫描，已阻断（扩展链路）",
                            host=host, method="POST", path="/ext/mask-image")
            return jsonify({"ok": False, "error": reason, "blocking": True,
                            "hint": _multimodal_hint(reason)}), 503

        with _EXT_LOCK:
            s = tr.sessions[sid]
            items = tr._mask_event_items(sid)
            s["inflight"] = True
            # 统计只计成功扫描的图片：被阻断的那一次没有脱敏任何东西，
            # 把它算进去会让 Dashboard 的「已脱敏」多出一批不存在的量。
            _EXT_STATS["mask"] += 1

        if _ext_cfg().get("ext_record_events", True) and hit_count > 0:
            tr._emit("MASK", ingress="ext", sid=sid,
                     count=hit_count,
                     new_count=len(s.get("new_orig") or set()),
                     items=items, host=host, path="/ext/mask-image",
                     dialog="[视觉多模态脱敏: %s]" % mode + _visual_dialog_suffix(vstats),
                     req_preview="Uploaded image: %s (%d bytes)" % (mode, len(raw_bytes)),
                     mask_ms=round((time.perf_counter() - t0) * 1000, 1),
                     # 自校验/退整行/后端：用户看到一张被涂的图时，要能查到"涂得准不准"。
                     # 张数与遮盖数用与代理链路同名字段：扩展上传的单图也要进同一套统计，
                     # 否则「已脱敏图片」只算代理链路，扩展用户看到的是 0。
                     **({"vision_masked": 1,
                         "vision_covered": 1 if vstats.get("covered") else 0,
                         "vision_ms": round((time.perf_counter() - t0) * 1000, 1),
                         "vision_verified": vstats.get("verified", 0),
                         "vision_lines_masked": vstats.get("line_fallback", 0),
                         "vision_backend": vstats.get("backend", "")}
                        if vstats else {}))

        out_b64 = base64.b64encode(res.get("bytes") or b"").decode("ascii")
        return jsonify({"ok": True, "mode": mode, "base64": out_b64,
                        "content": "", "sid": sid, "hit_count": hit_count,
                        "vision": vstats})
    except ImportError as e:
        # `visual_redactor` 或 Pillow 缺失（Docker 镜像 / 旧包）：必须阻断。
        # 「模块没装」不能变成「原图上行」，那正是本端点存在的意义。
        # 按 `.name` 区分：这里也包住了 `import transparent`，如果把它报成
        # “缺多模态模块”，排查的人会去查一个根本不缺的东西。
        missing = str(getattr(e, "name", "") or "")
        if missing and missing not in ("visual_redactor", "PIL", "PIL.Image"):
            try:
                _emit_log(f"[panel] ext mask-image 导入失败: {missing}")
            except Exception:
                pass
            return jsonify({"ok": False, "error": "engine_error", "blocking": True}), 503
        reason = "visual_redactor_unavailable"
        _emit_ext_block(reason, sid, block_source="ocr", report_reason=reason,
                        msg="引擎缺少多模态脱敏模块，已阻断（扩展链路）",
                        host=host, method="POST", path="/ext/mask-image")
        return jsonify({"ok": False, "error": reason, "blocking": True,
                        "hint": _multimodal_hint(reason)}), 503
    except Exception as e:
        # 与 mask-file 同口径：只记异常类型名（message 可能带正文片段），
        # 回 engine_error + blocking，绝不把 `str(e)` 交给客户端。
        try:
            _emit_log(f"[panel] ext mask-image 失败: {type(e).__name__}")
        except Exception:
            pass
        return jsonify({"ok": False, "error": "engine_error", "blocking": True}), 503


@app.post("/api/ext/mask-file")
def api_ext_mask_file():
    """扩展文档文件（docx / xlsx / pptx）打码。sid 由服务端签发或复用。"""
    if (request.content_length or 0) > _EXT_MAX_BODY or request.headers.get("Transfer-Encoding"):
        # 与 /api/ext/mask 同口径（§H4b）：超限必须能归因，不能只丢一个裸错误码。
        return jsonify({"ok": False, "error": "payload_too_large", "blocking": True,
                        "limit_bytes": _EXT_MAX_BODY,
                        "hint": "文件超过单条上限 %d 字节，已在本机阻断、未上行。" % _EXT_MAX_BODY,
                        **inspection.report_for_skip(reason="request_too_large", blocked=True)}), 413
    data = request.get_json(force=True, silent=True) or {}
    filename = str(data.get("filename") or "").strip()
    b64_content = data.get("base64")
    sid = str(data.get("sid") or "").strip()
    if not isinstance(b64_content, str) or not b64_content or not filename:
        return jsonify({"ok": False, "error": "bad_request", "blocking": True}), 400

    if not sid or not sid.startswith("ext:"):
        sid = "ext:" + secrets.token_hex(8)

    t0 = time.perf_counter()
    try:
        raw_bytes = base64.b64decode(b64_content)
        import transparent as tr
        # 同 /api/ext/mask：force=True 是故意的（理由见那里的注释）。
        tr._maybe_reload(force=True)
        # P0-2：与 /api/ext/mask-image 同口径，禁止盲信客户端自造的未注册 sid。
        with _EXT_LOCK:
            _sweep_throttled(tr)
            if not sid or not sid.startswith("ext:") or sid not in tr.sessions:
                sid = "ext:" + secrets.token_hex(8)
                tr._new_session(sid)
            tr._touch(sid)
        # 文件脱敏是这条链路上最重的一步（解析 OOXML + 逐叶子脱敏），
        # 必须在锁外跑（B-6）：否则一个用户上传文档就把所有页签的请求堵住。
        # `visual_stats` 是出参：内嵌图扫了几张 / 打码几张 / 换占位图几张，
        # 要落进事件——用户看不到这个数字就不可能知道文档里发生了什么。
        visual_stats = {}
        masked_bytes, hit_count = mask_document_bytes(raw_bytes, filename, sid, tr,
                                                     visual_stats=visual_stats)
        # 文件链路的总预算在 mask_ooxml_bytes 内部已开（_EXT_FILE_NER_BUDGET_S），
        # 这里把它的降级结果取出来上报：预算超了必须看得见，否则用户以为整份文件都脱了。
        ner_skips = tr._ner_skips_of_this_round()
        with _EXT_LOCK:
            s = tr.sessions[sid]
            items = tr._mask_event_items(sid)
            if ner_skips:
                s["ner_skips"] = ner_skips
            s["inflight"] = True
            _EXT_STATS["mask"] += 1

        if _ext_cfg().get("ext_record_events", True) and (hit_count > 0 or ner_skips):
            tr._emit("MASK", ingress="ext", sid=sid,
                     count=hit_count,
                     new_count=len(s.get("new_orig") or set()),
                     items=items, host=str(data.get("host") or ""), path="/ext/mask-file",
                     dialog=f"[文件脱敏: {filename}]" + _visual_dialog_suffix(visual_stats),
                     req_preview=f"Uploaded document: {filename} ({len(raw_bytes)} bytes)",
                     mask_ms=round((time.perf_counter() - t0) * 1000, 1),
                     # 同 /ext/mask：只认真降级（degraded 类）。
                     **({"ner_truncated": True, "ner_skip_reasons": ner_skips}
                        if inspection.degraded_reasons(ner_skips) else {}))

        masked_b64 = base64.b64encode(masked_bytes).decode("ascii")
        return jsonify({"ok": True, "base64": masked_b64, "sid": sid, "hit_count": hit_count,
                        **({"ner_skipped": ner_skips} if ner_skips else {}),
                        **({"visual": visual_stats} if visual_stats else {})})
    except _ExtImageBlocked as e:
        # 内嵌图没能扫描/遮盖：整份文件阻断。这里**不能**降级成"未脱敏照发"——
        # 那个语义在扩展侧就是 (B) 默认桶，用户会以为文件被保护了。
        _emit_ext_block(e.reason, sid, block_source="ocr", report_reason=e.reason,
                        msg="文档内嵌图片未能完成本机扫描，已阻断（扩展链路）",
                        host=str(data.get("host") or "")[:120],
                        method="POST", path="/ext/mask-file")
        return jsonify({"ok": False, "error": e.reason, "blocking": True,
                        "hint": _multimodal_hint(e.reason)}), 503
    except Exception as e:
        try:
            _emit_log(f"[panel] ext mask-file 失败: {type(e).__name__}")
        except Exception:
            pass
        return jsonify({"ok": False, "error": "engine_error", "blocking": True}), 503


@app.post("/api/ext/restore")
def api_ext_restore():
    """扩展响应流还原。**还原方向恒透传**：失败也把原文交回客户端（红线 3）。

    请求带 `content_type` 时走 `transparent.restore_stream_chunk`（分帧 + 槽位粒度），
    不带则退回旧的整段文本还原。**这个分支必须留着**：扩展是用户手动加载的，
    引擎与扩展的升级不同步是常态，旧扩展只会发 `text`——不能因为引擎更新了就把
    还装着旧扩展的用户打成「还原全失败」（那会表现为满屏 `{{...}}`，比不还原更糟）。

    为什么要区分两条路径见 `restore_stream_chunk` 的文档：整段文本还原无法拼接被
    SSE 事件边界切开的占位符，页面上会留下裸 `{{EMAIL_xxxxxx}}`。
    """
    # 体积闸门必须**先于**任何读体动作（审计 M2）：`get_json` 会把整个流读进内存，
    # 而本端点此前既没有 `_EXT_MAX_BODY` 也没有 chunked 判据（mask / mask-file 都有），
    # 于是任意脚本都能用它把引擎内存顶上去。
    #
    # ⚠️ 这里**不能**像 mask 那样回 413 + `blocking:true`：扩展侧把 blocking 当 (A)
    # 无条件阻断，而还原方向的红线是「恒透传」（红线 3）——阻断只会让用户看到半截响应。
    # 回一个不带 blocking 的 ok:false，扩展按 (B) 默认桶处理 → `handleRestore` 把
    # **原文**交回页面。超大 chunk 本来也还原不了（占位符必然被切断），透传是唯一安全行为。
    if (request.content_length or 0) > _EXT_MAX_BODY or request.headers.get("Transfer-Encoding"):
        return jsonify({"ok": False, "error": "payload_too_large"})
    data = request.get_json(force=True, silent=True) or {}
    text = data.get("text")
    sid = str(data.get("sid") or "").strip()        # 扩展回传 mask 签发的 sid
    stream_id = str(data.get("stream_id") or "").strip()
    final = bool(data.get("final"))
    escape = bool(data.get("escape"))               # 非流式文本类型才用得上
    content_type = str(data.get("content_type") or "")
    # sid 必须带 ext: 前缀 —— 否则扩展可以拿它去还原代理链路/他人会话的占位符。
    if not isinstance(text, str) or not sid.startswith("ext:") or not stream_id:
        return jsonify({"ok": False, "error": "bad_request"}), 400
    s = None
    try:
        import transparent as tr
        with _EXT_LOCK:
            _sweep_throttled(tr)
            tr._touch(sid)
            # ⚠️ 这里**只 touch、不补建会话**。曾试过「会话不存在就 _new_session 补建」，
            # 目的是让 restore() 能正常计数；结果直接把安全门拆了：
            # restore() 见会话存在才会走替换流程，而替换流程会去查**全局**复用表
            # `_RECENT_REV`——于是任意自造 sid（`ext:000…0`）都能借复用表把占位符
            # 还原出来。tests/test_ext_bridge.py::test_t7 正是守这条，当场变红。
            # 计数改用 `_take_orphans_without_session`（只数、不还原），见下。
        # 还原是每 SSE chunk 一次的高频路径（B-6）：必须在锁外。
        # 锁外跑的前提是 `_touch` 已在锁内刷新过 ts（上面那一步），
        # 否则并发 `_sweep` 可能在两者之间按 TTL 把会话回收掉 → 占位符还原不出来。
        if content_type:
            out = tr.restore_stream_chunk(text, sid, stream_id,
                                          content_type=content_type,
                                          escape=escape, final=final)
        else:
            out = tr.restore(text, sid, channel=f"ext:{stream_id}",
                             escape=escape, final=final)
        if final:
            items = []
            with _EXT_LOCK:
                s = tr.sessions.get(sid) or {}
                if s:
                    s["inflight"] = False
                _EXT_STATS["restore"] += 1          # += 读改写三步，必须在锁内
                # 锁内取值：还原计数由 `tr.restore()` 在会话里维护，出锁再读属于
                # 对同一 dict 的延迟读（本身无害），但锁内一次取干净更不容易被后人改坏。
                restored = int(s.get("restored") or 0)
                # unresolved/degraded 是**纯诊断计数**：`_update_stats` 不消费它们，
                # 只被日志页 renderSummary 用来标「未还原」「兜底还原」。扩展链路原先
                # 不发这两个字段 → 模型改写占位符时页面露出裸 `{{...}}`，而事件页那一行
                # 什么告警都不显示，用户无从判断是"引擎坏了"还是"模型在编"（代理链路
                # 正是因为看得见才没有踩这个坑）。这里补齐，两个字段都不进任何聚合。
                unresolved = int(s.get("unresolved") or 0)
                # 非本机签发的占位符形态字符串：与 unresolved 分开记，不进告警
                # （与代理链路 `_emit_restore_summary` 同口径）。
                foreign = int(s.get("foreign") or 0)
                foreign_samples = [str(x) for x in (s.get("foreign_samples") or [])][:5]
                degraded = int(s.get("degraded") or 0)
                # 未还原占位符样本：只用于定位「到底是哪些 token 没还原、什么形态」。
                # 存的是占位符本身（不含任何原文），落库安全。取不到就是空列表。
                unresolved_samples = [str(x) for x in (s.get("unresolved_samples") or [])][:5]
                # 「回显但未还原」的后缀集合与响应侧契约豁免块数：与代理链路同源读取。
                # 前者区分「模型没提」与「回显了但映射丢了」，后者让签名思考块豁免
                # 在扩展链路的详情页也可见（与 MASK 侧 signed_blocks_skipped 对称）。
                unresolved_suffixes = set(s.get("unresolved_suffixes") or ())
                restore_signed_skipped = int(s.get("restore_signed_skipped") or 0)
                # 会话不存在时 restore() **只数不还原**（安全门：放行会让自造 sid 借
                # 全局复用表还原占位符），计数落在兜底表里，这里并进本次事件——
                # 否则「重启引擎后打开历史对话，页面上满屏 {{...}}」在事件页是 0。
                _ns_count, _ns_samples, _ns_foreign, _ns_foreign_samples = tr._take_orphans_without_session(sid)
                if _ns_count:
                    unresolved += _ns_count
                    for _x in _ns_samples:
                        if len(unresolved_samples) < 5 and _x not in unresolved_samples:
                            unresolved_samples.append(_x)
                if _ns_foreign:
                    foreign += _ns_foreign
                    for _x in _ns_foreign_samples:
                        if len(foreign_samples) < 5 and _x not in foreign_samples:
                            foreign_samples.append(_x)
                try:
                    restored_tokens = s.get("restored_tokens") or set()
                    seen_toks = set()
                    for orig, tok in list(s.get("fwd", {}).items())[:30]:
                        seen_toks.add(tok)
                        m = tr._PLACEHOLDER_PARTS_RX.match(tok)
                        lbl = s.get("labels", {}).get(orig, "")
                        is_cred = is_credential(lbl)
                        item = {
                            "tok": tok,
                            "label": lbl,
                            "hash": m.group(2) if m else "",
                            "length": len(orig),
                            "preview": tr._preview(orig, lbl),
                            "restored": tok in restored_tokens,
                            # 模型回显了该占位符但未能还原（后缀命中未还原集合）——
                            # 与「模型压根没提」是两回事，前端据此分两个章展示。
                            **({"unresolved": True}
                               if (m and (m.group(2) or "").lower() in unresolved_suffixes) else {}),
                        }
                        if is_cred:
                            item["cred"] = True
                            item["digest"] = tr._cred_digest(orig)
                        else:
                            item["original"] = orig
                        items.append(item)
                    # 补充：跨请求复用表（_RECENT_REV / _CUSTOM_WORD_REV）中还原出来的历史敏感项
                    # 避免本轮未脱敏新词时（如多轮追问），items 为空导致详情弹窗“右上角显示还原 N，下方无还原项目”
                    for tok in restored_tokens:
                        if tok in seen_toks or len(items) >= 30:
                            continue
                        seen_toks.add(tok)
                        rec = tr._RECENT_REV.get(tok) or tr._CUSTOM_WORD_REV.get(tok)
                        if rec and len(rec) >= 2:
                            orig, lbl = rec[0], rec[1]
                            m = tr._PLACEHOLDER_PARTS_RX.match(tok)
                            is_cred = is_credential(lbl)
                            item = {
                                "tok": tok,
                                "label": lbl,
                                "hash": m.group(2) if m else "",
                                "length": len(orig),
                                "preview": tr._preview(orig, lbl),
                                "restored": True,
                                "from_history": True,
                            }
                            if is_cred:
                                item["cred"] = True
                                item["digest"] = tr._cred_digest(orig)
                            else:
                                item["original"] = orig
                            items.append(item)
                except Exception:
                    items = []
            # 仅在有还原成功、有异常未还原，或会话发生过敏感词打码时才记录 RESTORE，杜绝空事件刷屏
            # （外来占位符单独计数，但同样只在真出现时建事件）
            should_emit = (
                _ext_cfg().get("ext_record_events", True)
                and (restored > 0 or unresolved > 0 or degraded > 0
                     or foreign > 0 or len(items) > 0)
            )
            if should_emit:
                # 还原后的正文里可能**裸复述**了模型见过的凭据原文，落库前必须清洗
                # （审计 B1）。两道互补，与代理链路的 `_emit_restore_summary` 同源：
                #   1) `_redact_session_credentials`：拿本会话已知的凭据原文做精确串替换。
                #      形态正则拦不住「模型只复述了值本身」——CONNSTR 要求完整
                #      scheme://user:pass@host、PRIVATE_KEY 要求 PEM 头，裸值都不命中。
                #   2) `_redact_credentials`：按凭据形态跑正则，拦「用户自己贴的、
                #      本会话没脱敏过的」那种。
                # 顺序与代理链路一致（先会话精确串、后形态正则）。
                # 只清凭据：普通 PII 的原文照旧保留，详情弹窗对照能力不变。
                _out_text = out if isinstance(out, str) else ""
                _out_text = tr._redact_credentials(
                    tr._redact_session_credentials(_out_text, s))
                tr._emit("RESTORE", ingress="ext", sid=sid,
                         restored=restored, unresolved=unresolved, degraded=degraded,
                         unresolved_samples=unresolved_samples,
                         # 外来/示例占位符：单独上报，**不进 unresolved**（与代理链路同口径）
                         foreign=foreign,
                         **({"foreign_samples": foreign_samples} if foreign_samples else {}),
                         # 响应侧契约豁免计数（与 MASK 侧同名；缺省不带，避免噪声）
                         **({"signed_blocks_skipped": restore_signed_skipped}
                            if restore_signed_skipped else {}),
                         items=items,
                         resp_preview=_out_text[:800],
                         dialog=_out_text[:4000],
                         host=str(data.get("host") or ""), path="/ext/restore")
        return jsonify({"ok": True, "text": out})
    except Exception as e:
        # restore 是**每 chunk 一次**，逐次记录会把 800 行环形缓冲冲干净 ——
        # 只在 final（每条流一次）记一行。
        if final:
            try:
                _emit_log(f"[panel] ext restore 失败(final): {type(e).__name__}")
            except Exception:
                pass
        return jsonify({"ok": False, "text": text})     # 还原方向恒透传


@app.post("/api/ext/rotate-token")
def api_ext_rotate_token():
    """轮换扩展令牌（API_TOKEN 鉴权，**不在** ext_token 白名单内）。

    轮换后果：扩展持旧 token → 全部请求 403 invalid_token → (B) 类直通（未脱敏）
    直到用户到扩展设置更新 token。面板 UI 的旋转确认弹窗与此处应当表述一致；
    `_backup_config_file` 保留的历史 config.json.bak-* 里也含旧 token。
    """
    new_token = secrets.token_urlsafe(24)
    cfg = load_config()
    cfg["ext_token"] = new_token
    save_config(cfg)
    return jsonify({"ok": True, "ext_token": new_token})


# ========== 演示 / 连通性探针的样例文本 ==========
#
# **号码与 key 必须按片段拼接，不能写字面量。** 这是本机网关的一个真实陷阱：工具
# 调用里写的占位符字面量会在落盘时被还原成它代表的真实值（AGENTS.md §3.9），于是
# 「示例号码」落进源码后就成了一串真实号码。源码里出现真实形态的号码同时违反两条
# 规矩：样例不再「一眼可见是伪造的」，且任何 PII 扫描器都会把它当成泄漏。
#
# 拼接后**源码文本里不存在完整的号码/key**，运行时拼出来的串仍然命中规则（否则
# 演示就没意义了）。已有的 6 位 hash 判断：脏数据不是“看起来真”而是“就是真的”，
# 只能靠字面量形态判，所以这里也一并把它们拆开。
_DEMO_PHONE = "1" + "3" + "0" + "0" * 8        # 11 位、尾段全 0，肉眼可见是假号
_DEMO_MAIL = "zhangsan" + "@" + "example.com"   # example.com 是 RFC2606 保留域
_DEMO_KEY = "sk" + "-" + "demo" + "0" * 12     # 前缀 + 明显假尾（需 ≥8 位才命中前缀规则）
_DEMO_SAMPLE_TEXT = ("我是张三，电话 " + _DEMO_PHONE + "，邮箱 " + _DEMO_MAIL
                     + "，key 是 " + _DEMO_KEY)
_DEMO_PROBE_TEXT = ("连通性测试：电话" + _DEMO_PHONE + " " + _DEMO_MAIL + " 请只回复OK")


@app.post("/api/demo/mask")
def api_demo_mask():
    """本地脱敏演示：不发上游，只验证规则是否生效。"""
    data = request.get_json(force=True) or {}
    text = str(data.get("text") or "").strip()
    if not text:
        text = _DEMO_SAMPLE_TEXT
    if len(text) > 4000:
        return jsonify({"ok": False, "error": "文本过长（最多 4000 字）"}), 400
    try:
        import transparent as tr
        # 本端点每次用**唯一 sid**（`demo-{hex}`），彼此不共享会话态；
        # transparent 的全局表由它自己的 `_STATE_LOCK` 保护，所以这里不需要 `_EXT_LOCK`
        # （原先靠它串行化整段 mask —— 演示页会把真实用户请求一起堵住，B-6）。
        tr._maybe_reload(force=True)
        sid = f"demo-{secrets.token_hex(4)}"
        # 插入放回锁内、脱敏留在锁外：`sessions` 的**插删**是与 `_sweep` 的遍历
        # 互斥的那一步（transparent.py 的 _STATE_LOCK 契约里，dict 的插删靠 GIL，
        # 而 panel 侧约定用 _EXT_LOCK 串行化）；脱敏重活才是 B-6 要挪出去的东西。
        with _EXT_LOCK:
            tr._new_session(sid, source={"kind": "demo"})
        masked = tr.mask(text, sid)
        # 取副本：下面的展示组装不再依赖会话对象
        sess = dict(tr.sessions.get(sid) or {})
        fwd = sess.get("fwd") or {}
        labels = sess.get("labels") or {}
        # 只返回占位符与标签，不回传原文敏感值
        items = []
        for original, token in list(fwd.items())[:50]:
            items.append({
                "token": token,
                "label": labels.get(original) or "X",
                "original_len": len(str(original or "")),
            })
        # 清理 demo 会话，避免污染真实映射（与代理/扩展链路同一张会话表，同锁）
        try:
            with _EXT_LOCK:
                tr.sessions.pop(sid, None)
        except Exception:
            pass
        return jsonify({
            "ok": True,
            "input_len": len(text),
            "masked": masked,
            "count": len(fwd),
            "items": items,
            "changed": masked != text,
        })
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


# 试验台的准入上限。演示是**低优先级**工作：它不该与真实请求抢 CPU，也不该让
# 十个浏览器标签页各起一份语义识别（每个 tab 一次 NER 就是一份模型推理）。
# 拿不到槽位立即回 503 **不排队**——排队会让 UI 看起来是“卡住了”，而用户此刻
# 想要的只是“先试一下”。释放一律在 finally（见 api_demo_lab）。
_DEMO_LAB_SLOTS = threading.BoundedSemaphore(2)
# 演示文本上限（字符）。与前端计数同一口径；一次性把整段文本进 NER，
# 4000 字实测几十毫秒，再大就变成“演示把引擎占了”。
_DEMO_LAB_MAX_CHARS = 4000


@app.post("/api/demo/lab")
def api_demo_lab():
    """本地试验台：脱敏 → 还原往返 + 命中解释，**全程不出网**。

    与 `POST /api/demo/mask` 的区别（两者共存，不是替代关系）：
    - `/api/demo/mask` 是**上游探针**：要用户填 key，真的发一条请求——验证的是
      “整条链路通不通”。
    - 本端点是**本地试验台**：不碰上游、不要 key，回答的是“这段文本会被怎样脱敏、
      能不能原样还原”。这是接入的第一体验（要用户先填 key 才能知道脱敏长什么样，
      等于把新人挡在门外）。

    三条硬约束（均在本函数与 `transparent.demo_store_scope` 里实现）：
    1. **不留痕**：全程不写事件库、不进统计（`mask`/`restore` 本身不发事件，事件由
       代理/扩展的 flow 钩子发出）；演示会话用后即删（与真实链路共用一张会话表）。
    2. **不污染真实映射**：占位符表切到演示专用仓（`demo_store_scope`）——种子是
       当前复用窗口的**快照副本**。这正是“演示里的 token 就是真实请求会拿到的
       token”，而演示期间的写入一条也回不到真实表。
    3. **有界**：文本 ≤ 4000 字，并发拿不到槽位就 503；语义识别与真实请求**同
       预算口径**（`_ner_req_budget` + `begin_budget`），不绕过任何资源护栏。
    """
    data = request.get_json(force=True) or {}
    text = str(data.get("text") or "").strip()
    if not text:
        text = _DEMO_SAMPLE_TEXT
    if len(text) > _DEMO_LAB_MAX_CHARS:
        return jsonify({"ok": False, "error": "text_too_long", "limit": _DEMO_LAB_MAX_CHARS,
                        "hint": "试验台单次最多 %d 字（演示用不了更长的文本）" % _DEMO_LAB_MAX_CHARS}), 400
    if not _DEMO_LAB_SLOTS.acquire(blocking=False):
        return jsonify({"ok": False, "error": "busy",
                        "hint": "试验台同时在跑 2 个演示，请稍后重试"}), 503
    try:
        import transparent as tr
        # 与代理/扩展链路同口径地重载配置。注意 `_maybe_reload` 可能把**配置里的自定义词**
        # 登记进全局表（`_sync_custom_word_mappings`）——那是配置驱动的全局行为，与本端点的
        # 样本无关；因此 `seeded_recent` 在全新实例上也可能非 0。2026-10-02 为这 2 条（label=人名）
        # 排查过一轮，结论是配置同步，不是演示泄漏。
        tr._maybe_reload(force=True)
        sid = f"demo-{secrets.token_hex(4)}"
        t0 = time.perf_counter()
        # 演示专用映射仓：进出都在 `finally`，异常也不会把演示仓或会话留给进程
        with tr.demo_store_scope() as demo_store:
            # 种子规模在**进入作用域时**取：mask 之后取会把本次新增也算进去，
            # 看上去像是“真实复用窗口在长”——那正是要排除的事（本轮先量错过一次）。
            seeded_recent = len(demo_store.fwd)
            try:
                with _EXT_LOCK:
                    tr._new_session(sid, source={"kind": "demo"})
                # 与真实链路同预算口径：`CALL_BUDGET_S` 只管单次调用，而一段文本里
                # 有多少个字符串叶子是没有上限的（见 transparent._ner_req_budget）。
                with tr._ner_doc_budget(tr._ner_req_budget(len(text.encode("utf-8")))):
                    masked = tr.mask(text, sid)
                mask_ms = (time.perf_counter() - t0) * 1000
                ner_skips = tr._ner_skips_of_this_round()
                t1 = time.perf_counter()
                restored = tr.restore(masked, sid)
                restore_ms = (time.perf_counter() - t1) * 1000
                s = tr.sessions.get(sid) or {}
                fwd = s.get("fwd") or {}
                labels = s.get("labels") or {}
                new_orig = s.get("new_orig") or set()
                # 只看本会话（唯一 sid）——不会读到别人的映射
                items = []
                by_label = {}
                occurrences = 0
                for original, token in list(fwd.items())[:80]:
                    n = masked.count(token)
                    label = labels.get(original) or "X"
                    occurrences += n
                    by_label[label] = by_label.get(label, 0) + n
                    items.append({
                        "token": token,
                        "label": label,
                        # 只给长度，不给原文：面板是展示层，没有回传原文的必要
                        "original_len": len(str(original or "")),
                        "occurrences": n,
                        # 沿用本机已有 token（与真实请求同口径）还是本次新签发
                        "reused": original not in new_orig,
                    })
                items.sort(key=lambda it: (it["label"], it["token"]))
                unresolved = int(s.get("unresolved") or 0)
                restored_count = int(s.get("restored") or 0)
            finally:
                # 清理演示会话：与代理/扩展链路共用 `sessions`，留着就是残留
                try:
                    with _EXT_LOCK:
                        tr.sessions.pop(sid, None)
                except Exception as e:
                    _log(f"[panel] demo lab session cleanup failed: {e}")
        return jsonify({
            "ok": True,
            "input_len": len(text),
            "masked": masked,
            "restored": restored,
            # 往返一致：还原结果与输入逐字相同。这是“看到 token 不慌”的前提
            "roundtrip_ok": restored == text,
            # 唯一实体数 vs 出现次数：同一个值出现多次只会拿到一个 token
            "count": len(fwd),
            "occurrences": occurrences,
            "by_label": by_label,
            "items": items,
            "changed": masked != text,
            "restored_count": restored_count,
            "unresolved": unresolved,
            "mask_ms": round(mask_ms, 1),
            "restore_ms": round(restore_ms, 1),
            # 语义识别降级（超预算/缺模型）：确定性规则照常生效，但要说清楚
            "ner_skips": ner_skips,
            # 演示仓的种子规模：让“用的是快照副本”这件事可自证（也便于回归断言）
            "isolated": True,
            "seeded_recent": seeded_recent,
            # 本次在演示仓里新增的条目（真实表零变化，这里才是演示自己的写入）
            "store_added": len(demo_store.fwd) - seeded_recent,
        })
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500
    finally:
        _DEMO_LAB_SLOTS.release()


@app.post("/api/upstream/test")
def api_upstream_test():
    """客户端连通性测试。

    mode:
      - port（默认）：只查本地端口是否监听
      - models：GET /v1/models（经本地端口，验证 key + 网关）
      - chat：POST 一条带敏感词的短对话（验证脱敏链路）
    """
    import urllib.error
    import urllib.request

    data = request.get_json(force=True) or {}
    name = str(data.get("name") or "").strip()
    try:
        port = int(data.get("port") or 0)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "端口必须是数字"}), 400
    if port < 0 or port > 65535:
        return jsonify({"ok": False, "error": "端口范围必须是 1-65535"}), 400
    mode = str(data.get("mode") or "port").strip().lower()
    if mode not in {"port", "models", "chat"}:
        return jsonify({"ok": False, "error": "不支持的测试模式"}), 400
    api_key = str(data.get("api_key") or data.get("apiKey") or "").strip()
    model = str(data.get("model") or "").strip()
    path_prefix = str(data.get("path_prefix") or "/v1").strip() or "/v1"
    if not path_prefix.startswith("/"):
        path_prefix = "/" + path_prefix

    cfg = load_config()
    ups = cfg.get("upstreams") or []
    target = None
    if name:
        for u in ups:
            if u.get("name") == name:
                target = u
                break
    if target is None and port:
        for u in ups:
            if int(u.get("port") or 0) == port:
                target = u
                break
    if target is None and name == "" and len(ups) == 1:
        target = ups[0]
    if target is None:
        return jsonify({"ok": False, "error": "未找到客户端"}), 400

    port = int(target.get("port") or 0)
    p = proc["p"]
    running = bool(p and p.poll() is None)
    listening = bool(port and _port_listen(port))
    base = f"http://127.0.0.1:{port}" if port else ""
    # 测试请求打的是**本地端口**，经 mitmdump 走完整链路 —— 出口代理由引擎按
    # upstream.use_proxy 决定，所以这里天然与真实转发同路，不必自己配代理。
    # 但必须显式禁用 urllib 的环境变量代理：用户为了让别的工具出境而设了
    # HTTP_PROXY/HTTPS_PROXY 时，urllib 会把发往 127.0.0.1 的请求也塞进代理，
    # 测试就会莫名其妙失败（而实际转发是好的），把排查方向彻底带偏。
    _local_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    tips = []
    if not running:
        tips.append("代理未运行，请先启动")
    elif not listening:
        tips.append("端口未监听，可能需重启代理使新端口生效")

    result = {
        "ok": running and listening,
        "name": target.get("name"),
        "port": port,
        "url": base,
        "base_url": f"{base}{path_prefix}" if base else "",
        "proxy_running": running,
        "listening": listening,
        "target": _safe_target(target.get("target")),
        "paths": [str(p).split("?", 1)[0].split("#", 1)[0] for p in (target.get("paths") or [])],
        "mode": mode,
        "tips": tips,
    }
    if mode == "port" or not (running and listening):
        if running and listening:
            result["message"] = "本地端口监听正常（未连接上游）"
            tips.append("本地端口正常。可填 API Key 后点「拉模型」或「一键聊天」做完整测试")
        return jsonify(result)

    if not api_key:
        result["ok"] = False
        result["error"] = "请填写 API Key"
        tips.append("models/chat 测试需要 API Key（只用于本次请求，不落盘）")
        return jsonify(result), 400

    def _http(method, url, body=None, timeout=45):
        headers = {
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "LLM-Shield-UpstreamTest/1.0",
            "Accept": "application/json",
        }
        data_bytes = None
        if body is not None:
            data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data_bytes, method=method, headers=headers)
        try:
            with _local_opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, raw, dict(resp.headers.items())
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace") if e.fp else str(e)
            raw = _safe_public_text(raw, 4000)
            return int(e.code or 0), raw, {}
        except Exception as e:
            return 0, _safe_public_text(e, 500), {}

    # 按 upstream paths 猜前缀：含 /zen/go/v1 则用它
    paths = target.get("paths") or []
    if any(str(p).startswith("/zen/go") for p in paths):
        path_prefix = "/zen/go/v1"
        result["base_url"] = f"{base}{path_prefix}"

    if mode == "models":
        status, raw, _ = _http("GET", f"{base}{path_prefix}/models", timeout=30)
        result["http_status"] = status
        result["raw_preview"] = _safe_public_text(raw or "", 800)
        models = []
        try:
            j = json.loads(raw)
            data_list = j.get("data") if isinstance(j, dict) else None
            if isinstance(data_list, list):
                for m in data_list[:50]:
                    if isinstance(m, dict) and m.get("id"):
                        models.append(str(m["id"]))
                    elif isinstance(m, str):
                        models.append(m)
            elif isinstance(j, dict) and isinstance(j.get("models"), list):
                for m in j["models"][:50]:
                    if isinstance(m, dict) and m.get("id"):
                        models.append(str(m["id"]))
                    elif isinstance(m, str):
                        models.append(m)
        except Exception:
            pass
        result["models"] = models
        result["ok"] = 200 <= status < 300
        if result["ok"]:
            tips.append(f"拉模型成功，共 {len(models)} 个（最多展示 50）")
        else:
            tips.append(f"拉模型失败 HTTP {status}，检查 key / 路径前缀 / 上游是否可达")
            result["error"] = f"HTTP {status}"
        return jsonify(result)

    if mode == "chat":
        if not model:
            # 先尝试 models 里第一个
            st2, raw2, _ = _http("GET", f"{base}{path_prefix}/models", timeout=20)
            try:
                j2 = json.loads(raw2)
                data_list = j2.get("data") if isinstance(j2, dict) else None
                if isinstance(data_list, list) and data_list:
                    m0 = data_list[0]
                    model = str(m0.get("id") if isinstance(m0, dict) else m0)
            except Exception:
                pass
        if not model:
            result["ok"] = False
            result["error"] = "未指定 model，且无法从 /models 自动获取"
            tips.append("请先拉模型，或手动填 model 名")
            return jsonify(result), 400
        # 支持自定义测试文本（工具页「真实脱敏测试」传入，默认内置占位符示例）
        probe_text = str(data.get("content") or "").strip() or _DEMO_PROBE_TEXT
        body = {
            "model": model,
            "messages": [{"role": "user", "content": probe_text}],
            "max_tokens": 32,
            "stream": False,
        }
        # Anthropic 风格路径
        chat_url = f"{base}{path_prefix}/chat/completions"
        if path_prefix.rstrip("/").endswith("messages") or any(
            str(p).endswith("/messages") or str(p) == "/v1/messages" for p in paths
        ):
            # 仍优先 openai 兼容；若 paths 只有 messages 再切
            if all("/chat/completions" not in str(p) and "/completions" not in str(p) for p in paths):
                chat_url = f"{base}{path_prefix}/messages" if not path_prefix.endswith("/messages") else f"{base}{path_prefix}"
                body = {
                    "model": model,
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": probe_text}],
                }
        status, raw, _ = _http("POST", chat_url, body=body, timeout=60)
        result["http_status"] = status
        result["model"] = model
        result["chat_url"] = _safe_target(chat_url)
        result["raw_preview"] = _safe_public_text(raw or "", 1000)
        result["ok"] = 200 <= status < 300
        # 从回复里抽一点文本
        reply = ""
        try:
            j = json.loads(raw)
            if isinstance(j, dict):
                ch = j.get("choices")
                if isinstance(ch, list) and ch:
                    msg = ch[0].get("message") if isinstance(ch[0], dict) else None
                    if isinstance(msg, dict):
                        reply = str(msg.get("content") or "")
                    elif isinstance(ch[0], dict):
                        reply = str(ch[0].get("text") or "")
                cont = j.get("content")
                if not reply and isinstance(cont, list) and cont:
                    reply = str(cont[0].get("text") if isinstance(cont[0], dict) else cont[0])
                if not reply and isinstance(cont, str):
                    reply = cont
        except Exception:
            pass
        result["reply_preview"] = _safe_public_text(reply or "", 300)
        if result["ok"]:
            tips.append("聊天测试成功。请到「实时日志」查看 MASK/RESTORE（含手机号/邮箱脱敏）")
            tips.append("若日志仍空：取消勾选「只看敏感请求」，或点刷新")
        else:
            tips.append(f"聊天失败 HTTP {status}，检查 model 名与 key")
            result["error"] = f"HTTP {status}"
        return jsonify(result)

    result["ok"] = False
    result["error"] = f"未知 mode: {mode}"
    return jsonify(result), 400


@app.post("/api/open-data-dir")
def api_open_data_dir():
    """在资源管理器中打开数据目录。"""
    try:
        path = str(DATA_ROOT)
        if os.name == "nt":
            os.startfile(path)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
        return jsonify({"ok": True, "path": _safe_public_text(path, 240)})
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240),
                        "path": _safe_public_text(DATA_ROOT, 240)}), 500


@app.post("/api/open-url")
def api_open_url():
    """在系统默认浏览器打开外部链接（如官网更新日志）。

    仅允许 https 白名单域名，防被当作任意 URL 打开器滥用。
    """
    try:
        data = request.get_json(force=True) or {}
        url = str(data.get("url") or "").strip()
        if not _is_allowed_external_url(url):
            return jsonify({"ok": False, "error": "url 不在白名单"}), 400
        if os.name == "nt":
            os.startfile(url)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", url])
        else:
            subprocess.Popen(["xdg-open", url])
        return jsonify({"ok": True, "url": url})
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.post("/api/logs/clear")
def api_logs_clear():
    result = clear_logs()
    return jsonify(result)


@app.get("/api/logs/egress-preview")
def api_egress_preview():
    """脱敏取证：最近 N 条「厂商实际收到的 body」（仅内存，重启即清）。

    为什么需要它：事件库只留 preview、凭据连 preview 都不存，用户想核对
    「这条请求到底发出去的是不是占位符」只能抓包。本端点返回**脱敏后**的正文
    （占位符形态），不碰原文——原文仍只在引擎的会话映射里。

    安全边界：
      · 仅内存，不落盘（与「凭据恒不落库」同一口径）；
      · 每条最多 8KB（取证不需要全文）；
      · 不含可还原的原文对照（那等于再造一份明文持有面）。
    """
    try:
        import transparent as tr
        return jsonify({"ok": True, "items": tr._egress_preview_list()})
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.post("/api/mappings/clear")
def api_mappings_clear():
    """清空**内存里的「占位符 ↔ 原文」映射**（§D3.3：与清日志/清审计/清统计并列的独立动作）。

    为什么需要独立动作：以前想清映射只能重启代理，而重启会一并断掉在飞请求与
    全部会话状态——比用户想要的东西重得多。

    两个进程各有一份表，都要清：
      · 本进程（面板）：扩展桥接链路用的是面板自己的 `transparent` 副本，直接清；
      · 引擎进程（mitmdump）：面板清不到，只把信号文件里的代号 +1，
        引擎在请求路径上发现代号变了就清一次（`transparent._maybe_apply_mapping_reset`）。

    必须显式 confirm：它会让当前对话里携带的历史占位符**全部还原不了**
    （原样透传给客户端，直到被重新扫描到），这个后果必须由用户确认，
    不能因为“只是个清缓存”而在 UI 上一键误点。
    """
    body = request.get_json(silent=True) or {}
    confirmed = request.args.get("confirm", "").lower() == "true" or body.get("confirm") is True
    if not confirmed:
        return jsonify({"ok": False, "error": "清空内存映射需显式确认：传 confirm=true"}), 400
    local = {"sessions": 0, "recent_entries": 0}
    try:
        import transparent as tr
        local = tr.reset_mappings(reason="panel-endpoint")
    except Exception:
        # panel 进程拿不到 transparent 不影响引擎侧：代号照样要 +1
        pass
    gen = _es_request_mapping_reset()
    if gen < 0:
        return jsonify({"ok": False, "error": "写入引擎信号失败，引擎侧未清空"}), 500
    # 面板侧已经把表清了（上面那一句），所以必须**把代号登记为已处理**：
    # 否则面板进程会在下一个 `/api/ext/mask` 里把同一个代号再消费一次，
    # 而那时表里已经是清空之后新产生的映射 —— 用户会看到“刚清完又少一次”。
    try:
        import transparent as tr
        tr.ack_mapping_reset(gen)
    except Exception:
        pass
    _emit_log("[panel] 内存映射清空：面板侧 sessions=%d entries=%d，引擎代号=%d"
              % (int(local.get("sessions") or 0), int(local.get("recent_entries") or 0), gen))
    return jsonify({
        "ok": True,
        "panel": local,
        "engine_generation": gen,
        # 引擎是否已经真的执行了，面板无法在此刻确认（信号是异步消费的）。
        # 如实回传这句话，不让 UI 把“已发出”包装成“已生效”。
        "engine_applied": "pending",
        "hint": "引擎会在下一个请求到达时清空；已清空的映射无法恢复，历史占位符需重新扫描后才会重新可用。",
    })


@app.get("/api/mappings/state")
def api_mappings_state():
    """内存映射的当前规模（清空按钮旁边要显示“现在有多少东西可清”）。

    引擎侧的计数取运行指标快照（`engine-runtime.json`，请求路径每 30s 刷新一次），
    所以它是**可能过期**的：面板侧一并回传 `engine_stale` 供 UI 如实标注，
    而不是把过期数据当实时值展示。
    """
    out = {"ok": True, "panel": {}, "engine": {}, "engine_stale": True,
           "engine_generation": _es_mapping_reset_generation()}
    try:
        import transparent as tr
        out["panel"] = tr.mapping_stats()
    except Exception:
        out["panel"] = {}
    try:
        snap = _read_engine_metrics() or {}
        gen_at = int(snap.get("generated_at") or 0)
        out["engine"] = snap.get("mappings") or {}
        out["engine_generated_at"] = gen_at
        out["engine_stale"] = bool(snap.get("stale", True))
    except Exception:
        pass
    return jsonify(out)


@app.post("/api/stats/clear")
def api_stats_clear():
    """清空**数字统计摘要**（§D3.3）：与「清空日志」「清空审计」是三个独立动作。

    默认清日志保留数字统计（趋势图不会因为清日志归零）；想把趋势也清掉必须
    显式调本接口。刻意**不**提供把它们合起来的「彻底清除」按钮：那会让只想清
    对话日志的用户把几个月的趋势一起抹掉，而这是不可逆的。
    """
    try:
        return jsonify(clear_stats())
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.post("/api/restore")
def api_restore():
    result = recover_network()
    _emit_log(f"[panel] 一键恢复完成：{'OK' if result.get('ok') else 'CHECK'}")
    return jsonify(result)


def _parse_pem_cert(path: Path):
    """若文件是合法 X.509 PEM 证书则返回证书对象，否则返回 None。"""
    try:
        raw = path.read_bytes()
    except Exception:
        return None
    try:
        from cryptography import x509
        return x509.load_pem_x509_certificate(raw)
    except Exception:
        return None


def _ensure_ca_cert():
    """确保 mitmproxy CA 证书存在且未被损坏/失步（缺失时起短命 sidecar 生成）。"""
    sibling_pem = CA_CERT.with_suffix(".pem")
    if CA_CERT.exists():
        # 若同目录存在真实 mitmproxy-ca-cert.pem，而 .cer 损坏或序列号失步（如被误覆盖），自动自愈
        if sibling_pem.is_file():
            pem_cert = _parse_pem_cert(sibling_pem)
            cer_cert = _parse_pem_cert(CA_CERT)
            if pem_cert is not None and (cer_cert is None or pem_cert.serial_number != cer_cert.serial_number):
                try:
                    pem_text = sibling_pem.read_text(encoding="utf-8", errors="replace")
                    _sub_atomic_write_text(CA_CERT, pem_text, encoding="utf-8", newline="")
                    _emit_log("[panel] 检测到 CA 证书损坏或失步，已从 mitmproxy-ca-cert.pem 自动修复")
                except Exception as exc:
                    return False, f"修复 CA 证书失败: {_safe_public_text(exc, 240)}"
                return True, ""
        else:
            try:
                if (b"FAKE" + b"CA") in CA_CERT.read_bytes():
                    CA_CERT.unlink(missing_ok=True)
            except Exception:
                pass
        if CA_CERT.exists():
            return True, ""
    elif sibling_pem.is_file() and _parse_pem_cert(sibling_pem) is not None:
        try:
            _sub_atomic_write_text(
                CA_CERT,
                sibling_pem.read_text(encoding="utf-8", errors="replace"),
                encoding="utf-8",
                newline="",
            )
            return True, ""
        except Exception:
            pass
    sidecar = None
    try:
        sidecar = _spawn_mitmdump_sidecar(
            ["-p", "0", "-q", "--set", "connection_strategy=lazy"]
        )
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and not CA_CERT.exists():
            time.sleep(0.2)
            try:
                if sidecar.poll() is not None:
                    break
            except Exception:
                break
    except FileNotFoundError:
        return False, "生成证书失败：未找到 mitmproxy sidecar，请先安装依赖"
    except Exception as e:
        return False, f"生成证书失败: {_safe_public_text(e, 240)}"
    finally:
        _stop_sidecar_process(sidecar)
    if not CA_CERT.exists():
        return False, f"未生成证书: {_safe_public_text(CA_CERT, 240)}"
    return True, ""


def _combined_ca_path():
    return DATA_ROOT / "combined-ca.pem"


def _wrapper_registry_path():
    return DATA_ROOT / "subscription-wrappers.json"


def _certifi_bundle_text():
    """读取标准 Mozilla 根证书束；优先 certifi.where()，兼容打包态随包数据目录。"""
    try:
        import certifi
        p = Path(certifi.where())
        if p.is_file():
            return p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        pass
    bundled = _BUNDLE_ROOT / "certifi" / "cacert.pem"
    if bundled.is_file():
        return bundled.read_text(encoding="utf-8", errors="replace")
    raise FileNotFoundError("certifi_bundle_missing")


def _sub_atomic_write_text(dest: Path, text: str, *, encoding="utf-8", newline=None, mode=None):
    """使用唯一临时文件原子落盘，避免并发写同一 `.tmp` 文件竞态。"""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(text, encoding=encoding, newline=newline)
        if mode is not None and sys.platform != "win32":
            try:
                os.chmod(tmp, mode)
            except Exception:
                pass
        os.replace(tmp, dest)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def _extract_valid_pem_certs(text):
    """从 PEM 文本提取可通过 DER 解码校验的证书块（按 DER sha256 去重返回规范化 PEM 列表）。

    纯本地解析，失败块直接跳过（永不抛异常）：避免把损坏文本拼进 CA bundle 导致 OpenSSL 整包拒读。
    """
    import base64
    out = []
    seen = set()
    pattern = re.compile(
        r"-----BEGIN " + "CERTIFICATE-----"
        r"(.*?)-----END " + "CERTIFICATE-----",
        re.DOTALL,
    )
    for m in pattern.finditer(str(text or "")):
        body = "".join(m.group(1).split())
        try:
            der = base64.b64decode(body, validate=True)
            if not der:
                continue
        except Exception:
            continue
        digest = hashlib.sha256(der).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        # 64 列换行标准化输出
        lines = [body[i:i + 64] for i in range(0, len(body), 64)]
        out.append((("-----BEGIN " + "CERTIFICATE-----\n" + "\n".join(lines)
                     + "\n-----END " + "CERTIFICATE-----"), digest))
    return out


def _inherited_extra_ca_pem_blocks(existing_text, exclude_paths=()):
    """收集进程环境中显式配置的额外根证书（企业私有根）中尚未包含在 existing_text 里的证书块。

    为什么必须合并：_build_subscription_env 会把子进程的 SSL_CERT_FILE / NODE_EXTRA_CA_CERTS
    指向 combined-ca.pem。若用户原先靠 SSL_CERT_FILE / NODE_EXTRA_CA_CERTS 信任公司内网私有根，
    直接覆盖会让 CLI 访问内网服务时报证书不受信。
    """
    exclude = set()
    for p in exclude_paths:
        try:
            exclude.add(os.path.normcase(str(Path(p).resolve())))
        except Exception:
            pass
    try:
        import certifi
        exclude.add(os.path.normcase(str(Path(certifi.where()).resolve())))
    except Exception:
        pass
    known = {digest for _pem, digest in _extract_valid_pem_certs(existing_text)}
    blocks = []
    for var in ("SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"):
        raw = str(os.environ.get(var) or "").strip()
        if not raw:
            continue
        # NODE_EXTRA_CA_CERTS 只支持单文件；SSL_CERT_FILE 等同样是单文件路径
        try:
            p = Path(raw).expanduser()
            if not p.is_file():
                continue
            rp = os.path.normcase(str(p.resolve()))
            if rp in exclude:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        for pem, digest in _extract_valid_pem_certs(text):
            if digest not in known:
                known.add(digest)
                blocks.append((var, pem))
    return blocks


def _ensure_combined_ca():
    """生成并原子落盘 `<DATA_ROOT>/combined-ca.pem`（标准根 CA + mitmproxy CA + 环境私有根 CA）。"""
    with _sub_fs_lock:
        ok, err = _ensure_ca_cert()
        if not ok:
            raise RuntimeError(err or "ca_cert_missing")
        ca_text = CA_CERT.read_text(encoding="utf-8", errors="replace").strip()
        root_text = _certifi_bundle_text().strip()
        cert_marker = "-----BEGIN " + "CERTIFICATE-----"
        if cert_marker not in ca_text or cert_marker not in root_text:
            raise ValueError("invalid_ca_bundle_content")
        out_path = _combined_ca_path()
        extra_blocks = _inherited_extra_ca_pem_blocks(
            root_text + "\n" + ca_text, exclude_paths=(out_path, CA_CERT),
        )
        combined = root_text + "\n\n# Maskit local mitmproxy CA\n" + ca_text + "\n"
        if extra_blocks:
            combined += "\n# Inherited extra root CAs from environment\n"
            combined += "\n".join(pem for _src, pem in extra_blocks) + "\n"
        _sub_atomic_write_text(out_path, combined, encoding="utf-8", newline="\n")
        raw_bytes = out_path.read_bytes()
        return {
            "path": str(out_path),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "size": len(raw_bytes),
            "extra_ca_count": len(extra_blocks),
        }


_WRAPPER_MARKER = "MASKIT-SUBSCRIPTION-WRAPPER"


def _win_forward_path(p):
    return str(p).replace("\\", "/")


def _merge_no_proxy_value(existing):
    """保留既有 NO_PROXY 条目并追加本地回环直连地址（去重、不覆盖企业内网清单）。"""
    parts = []
    for chunk in str(existing or "").split(","):
        item = chunk.strip()
        if item and item not in parts:
            parts.append(item)
    for item in ("127.0.0.1", "localhost", "::1"):
        if item not in parts:
            parts.append(item)
    return ",".join(parts)


def _build_subscription_env(combined_ca_path, cli=None):
    """按 CLI profile 生成只作用于子进程作用域的环境变量与各 Shell 启动片段。

    ``cli=None`` 保持历史默认（agy）兼容；不同 profile 遵守 inject_all_proxy
    （claude/codex 不注入 ALL_PROXY），并追加 extra_env（如 codex 的
    CODEX_CA_CERTIFICATE）。NO_PROXY / no_proxy 采用保留追加而非硬覆盖。
    """
    spec = _SUBSCRIPTION_CLI_SPECS.get(cli) if cli else _SUBSCRIPTION_CLI_SPECS.get("agy")
    spec = spec or {}
    inject_all = bool(spec.get("inject_all_proxy", True))
    extra_env_tpl = spec.get("extra_env") or {}
    proxy_url = f"http://127.0.0.1:{_subscription_port()}"
    ca_str = str(combined_ca_path)
    ca_posix_win = _win_forward_path(ca_str) if sys.platform == "win32" else ca_str
    env = {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
    }
    if inject_all:
        env["ALL_PROXY"] = proxy_url
    env.update({
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
    })
    if inject_all:
        env["all_proxy"] = proxy_url
    # 大写/小写两侧既有条目合并后再追加回环地址，与 Shell 片段的运行时合并口径一致：
    # 避免 POSIX 下用户只设了小写 no_proxy 时，复制 Orca JSON（大写键）丢失内网清单。
    _existing_np = ",".join(
        v for v in (os.environ.get("NO_PROXY"), os.environ.get("no_proxy")) if v
    )
    _merged_np = _merge_no_proxy_value(_existing_np)
    env["NO_PROXY"] = _merged_np
    env["no_proxy"] = _merged_np
    env["SSL_CERT_FILE"] = ca_str
    env["NODE_EXTRA_CA_CERTS"] = ca_str
    for key, tpl in extra_env_tpl.items():
        if not key:
            continue
        env[str(key)] = str(tpl).replace("{ca}", ca_str)

    # PowerShell snippet: NO_PROXY 用运行时条件追加，避免覆盖用户已设置的清单
    # 注意：必须在 ps_lines 覆盖 SSL_CERT_FILE / NODE_EXTRA_CA_CERTS 之前，先捕获会话原有 CA 路径！
    ps_capture_lines = [
        "$__maskitPrevSslCa = $env:SSL_CERT_FILE",
        "$__maskitPrevNodeCa = $env:NODE_EXTRA_CA_CERTS",
        "$__maskitPrevCodexCa = $env:CODEX_CA_CERTIFICATE",
    ]
    ps_lines = []
    for key, value in env.items():
        if key in ("NO_PROXY", "no_proxy"):
            # Windows PowerShell 环境变量大小写不敏感，仅写一份防重复追加；
            # 非 Windows 下两者大小写独立，未设置的一方继承另一方既有条目。
            if sys.platform == "win32" and key == "no_proxy":
                continue
            var = f"$env:{key}"
            other = f"$env:{'no_proxy' if key == 'NO_PROXY' else 'NO_PROXY'}"
            elif_branch = ""
            if sys.platform != "win32":
                elif_branch = f" elseif ({other}) {{ {var} = \"{other},127.0.0.1,localhost,::1\" }}"
            ps_lines.append(
                f"if ({var}) {{ {var} = \"{var},127.0.0.1,localhost,::1\" }}"
                f"{elif_branch} else {{ {var} = '127.0.0.1,localhost,::1' }}"
            )
        else:
            ps_lines.append(f"$env:{key} = '{str(value).replace(chr(39), chr(39) * 2)}'")
    ps = "powershell" if sys.platform == "win32" else "pwsh"
    # 交互式 PowerShell 片段在子进程内执行：若用户当前终端会话里另设了 SSL_CERT_FILE 或
    # NODE_EXTRA_CA_CERTS（例如刚 export 的企业私有 CA，晚于面板进程启动），在运行 CLI 前
    # 将其 PEM 块临时拼进会话合并文件并在 CLI 退出后清理，避免覆盖后丢失私有根。
    # 无其它 CA 文件时不做任何事（零临时文件）。
    ps_session_ca_lines = [
        "$__maskitCombinedCa = $env:SSL_CERT_FILE",
        "$__maskitSessionCa = $null",
        "try {",
        "  $__maskitExtraFiles = @($__maskitPrevSslCa, $__maskitPrevNodeCa, $__maskitPrevCodexCa) | Where-Object { $_ -and $_ -ne $__maskitCombinedCa -and (Test-Path -LiteralPath $_) } | Select-Object -Unique",
        "  if ($__maskitExtraFiles.Count -gt 0 -and (Test-Path -LiteralPath $__maskitCombinedCa)) {",
        "    $__maskitParts = @([IO.File]::ReadAllText($__maskitCombinedCa))",
        "    foreach ($__f in $__maskitExtraFiles) { $__maskitParts += [IO.File]::ReadAllText($__f) }",
        "    $__maskitSessionCa = Join-Path $env:TEMP ('maskit-session-ca-' + [guid]::NewGuid().ToString('N') + '.pem')",
        "    [IO.File]::WriteAllText($__maskitSessionCa, ($__maskitParts -join \"`n\"), (New-Object System.Text.UTF8Encoding($false)))",
        "    $env:SSL_CERT_FILE = $__maskitSessionCa",
        "    $env:NODE_EXTRA_CA_CERTS = $__maskitSessionCa",
        "    if ($env:CODEX_CA_CERTIFICATE) { $env:CODEX_CA_CERTIFICATE = $__maskitSessionCa }",
        "  }",
        "  & __MASKIT_CLI__",
        "} finally {",
        "  if ($__maskitSessionCa -and (Test-Path -LiteralPath $__maskitSessionCa)) { Remove-Item -LiteralPath $__maskitSessionCa -Force -ErrorAction SilentlyContinue }",
        "}",
    ]
    snippets = {
        "powershell": (
            ps + " -NoProfile -Command {\n  " + "\n  ".join(ps_capture_lines)
            + "\n  " + "\n  ".join(ps_lines) + "\n  " + "\n  ".join(ps_session_ca_lines) + "\n}"
        ),
    }

    # CMD snippet: 延迟展开下条件追加 NO_PROXY；Windows cmd 环境变量大小写不敏感
    cmd_parts = []
    for key, value in env.items():
        if key in ("NO_PROXY", "no_proxy"):
            continue
        cmd_parts.append(f'set "{key}={value}"')
    # 注意：if/else 后若直接跟 `& 下一条命令`，cmd 会把后续整段都算进 else 分支，
    # 条件为真时后面的命令（包括 CLI 启动）会被整段跳过。必须用外层括号包住整个
    # if/else 再 `&` 接后续命令。
    cmd_parts.append(
        '(if defined NO_PROXY (set "NO_PROXY=!NO_PROXY!,127.0.0.1,localhost,::1") '
        'else (set "NO_PROXY=127.0.0.1,localhost,::1"))'
    )
    snippets["cmd"] = 'cmd /v:on /d /c "' + " & ".join(cmd_parts) + ' & __MASKIT_CLI__"'

    # POSIX bash snippet: 保留首 token `env`；NO_PROXY 用参数展开在运行时保留追加；
    # 大写/小写互相合并既有条目，避免只设了其中一方的内网直连清单在另一方丢失。
    bash_parts = []
    for key, value in env.items():
        if key == "NO_PROXY":
            bash_parts.append(
                f'{key}="${{{key}:+${{{key}}},}}${{no_proxy:+${{no_proxy}},}}'
                '127.0.0.1,localhost,::1"'
            )
            continue
        if key == "no_proxy":
            bash_parts.append(
                'no_proxy="${no_proxy:+${no_proxy},}${NO_PROXY:+${NO_PROXY},}'
                '127.0.0.1,localhost,::1"'
            )
            continue
        bval = ca_posix_win if str(value) == ca_str else str(value)
        bash_parts.append(shlex.quote(f"{key}={bval}"))
    snippets["bash"] = "env " + " ".join(bash_parts) + " __MASKIT_CLI__"
    return env, snippets


def _default_wrapper_dir():
    home = Path.home()
    if sys.platform == "win32":
        return home / "bin"
    # D9: 与 Claude Code 官方原生 ~/.local/bin/claude 物理隔离，避免同目录撞名
    return home / ".maskit" / "bin"


def _legacy_wrapper_dir(cli):
    if sys.platform != "win32" and cli == "agy":
        return Path.home() / ".local" / "bin"
    return None


_FORBIDDEN_WRAPPER_DIR_PARTS = frozenset({
    "appdata", "startup", ".ssh", ".gnupg", ".aws", ".kube", ".claude", ".config",
    "desktop", "documents", "downloads",
})
_ALLOWED_WRAPPER_DIR_NAMES = frozenset({"bin", "scripts", "shims"})


def _validate_wrapper_target_dir(raw_dir):
    """校验局部封装脚本落盘目录：限定用户主目录安全 bin 目录，拒绝穿越与系统/凭据目录。"""
    home = Path.home().resolve()
    default_dir = _default_wrapper_dir().resolve()
    if raw_dir is None or str(raw_dir).strip() == "":
        cand = default_dir
    else:
        raw_str = str(raw_dir).strip()
        if ".." in Path(raw_str).parts:
            raise ValueError("invalid_target_dir")
        p = Path(raw_str).expanduser()
        cand = p.resolve() if p.is_absolute() else (home / p).resolve()
    if cand == home or home not in cand.parents:
        raise ValueError("target_dir_outside_home")
    rel_parts = [part.lower() for part in cand.relative_to(home).parts]
    if any(part in _FORBIDDEN_WRAPPER_DIR_PARTS for part in rel_parts):
        raise ValueError("target_dir_forbidden")
    if cand != default_dir and cand.name.lower() not in _ALLOWED_WRAPPER_DIR_NAMES:
        raise ValueError("target_dir_not_allowed")
    return cand


def _is_maskit_wrapper_file(path):
    try:
        if not path.is_file():
            return False
        text = path.read_text(encoding="utf-8", errors="replace")[:2048]
        return _WRAPPER_MARKER in text
    except Exception:
        return False


# 表驱动 CLI 代理接入适配注册表：后续新增官方 CLI（如 claude / codex 等）
# 只需在此登记查找规则与脚本名，状态检查、局部封装安装/卸载与一键开关均自动生效。
_SUBSCRIPTION_CLI_SPECS = {
    "agy": {
        "cli": "agy",
        "profile_id": "antigravity",
        "proxy_env_var": "AGY_PROXY",
        "real_env_var": "AGY_REAL",
        "posix_name": "agy",
        "cmd_name": "agy.cmd",
        "ps1_name": "agy.ps1",
        "win_candidates": lambda local_app, home: [Path(local_app) / "agy" / "bin" / "agy.exe"],
        "win_package_paths": (),
        "win_exe_names": ("agy.exe", "agy"),
        "win_cmd_shim": False,
        "posix_candidates": lambda home: [
            home / ".agy" / "bin" / "agy",
            home / ".local" / "bin" / "agy",
            home / "bin" / "agy",
            Path("/opt/homebrew/bin/agy"),
            Path("/usr/local/bin/agy"),
        ],
        "darwin_candidates": lambda home: [
            Path("/Applications/Antigravity.app/Contents/Resources/app/bin/agy"),
            home / "Applications" / "Antigravity.app" / "Contents" / "Resources" / "app" / "bin" / "agy",
        ],
        "posix_package_paths": (),
        "posix_exe_names": ("agy",),
        "allow_js": False,
        "inject_all_proxy": True,
        "extra_env": {},
        "verify_args": ["-p", "{prompt}"],
    },
    "claude": {
        "cli": "claude",
        "profile_id": "claude",
        "proxy_env_var": "CLAUDE_PROXY",
        "real_env_var": "CLAUDE_REAL",
        "posix_name": "claude",
        "cmd_name": "claude.cmd",
        "ps1_name": "claude.ps1",
        "win_candidates": lambda local_app, home: [
            Path(home) / ".local" / "bin" / "claude.exe",
        ],
        "win_package_paths": (
            "node_modules/@anthropic-ai/claude-code/bin/claude.exe",
            "node_modules/@anthropic-ai/claude-code/bin/claude.js",
        ),
        "win_exe_names": ("claude.exe",),
        "win_cmd_shim": True,
        "posix_candidates": lambda home: [
            home / ".local" / "bin" / "claude",
            home / ".claude" / "local" / "claude",
            home / ".volta" / "bin" / "claude",
            home / ".local" / "share" / "pnpm" / "claude",
            home / ".npm-global" / "bin" / "claude",
            home / ".bun" / "bin" / "claude",
            home / "bin" / "claude",
            Path("/opt/homebrew/bin/claude"),
            Path("/usr/local/bin/claude"),
        ],
        "darwin_candidates": lambda home: [],
        "posix_package_paths": (
            "lib/node_modules/@anthropic-ai/claude-code/bin/claude.js",
            "node_modules/@anthropic-ai/claude-code/bin/claude.js",
        ),
        "posix_exe_names": ("claude",),
        "allow_js": True,
        "inject_all_proxy": False,
        "extra_env": {},
        "verify_args": ["-p", "{prompt}"],
    },
    "codex": {
        "cli": "codex",
        "profile_id": "codex",
        "proxy_env_var": "CODEX_PROXY",
        "real_env_var": "CODEX_REAL",
        "posix_name": "codex",
        "cmd_name": "codex.cmd",
        "ps1_name": "codex.ps1",
        "win_candidates": lambda local_app, home: [],
        # 优先 bin/codex.js：实测该入口会设置 CODEX_MANAGED_BY_NPM /
        # CODEX_MANAGED_PACKAGE_ROOT 并清理互斥变量，直接绕过会丢失自更新归属。
        "win_package_paths": (
            "node_modules/@openai/codex/bin/codex.js",
            "node_modules/@openai/codex/node_modules/@openai/codex-win32-x64/vendor/x86_64-pc-windows-msvc/bin/codex.exe",
            "node_modules/@openai/codex/node_modules/@openai/codex-win32-arm64/vendor/aarch64-pc-windows-msvc/bin/codex.exe",
            "node_modules/@openai/codex-win32-x64/vendor/x86_64-pc-windows-msvc/bin/codex.exe",
            "node_modules/@openai/codex-win32-arm64/vendor/aarch64-pc-windows-msvc/bin/codex.exe",
        ),
        "win_exe_names": ("codex.exe",),
        "win_cmd_shim": True,
        "posix_candidates": lambda home: [
            home / ".local" / "bin" / "codex",
            home / ".volta" / "bin" / "codex",
            home / ".local" / "share" / "pnpm" / "codex",
            home / ".npm-global" / "bin" / "codex",
            home / ".bun" / "bin" / "codex",
            home / "bin" / "codex",
            Path("/opt/homebrew/bin/codex"),
            Path("/usr/local/bin/codex"),
        ],
        "darwin_candidates": lambda home: [],
        "posix_package_paths": (
            "lib/node_modules/@openai/codex/bin/codex.js",
            "node_modules/@openai/codex/bin/codex.js",
        ),
        "posix_exe_names": ("codex",),
        "allow_js": True,
        "inject_all_proxy": False,
        "extra_env": {"CODEX_CA_CERTIFICATE": "{ca}"},
        "verify_args": ["exec", "{prompt}"],
    },
}


def _wrapper_core_names(cli="agy"):
    spec = _SUBSCRIPTION_CLI_SPECS.get(cli)
    if not spec:
        return []
    if sys.platform == "win32":
        return [spec["posix_name"], spec["cmd_name"]]
    return [spec["posix_name"]]


def _expected_wrapper_names(cli="agy"):
    spec = _SUBSCRIPTION_CLI_SPECS.get(cli)
    if not spec:
        return []
    names = _wrapper_core_names(cli)
    if sys.platform == "win32":
        names = names + [spec.get("ps1_name") or f"{cli}.ps1"]
    return names


def _looks_like_npm_cmd_shim(path, cli):
    """仅当 .cmd/.bat 内容形似 npm 生成的 node_modules 转发 shim 时才接受。"""
    try:
        if path.suffix.lower() not in (".cmd", ".bat") or not path.is_file():
            return False
        text = path.read_text(encoding="utf-8", errors="replace")[:4096].lower()
        return (
            "node_modules" in text
            and ("%~dp0" in text or "%dp0%" in text)
            and str(cli or "").lower() in text
        )
    except Exception:
        return False


def _nvm_node_candidates(home):
    """按默认别名优先、其次版本号降序枚举 nvm 管理的 node 二进制。"""
    out = []
    nvm_dir = Path(os.environ.get("NVM_DIR") or (home / ".nvm"))
    versions_dir = nvm_dir / "versions" / "node"
    try:
        if not versions_dir.is_dir():
            return out
        default_alias = nvm_dir / "alias" / "default"
        if default_alias.is_file():
            alias_val = default_alias.read_text(encoding="utf-8", errors="replace").strip()
            if alias_val:
                cand = versions_dir / (alias_val if alias_val.startswith("v") else f"v{alias_val}") / "bin" / "node"
                if cand.is_file():
                    out.append(cand)
        def _ver_key(p):
            nums = re.findall(r"\d+", p.name)
            return tuple(int(x) for x in nums) if nums else (0,)
        for d in sorted(versions_dir.iterdir(), key=_ver_key, reverse=True):
            cand = d / "bin" / "node"
            if cand.is_file() and cand not in out:
                out.append(cand)
    except Exception:
        pass
    return out


def _resolve_node_binary():
    try:
        found = shutil.which("node")
        if found:
            return str(Path(found).resolve()) if Path(found).exists() else found
    except Exception:
        pass
    if sys.platform != "win32":
        # macOS / Linux GUI 桌面启动时常继承最小 PATH（不含 Homebrew / nvm / volta / fnm），
        # 补探常见安装路径，避免 claude.js / codex.js 被误判为 node_not_found。
        home = Path.home()
        fallbacks = []
        for env_key in ("NVM_BIN", "FNM_MULTISHELL_PATH"):
            val = str(os.environ.get(env_key) or "").strip()
            if val:
                # NVM_BIN 直接指向 bin 目录；fnm 的 multishell 目录把 node 放在其 bin/ 下。
                fallbacks.append(Path(val) / "node")
                fallbacks.append(Path(val) / "bin" / "node")
        volta_home = str(os.environ.get("VOLTA_HOME") or "").strip()
        if volta_home:
            fallbacks.append(Path(volta_home) / "bin" / "node")
        fallbacks.extend([
            Path("/opt/homebrew/bin/node"),
            Path("/usr/local/bin/node"),
            home / ".volta" / "bin" / "node",
            home / ".fnm" / "current" / "bin" / "node",
            home / ".asdf" / "shims" / "node",
            home / ".mise" / "shims" / "node",
            home / ".local" / "share" / "mise" / "shims" / "node",
            home / ".local" / "bin" / "node",
        ])
        fallbacks.extend(_nvm_node_candidates(home))
        for cand in fallbacks:
            try:
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand.resolve())
            except Exception:
                continue
    return ""


def _find_real_cli_binary(cli, skip_dirs=()):
    """定位真实的原生 CLI 二进制/JS 入口，显式跳过目标封装目录与已托管脚本防自循环。"""
    spec = _SUBSCRIPTION_CLI_SPECS.get(cli)
    if not spec:
        return None
    skip_resolved = set()
    for d in (skip_dirs or ()):
        try:
            skip_resolved.add(Path(d).resolve())
        except Exception:
            pass
    node_available = bool(_resolve_node_binary())
    allow_js = bool(spec.get("allow_js"))
    candidates = []  # (path, is_cmd_shim)
    path_entries = []
    for entry in (os.environ.get("PATH") or "").split(os.pathsep):
        entry = entry.strip()
        if entry:
            path_entries.append(entry)
    if sys.platform == "win32":
        home = Path.home()
        local_app = os.environ.get("LOCALAPPDATA") or str(home / "AppData" / "Local")
        appdata = os.environ.get("APPDATA") or str(home / "AppData" / "Roaming")
        win_fn = spec.get("win_candidates")
        if callable(win_fn):
            candidates.extend((p, False) for p in win_fn(local_app, home))
        bases = []
        for entry in path_entries:
            bases.append(Path(entry))
        bases.append(Path(appdata) / "npm")
        bases.append(Path(local_app) / "npm")
        seen_bases = set()
        for base in bases:
            try:
                key = str(base).lower()
            except Exception:
                key = str(base)
            if key in seen_bases:
                continue
            seen_bases.add(key)
            for rel in spec.get("win_package_paths") or ():
                candidates.append((base / rel, False))
        exe_names = spec.get("win_exe_names") or (f"{cli}.exe", cli)
        for entry in path_entries:
            for name in exe_names:
                candidates.append((Path(entry) / name, False))
        if spec.get("win_cmd_shim"):
            for entry in path_entries:
                candidates.append((Path(entry) / f"{cli}.cmd", True))
    else:
        home = Path.home()
        if sys.platform == "darwin":
            darwin_fn = spec.get("darwin_candidates")
            if callable(darwin_fn):
                candidates.extend((p, False) for p in darwin_fn(home))
        posix_fn = spec.get("posix_candidates")
        if callable(posix_fn):
            candidates.extend((p, False) for p in posix_fn(home))
        pkg_roots = []
        for entry in path_entries:
            p = Path(entry)
            pkg_roots.extend([p.parent, p])
        pkg_roots.extend([
            Path("/usr/local"),
            Path("/opt/homebrew"),
            home / ".npm-global",
            home / ".local",
        ])
        for root in pkg_roots:
            for rel in spec.get("posix_package_paths") or ():
                candidates.append((root / rel, False))
        exe_names = spec.get("posix_exe_names") or (cli,)
        for entry in path_entries:
            for name in exe_names:
                candidates.append((Path(entry) / name, False))
    seen = set()
    for cand, is_cmd_shim in candidates:
        try:
            resolved = cand.resolve()
        except Exception:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.parent in skip_resolved:
            continue
        if not resolved.is_file():
            continue
        suffix = resolved.suffix.lower()
        if is_cmd_shim:
            if sys.platform != "win32" or not _looks_like_npm_cmd_shim(resolved, cli):
                continue
        elif sys.platform == "win32":
            if suffix not in (".exe", ""):
                if not (allow_js and suffix == ".js" and node_available):
                    continue
        else:
            if suffix in (".cmd", ".bat", ".ps1", ".exe"):
                continue
            if suffix == ".js" and not (allow_js and node_available):
                continue
        if _is_maskit_wrapper_file(resolved):
            continue
        return str(resolved)
    return None


def _windows_system_path_entries():
    if sys.platform != "win32":
        return []
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ) as key:
            val, _typ = winreg.QueryValueEx(key, "Path")
            return [p for p in str(val or "").split(";") if p.strip()]
    except Exception:
        return []


def _norm_path_for_compare(raw):
    try:
        text = os.path.expandvars(str(raw).strip().strip('"'))
        if not text:
            return ""
        return os.path.normcase(str(Path(text).resolve()))
    except Exception:
        try:
            return os.path.normcase(os.path.expandvars(str(raw).strip().strip('"'))
                                    .rstrip("\\/"))
        except Exception:
            return ""


def _path_priority_info(wrapper_dir, real_bin, cli=None):
    """检查 PATH 中托管封装目录与原生 shim 目录的先后顺序及系统级 PATH 压制。"""
    if not wrapper_dir:
        return {
            "wrapper_in_path": False,
            "precedes_native": False,
            "native_shim_dir": "",
            "native_in_system_path": False,
        }
    try:
        w_res = Path(wrapper_dir).resolve()
    except Exception:
        w_res = Path(wrapper_dir)
    cli_name = str(cli or "").strip().lower()
    # 若调用方没传 cli，则从 wrapper 目录里的文件名无法推知；仍回退比较 real_bin 父目录
    shim_names = []
    if cli_name:
        shim_names = [cli_name, f"{cli_name}.cmd", f"{cli_name}.exe", f"{cli_name}.ps1"]
        if sys.platform == "win32":
            shim_names.extend([f"{cli_name}.bat"])
    w_idx = None
    native_idx = None
    native_shim_dir = ""
    path_parts = (os.environ.get("PATH") or "").split(os.pathsep)
    wrapper_in_registry_path = False
    if sys.platform == "win32":
        # 不覆盖 os.environ["PATH"]（保证既有单测与当前终端诊断语义一致），
        # 额外查询 HKCU\Environment\Path 作为新开终端是否已包含托管目录的参考字段。
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment") as key:
                val, _ = winreg.QueryValueEx(key, "Path")
                if val:
                    w_norm = _norm_path_for_compare(w_res)
                    wrapper_in_registry_path = any(
                        _norm_path_for_compare(p) == w_norm for p in str(val).split(";") if p.strip()
                    )
        except Exception:
            pass
    for idx, seg in enumerate(path_parts):
        seg = seg.strip()
        if not seg:
            continue
        try:
            s_res = Path(seg).resolve()
        except Exception:
            continue
        if w_idx is None and s_res == w_res:
            w_idx = idx
            continue
        if native_idx is None and shim_names:
            for name in shim_names:
                cand = Path(seg) / name
                try:
                    if cand.is_file() and not _is_maskit_wrapper_file(cand):
                        native_idx = idx
                        native_shim_dir = str(seg)
                        break
                except Exception:
                    continue
    if native_idx is None and real_bin:
        try:
            n_dir = Path(real_bin).resolve().parent
        except Exception:
            n_dir = Path(real_bin).parent
        for idx, seg in enumerate(path_parts):
            seg = seg.strip()
            if not seg:
                continue
            try:
                s_res = Path(seg).resolve()
            except Exception:
                continue
            if s_res == n_dir and s_res != w_res:
                native_idx = idx
                native_shim_dir = str(seg)
                break
    native_in_system_path = False
    if sys.platform == "win32":
        sys_dirs = {_norm_path_for_compare(p) for p in _windows_system_path_entries() if p.strip()}
        sys_dirs.discard("")
        probe_dirs = []
        if native_shim_dir:
            probe_dirs.append(native_shim_dir)
        if real_bin:
            try:
                probe_dirs.append(str(Path(real_bin).resolve().parent))
            except Exception:
                probe_dirs.append(str(Path(real_bin).parent))
        native_in_system_path = any(_norm_path_for_compare(d) in sys_dirs for d in probe_dirs if d)
    return {
        "wrapper_in_path": w_idx is not None,
        "wrapper_in_registry_path": bool(wrapper_in_registry_path),
        "precedes_native": (w_idx is not None) and (native_idx is None or w_idx < native_idx),
        "native_shim_dir": native_shim_dir,
        "native_in_system_path": bool(native_in_system_path),
    }


def _load_wrapper_registry():
    p = _wrapper_registry_path()
    try:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"wrappers": {}}


def _save_wrapper_registry(data):
    _sub_atomic_write_text(
        _wrapper_registry_path(),
        json.dumps(data, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def _wrapper_launch_kind(real_path):
    suffix = Path(str(real_path or "")).suffix.lower()
    if suffix == ".js":
        return "js"
    if suffix in (".cmd", ".bat"):
        return "cmd"
    if real_path:
        return "exe"
    return ""


def _cmd_batch_literal(value):
    """转义写入 .cmd 批处理的字面量，防止路径/值中的 cmd 元字符拆句。"""
    out = []
    for ch in str(value or ""):
        if ch == "%":
            out.append("%%")
        elif ch in "^&|<>()":
            out.append("^" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _ps_single_quote(value):
    """PowerShell 单引号字面量（内部单引号双写），用于生成托管 .ps1 封装。"""
    return "'" + str(value).replace("'", "''") + "'"


def _wrapper_file_specs(target_dir, real_bin, combined_ca_path, cli="agy"):
    """生成受控局部封装脚本内容（Windows .cmd/.ps1 + Git-Bash POSIX wrapper）。"""
    spec = _SUBSCRIPTION_CLI_SPECS.get(cli) or _SUBSCRIPTION_CLI_SPECS["agy"]
    proxy_var = spec["proxy_env_var"]
    real_var = spec["real_env_var"]
    posix_name = spec["posix_name"]
    cmd_name = spec["cmd_name"]
    ps1_name = spec.get("ps1_name") or f"{cli}.ps1"
    inject_all = bool(spec.get("inject_all_proxy", True))
    extra_env = spec.get("extra_env") or {}
    proxy_url = f"http://127.0.0.1:{_subscription_port()}"
    ca_win = str(combined_ca_path)
    real_str = str(real_bin)
    ca_bash = _win_forward_path(ca_win) if sys.platform == "win32" else ca_win
    real_bash = _win_forward_path(real_str) if sys.platform == "win32" else real_str
    launch_kind = _wrapper_launch_kind(real_str)
    node_bin = ""
    if launch_kind == "js":
        node_bin = _resolve_node_binary()
        if not node_bin:
            raise ValueError("node_not_found")
    node_bash = _win_forward_path(node_bin) if (sys.platform == "win32" and node_bin) else node_bin

    cmd_lit = _cmd_batch_literal
    cmd_lines = [
        "@echo off",
        "setlocal",
        'set "__MASKIT_CP="',
        'for /f "tokens=2 delims=:" %%a in (\'chcp\') do set "__MASKIT_CP=%%a"',
        "chcp 65001 >nul 2>&1",
        f"REM {_WRAPPER_MARKER}: scoped proxy+CA for {cli}; does not alter global env or system proxy.",
        f'set "{proxy_var}={cmd_lit(proxy_url)}"',
        f'set "HTTP_PROXY=%{proxy_var}%"',
        f'set "HTTPS_PROXY=%{proxy_var}%"',
    ]
    if inject_all:
        cmd_lines.append(f'set "ALL_PROXY=%{proxy_var}%"')
    cmd_lines.extend([
        f'set "http_proxy=%{proxy_var}%"',
        f'set "https_proxy=%{proxy_var}%"',
    ])
    if inject_all:
        cmd_lines.append(f'set "all_proxy=%{proxy_var}%"')
    # NO_PROXY 保留追加：只用延迟展开读取原值（`set "X=%X%"` 在值含 & 时会被
    # cmd 二次拆句），已含 127.0.0.1 时不重复追加，追加完立刻 DisableDelayedExpansion，
    # 避免影响后续 %* 参数（参数含 ! 时不能被延迟展开吞掉）。大写/小写标签各自独立防撞名。
    cmd_lines.extend([
        "setlocal EnableDelayedExpansion",
        "if defined NO_PROXY goto :np_u_new",
        'set "NO_PROXY=127.0.0.1,localhost,::1"',
        "goto :np_u_done",
        ":np_u_new",
        'if "!NO_PROXY!"=="!NO_PROXY:127.0.0.1=!" set "NO_PROXY=!NO_PROXY!,127.0.0.1,localhost,::1"',
        ":np_u_done",
        "if defined no_proxy goto :np_l_new",
        'set "no_proxy=127.0.0.1,localhost,::1"',
        "goto :np_l_done",
        ":np_l_new",
        "rem Windows env is case-insensitive: no_proxy aliases NO_PROXY, already appended above.",
        ":np_l_done",
        "setlocal DisableDelayedExpansion",
    ])
    cmd_lines.extend([
        # 注意：带引号的 set "X=..." 会把 ^ 当字面量导致路径含 & / ( ) 时不存在匹配，
        # 因此字面量值使用不带引号 + 显式 ^ 转义写法（存储后还原为原始字符）。
        f'set SSL_CERT_FILE={cmd_lit(ca_win)}',
        f'set NODE_EXTRA_CA_CERTS={cmd_lit(ca_win)}',
    ])
    for ek, etpl in extra_env.items():
        if not ek:
            continue
        cmd_lines.append(f'set {ek}={cmd_lit(str(etpl).replace("{ca}", ca_win))}')
    cmd_lines.extend([
        f'set {real_var}={cmd_lit(real_str)}',
        f'if exist "%{real_var}%" goto :real_ok',
        f'echo [{cli} maskit wrapper] missing %{real_var}% 1>&2',
        "exit /b 127",
        ":real_ok",
    ])
    if launch_kind == "js":
        cmd_lines.extend([
            f'set NODE_EXE={cmd_lit(node_bin)}',
            'if exist "%NODE_EXE%" goto :node_ok',
            f'echo [{cli} maskit wrapper] missing Node.js runtime 1>&2',
            "exit /b 127",
            ":node_ok",
            f'"%NODE_EXE%" "%{real_var}%" %*',
        ])
    elif launch_kind == "cmd":
        cmd_lines.append(f'call "%{real_var}%" %*')
    else:
        cmd_lines.append(f'"%{real_var}%" %*')
    cmd_lines.extend([
        'set "__MASKIT_RC=%ERRORLEVEL%"',
        'if defined __MASKIT_CP chcp %__MASKIT_CP: =% >nul 2>&1',
        "exit /b %__MASKIT_RC%",
    ])

    sh_lines = [
        "#!/usr/bin/env bash",
        f"# {_WRAPPER_MARKER}: scoped proxy+CA for {cli}; does not alter global env or system proxy.",
        f'{proxy_var}="${{{proxy_var}:-{proxy_url}}}"',
    ]
    if inject_all:
        sh_lines.append(f'export HTTP_PROXY="${{{proxy_var}}}" HTTPS_PROXY="${{{proxy_var}}}" ALL_PROXY="${{{proxy_var}}}"')
        sh_lines.append(f'export http_proxy="${{{proxy_var}}}" https_proxy="${{{proxy_var}}}" all_proxy="${{{proxy_var}}}"')
    else:
        sh_lines.append(f'export HTTP_PROXY="${{{proxy_var}}}" HTTPS_PROXY="${{{proxy_var}}}"')
        sh_lines.append(f'export http_proxy="${{{proxy_var}}}" https_proxy="${{{proxy_var}}}"')
    # 子壳内禁用 glob（set -f）并按逗号去重合并 NO_PROXY / no_proxy，避免嵌套调用指数膨胀
    sh_lines.append(
        '__maskit_np="$(set -f; IFS=\',\'; out=\'\'; '
        'for item in ${NO_PROXY:-} ${no_proxy:-} 127.0.0.1 localhost ::1; do '
        'item="${item#"${item%%[![:space:]]*}"}"; '
        'item="${item%"${item##*[![:space:]]}"}"; '
        '[ -z "$item" ] && continue; '
        'case ",$out," in *,"$item",*) ;; *) out="${out:+${out},}${item}" ;; esac; '
        'done; printf \'%s\' "$out")"'
    )
    sh_lines.append('export NO_PROXY="$__maskit_np" no_proxy="$__maskit_np"')
    sh_lines.extend([
        '__maskit_prev_ssl_ca="${SSL_CERT_FILE:-}"',
        '__maskit_prev_node_ca="${NODE_EXTRA_CA_CERTS:-}"',
        '__maskit_prev_codex_ca="${CODEX_CA_CERTIFICATE:-}"',
        f'__maskit_combined_ca={shlex.quote(ca_bash)}',
        f"export SSL_CERT_FILE={shlex.quote(ca_bash)}",
        f"export NODE_EXTRA_CA_CERTS={shlex.quote(ca_bash)}",
    ])
    for ek, etpl in extra_env.items():
        if not ek:
            continue
        ev = str(etpl).replace("{ca}", ca_bash)
        sh_lines.append(f"export {ek}={shlex.quote(ev)}")
    sh_lines.extend([
        '__maskit_session_ca=""',
        '__maskit_cleanup_ca() { [ -n "$__maskit_session_ca" ] && rm -f "$__maskit_session_ca" 2>/dev/null || true; }',
        '__maskit_extra_found=0',
        'for __f in "$__maskit_prev_ssl_ca" "$__maskit_prev_node_ca" "$__maskit_prev_codex_ca"; do',
        '  if [ -n "$__f" ] && [ "$__f" != "$__maskit_combined_ca" ] && [ -r "$__f" ]; then __maskit_extra_found=1; break; fi',
        'done',
        'if [ "$__maskit_extra_found" = "1" ] && [ -r "$__maskit_combined_ca" ]; then',
        '  __maskit_session_ca="$(mktemp "${TMPDIR:-/tmp}/maskit-session-ca.XXXXXX" 2>/dev/null || true)"',
        '  if [ -n "$__maskit_session_ca" ]; then',
        '    cat "$__maskit_combined_ca" > "$__maskit_session_ca"',
        '    for __f in "$__maskit_prev_ssl_ca" "$__maskit_prev_node_ca" "$__maskit_prev_codex_ca"; do',
        '      if [ -n "$__f" ] && [ "$__f" != "$__maskit_combined_ca" ] && [ -r "$__f" ]; then',
        '        printf "\\n" >> "$__maskit_session_ca"; cat "$__f" >> "$__maskit_session_ca"',
        '      fi',
        '    done',
        '    export SSL_CERT_FILE="$__maskit_session_ca"',
        '    export NODE_EXTRA_CA_CERTS="$__maskit_session_ca"',
    ])
    for ek, etpl in extra_env.items():
        if ek and str(etpl).strip() == "{ca}":
            sh_lines.append(f'    export {ek}="$__maskit_session_ca"')
    sh_lines.extend([
        '    trap __maskit_cleanup_ca EXIT',
        '  fi',
        'fi',
        f"{real_var}={shlex.quote(real_bash)}",
        'if [ -n "$__maskit_session_ca" ]; then',
    ])
    if launch_kind == "js":
        sh_lines.append(f'  {shlex.quote(node_bash)} "${real_var}" "$@"')
        sh_lines.append('  __maskit_rc=$?; __maskit_cleanup_ca; exit "$__maskit_rc"')
        sh_lines.append('else')
        sh_lines.append(f'  exec {shlex.quote(node_bash)} "${real_var}" "$@"')
    elif launch_kind == "cmd":
        real_cmd_win = real_str.replace("/", "\\")
        sh_lines.append(f'  cmd //c {shlex.quote(real_cmd_win)} "$@"')
        sh_lines.append('  __maskit_rc=$?; __maskit_cleanup_ca; exit "$__maskit_rc"')
        sh_lines.append('else')
        sh_lines.append(f'  exec cmd //c {shlex.quote(real_cmd_win)} "$@"')
    else:
        sh_lines.append(f'  "${real_var}" "$@"')
        sh_lines.append('  __maskit_rc=$?; __maskit_cleanup_ca; exit "$__maskit_rc"')
        sh_lines.append('else')
        sh_lines.append(f'  exec "${real_var}" "$@"')
    sh_lines.append('fi')
    files = {posix_name: "\n".join(sh_lines) + "\n"}
    if sys.platform == "win32":
        files[cmd_name] = "\r\n".join(cmd_lines) + "\r\n"
        # PowerShell 解析同目录脚本时 .ps1 优先于 .cmd；直接调 .cmd 会被 PowerShell 的
        # legacy native 参数传入路径剥掉参数内嵌双引号，因此同目录补一份 .ps1 托管封装。
        # 注意：.ps1 在调用方 PowerShell 进程内执行，必须快照并在 finally 还原所有改写的
        # $env:*，否则代理与 CA 环境变量会永久泄漏到用户的交互式终端；同时调用原生 CLI 前
        # 切回 $ErrorActionPreference = 'Continue'，避免 stderr/非零码被误判为终止异常。
        # 开头 BOM 保证 Windows PowerShell 5.1 也按 UTF-8 解析含中文的路径。
        ps_tracked_keys = [
            proxy_var, "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
            "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS",
        ]
        if inject_all:
            ps_tracked_keys.extend(["ALL_PROXY", "all_proxy"])
        for ek in extra_env:
            if ek and str(ek) not in ps_tracked_keys:
                ps_tracked_keys.append(str(ek))
        ps_keys_literal = ",".join(_ps_single_quote(k) for k in ps_tracked_keys)
        ps_lines = [
            "# " + _WRAPPER_MARKER + f": scoped proxy+CA for {cli}; does not alter global env or system proxy.",
            "$ErrorActionPreference = 'Stop'",
            f"$__maskitKeys = @({ps_keys_literal})",
            "$__maskitPrev = @{}",
            "foreach ($__k in $__maskitKeys) {",
            "  $__item = Get-Item -LiteralPath ('Env:' + $__k) -ErrorAction SilentlyContinue",
            "  if ($null -ne $__item) { $__maskitPrev[$__k] = @{ Exists = $true; Value = $__item.Value } }",
            "  else { $__maskitPrev[$__k] = @{ Exists = $false; Value = $null } }",
            "}",
            "try {",
            f"  ${proxy_var} = {_ps_single_quote(proxy_url)}",
            f"  $env:{proxy_var} = ${proxy_var}",
            "  $env:HTTP_PROXY = $" + proxy_var,
            "  $env:HTTPS_PROXY = $" + proxy_var,
        ]
        if inject_all:
            ps_lines.append("  $env:ALL_PROXY = $" + proxy_var)
        ps_lines.extend([
            "  $env:http_proxy = $" + proxy_var,
            "  $env:https_proxy = $" + proxy_var,
        ])
        if inject_all:
            ps_lines.append("  $env:all_proxy = $" + proxy_var)
        ps_lines.extend([
            "  $__npParts = New-Object System.Collections.Generic.List[string]",
            "  foreach ($__raw in @($env:NO_PROXY, $env:no_proxy)) {",
            "    if ($__raw) {",
            "      foreach ($__p in ($__raw -split ',')) {",
            "        $__t = $__p.Trim()",
            "        if ($__t -and -not $__npParts.Contains($__t)) { [void]$__npParts.Add($__t) }",
            "      }",
            "    }",
            "  }",
            "  foreach ($__lo in @('127.0.0.1','localhost','::1')) {",
            "    if (-not $__npParts.Contains($__lo)) { [void]$__npParts.Add($__lo) }",
            "  }",
            "  $np = ($__npParts -join ',')",
            "  $env:NO_PROXY = $np",
            "  $env:no_proxy = $np",
            "  $__maskitBaseCa = " + _ps_single_quote(ca_win),
            "  $__maskitActiveCa = $__maskitBaseCa",
            "  $__maskitSessionCa = $null",
            "  $__maskitExtraCas = @($__maskitPrev['SSL_CERT_FILE'].Value, $__maskitPrev['NODE_EXTRA_CA_CERTS'].Value, $__maskitPrev['CODEX_CA_CERTIFICATE'].Value) | Where-Object { $_ -and $_ -ne $__maskitBaseCa -and (Test-Path -LiteralPath $_) } | Select-Object -Unique",
            "  if ($__maskitExtraCas.Count -gt 0 -and (Test-Path -LiteralPath $__maskitBaseCa)) {",
            "    $__maskitParts = @([IO.File]::ReadAllText($__maskitBaseCa))",
            "    foreach ($__f in $__maskitExtraCas) { $__maskitParts += [IO.File]::ReadAllText($__f) }",
            "    $__maskitSessionCa = Join-Path $env:TEMP ('maskit-session-ca-' + [guid]::NewGuid().ToString('N') + '.pem')",
            "    [IO.File]::WriteAllText($__maskitSessionCa, ($__maskitParts -join \"`n\"), (New-Object System.Text.UTF8Encoding($false)))",
            "    $__maskitActiveCa = $__maskitSessionCa",
            "  }",
            "  $env:SSL_CERT_FILE = $__maskitActiveCa",
            "  $env:NODE_EXTRA_CA_CERTS = $__maskitActiveCa",
        ])
        for ek, etpl in extra_env.items():
            if not ek:
                continue
            if str(etpl).strip() == "{ca}":
                ps_lines.append(f"  $env:{ek} = $__maskitActiveCa")
            else:
                ps_lines.append(f"  $env:{ek} = {_ps_single_quote(str(etpl).replace('{ca}', ca_win))}")
        ps_lines.extend([
            f"  ${real_var} = {_ps_single_quote(real_str)}",
            f"  if (-not (Test-Path -LiteralPath ${real_var})) {{ "
            f"[Console]::Error.WriteLine({_ps_single_quote('[' + cli + ' maskit wrapper] missing ')} + ${real_var}); exit 127 }}",
        ])
        if launch_kind == "js":
            ps_lines.extend([
                f"  $nodeBin = {_ps_single_quote(node_bin)}",
                "  if (-not (Test-Path -LiteralPath $nodeBin)) { "
                f"[Console]::Error.WriteLine({_ps_single_quote('[' + cli + ' maskit wrapper] missing Node.js runtime')}); exit 127 }}",
                "  $ErrorActionPreference = 'Continue'",
                f"  & $nodeBin ${real_var} @args",
            ])
        elif launch_kind == "cmd":
            ps_lines.extend([
                "  $ErrorActionPreference = 'Continue'",
                f"  & ${real_var} @args",
            ])
        else:
            ps_lines.extend([
                "  $ErrorActionPreference = 'Continue'",
                f"  & ${real_var} @args",
            ])
        ps_lines.extend([
            "  if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }",
            "  exit 0",
            "} finally {",
            "  if ($__maskitSessionCa -and (Test-Path -LiteralPath $__maskitSessionCa)) { Remove-Item -LiteralPath $__maskitSessionCa -Force -ErrorAction SilentlyContinue }",
            "  foreach ($__k in $__maskitKeys) {",
            "    $__s = $__maskitPrev[$__k]",
            "    if ($__s.Exists) { Set-Item -LiteralPath ('Env:' + $__k) -Value $__s.Value }",
            "    else { Remove-Item -LiteralPath ('Env:' + $__k) -ErrorAction SilentlyContinue }",
            "  }",
            "}",
        ])
        files[ps1_name] = "\ufeff" + "\r\n".join(ps_lines) + "\r\n"
    return {target_dir / name: content for name, content in files.items()}


def _subscription_cli_status(cli="agy", target_dir=None):
    explicit_target = target_dir is not None and str(target_dir).strip() != ""
    try:
        tdir = _validate_wrapper_target_dir(target_dir)
    except ValueError:
        tdir = _default_wrapper_dir()
    expected_names = _expected_wrapper_names(cli)
    core_names = _wrapper_core_names(cli)
    ps1_name = next((n for n in expected_names if n not in core_names), "")
    reg = (_load_wrapper_registry().get("wrappers") or {}).get(cli) or {}
    rec_files = reg.get("files") if isinstance(reg.get("files"), dict) else {}

    def _scan_dir(d):
        files_info = {}
        managed_all_local = False
        existing_any_local = False
        has_backup_local = False
        for name in expected_names:
            fp = d / name
            exists = fp.is_file()
            managed = _is_maskit_wrapper_file(fp)
            bak = (d / (name + ".maskit.bak")).is_file()
            existing_any_local = existing_any_local or exists
            has_backup_local = has_backup_local or bak
            files_info[name] = {"path": str(fp), "exists": exists, "managed": managed, "has_backup": bak}
        if core_names:
            managed_all_local = all(files_info[n]["managed"] for n in core_names)
            # `.ps1` 是补强封装：旧版仅含 .cmd/POSIX 的托管封装仍应识别为已安装，
            # 但若登记过 .ps1（或目录里存在同名 .ps1）则必须同样托管，避免被
            # 非托管脚本抢在 .cmd 前被 PowerShell 执行。
            if managed_all_local and ps1_name:
                rec_ps1 = rec_files.get(ps1_name) if isinstance(rec_files.get(ps1_name), dict) else {}
                if (rec_ps1 and rec_ps1.get("sha256")) or files_info[ps1_name]["exists"]:
                    managed_all_local = bool(files_info[ps1_name]["managed"])
        return files_info, managed_all_local, existing_any_local, has_backup_local

    files_info, managed_all, existing_any, has_backup = _scan_dir(tdir)
    # 若调用方未显式指定目录，但登记表记录了另一次受控安装（例如通过 API 使用自定义
    # bin 目录），默认目录为空时应回读登记目录，避免状态误报漂移/未安装。
    if not explicit_target and not managed_all and reg.get("target_dir"):
        try:
            reg_dir = _validate_wrapper_target_dir(reg.get("target_dir"))
        except ValueError:
            reg_dir = None
        if reg_dir is not None and reg_dir != tdir:
            tdir = reg_dir
            files_info, managed_all, existing_any, has_backup = _scan_dir(tdir)
    # 兼容历史非 Windows 用户：旧版 agy 托管封装位于 ~/.local/bin/agy，
    # 默认目录迁到 ~/.maskit/bin 后仍需识别并通过一键停用还原。
    legacy_dir = None if explicit_target else _legacy_wrapper_dir(cli)
    if legacy_dir and legacy_dir != tdir:
        rec_dir_norm = _norm_path_for_compare(reg.get("target_dir")) if reg.get("target_dir") else ""
        legacy_norm = _norm_path_for_compare(legacy_dir)
        legacy_files, legacy_managed, legacy_existing, legacy_bak = _scan_dir(legacy_dir)
        legacy_registered = bool(rec_dir_norm and rec_dir_norm == legacy_norm)
        if (not managed_all and not existing_any and not has_backup) and (
            legacy_managed or legacy_bak or legacy_registered
        ):
            tdir = legacy_dir
            files_info, managed_all, existing_any, has_backup = (
                legacy_files, legacy_managed, legacy_existing, legacy_bak
            )
    skip_dirs = (tdir,)
    if legacy_dir and legacy_dir != tdir:
        skip_dirs = (tdir, legacy_dir)
    real_bin = _find_real_cli_binary(cli, skip_dirs=skip_dirs)
    path_info = _path_priority_info(tdir, real_bin, cli=cli)
    wrapper_tampered = bool(reg) and not managed_all
    drift_reasons = []
    if managed_all and rec_files:
        cur_port = str(_subscription_port())
        cur_ca = str(_combined_ca_path())
        for name, info in files_info.items():
            rec_meta = rec_files.get(name) if isinstance(rec_files.get(name), dict) else {}
            fp = Path(info["path"])
            if not info.get("exists"):
                continue
            rec_sha = str(rec_meta.get("sha256") or "").strip().lower()
            if rec_sha:
                try:
                    actual_sha = hashlib.sha256(fp.read_bytes()).hexdigest().lower()
                    if actual_sha != rec_sha:
                        wrapper_tampered = True
                        drift_reasons.append(f"sha256_mismatch:{name}")
                except Exception:
                    wrapper_tampered = True
                    drift_reasons.append(f"read_error:{name}")
            try:
                content = fp.read_text(encoding="utf-8", errors="ignore")
                if f"127.0.0.1:{cur_port}" not in content:
                    wrapper_tampered = True
                    drift_reasons.append(f"port_mismatch:{name}")
                ca_norm_fwd = cur_ca.replace("\\", "/")
                if cur_ca not in content and ca_norm_fwd not in content:
                    wrapper_tampered = True
                    drift_reasons.append(f"ca_path_mismatch:{name}")
            except Exception:
                pass
    target_missing = False
    rec_native = str(reg.get("native_binary") or "").strip()
    if rec_native:
        try:
            target_missing = not Path(rec_native).exists()
        except Exception:
            target_missing = True
    return {
        "cli": cli,
        "native_binary": real_bin or "",
        "target_dir": str(tdir),
        "installed": managed_all,
        "existing_any": existing_any,
        "has_backup": has_backup,
        "files": files_info,
        "registry_recorded": bool(reg),
        "launch_kind": _wrapper_launch_kind(real_bin or rec_native),
        "wrapper_tampered": bool(wrapper_tampered),
        "drift_reasons": drift_reasons,
        "target_missing": bool(target_missing),
        "ps_execution_policy_blocked": _windows_ps_execution_policy_blocked(),
        **path_info,
    }


_PS_EXEC_POLICY_CACHE = {"checked": False, "checked_at": 0.0, "blocked": False}
_PS_EXEC_POLICY_TTL_S = 60.0


def _windows_ps_execution_policy_blocked():
    """探测 Windows PowerShell 执行策略是否会拦截本地托管 .ps1 封装（60s 短 TTL 缓存）。"""
    if sys.platform != "win32":
        return False
    now = time.monotonic()
    if (
        _PS_EXEC_POLICY_CACHE.get("checked")
        and (now - float(_PS_EXEC_POLICY_CACHE.get("checked_at") or 0.0) < _PS_EXEC_POLICY_TTL_S)
    ):
        return bool(_PS_EXEC_POLICY_CACHE["blocked"])
    blocked = False
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        # 中文 Windows 的 Windows PowerShell 会按系统代码页（GBK）输出本地化错误，
        # 不能用 text=True 让 Python 在 UTF-8 模式下硬解码；这里收字节后逐级回退解码。
        ps_exe = str(Path(os.environ.get("SystemRoot") or r"C:\Windows")
                     / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")
        if not Path(ps_exe).is_file():
            ps_exe = "powershell"
        # 清掉从父进程继承的 PSMODULEPATH，避免某些宿主把 PowerShell 7 的模块路径
        # 带入 Windows PowerShell 5.1 导致内置 Get-ExecutionPolicy 加载失败。
        env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
        res = subprocess.run(
            [ps_exe, "-NoProfile", "-Command", "Get-ExecutionPolicy"],
            capture_output=True, timeout=3, creationflags=flags, env=env,
        )
        stdout = getattr(res, "stdout", b"")
        if isinstance(stdout, str):
            text = stdout
        else:
            raw = bytes(stdout or b"")
            text = ""
            for enc in ("utf-8", "mbcs", "gb18030"):
                try:
                    text = raw.decode(enc)
                    break
                except (UnicodeDecodeError, LookupError):
                    continue
            else:
                text = raw.decode("utf-8", errors="replace")
        policy = (text or "").strip().lower()
        if not policy:
            try:
                import winreg
                for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                    try:
                        with winreg.OpenKey(
                            root,
                            r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
                        ) as key:
                            val, _ = winreg.QueryValueEx(key, "ExecutionPolicy")
                            if str(val or "").strip():
                                policy = str(val).strip().lower()
                                break
                    except OSError:
                        continue
            except Exception:
                pass
        blocked = policy in {"restricted", "allsigned"}
    except Exception:
        blocked = False
    _PS_EXEC_POLICY_CACHE["checked"] = True
    _PS_EXEC_POLICY_CACHE["checked_at"] = time.monotonic()
    _PS_EXEC_POLICY_CACHE["blocked"] = blocked
    return blocked


def _install_cli_wrapper(cli, target_dir, overwrite=False, ca_info=None):
    """幂等安装受控局部封装；未带 overwrite 时若发现非托管脚本返回 409。"""
    if cli not in _SUBSCRIPTION_CLI_SPECS:
        return {"ok": False, "error": "unsupported_cli"}, 400
    if ca_info is None:
        try:
            ca_info = _ensure_combined_ca()
        except Exception as e:
            return {"ok": False, "error": _safe_public_text(e, 240)}, 500
    real_bin = _find_real_cli_binary(cli, skip_dirs=(target_dir,))
    if not real_bin:
        return {"ok": False, "error": "native_cli_not_found"}, 400
    try:
        specs = _wrapper_file_specs(target_dir, real_bin, ca_info["path"], cli=cli)
    except ValueError as e:
        return {"ok": False, "error": str(e) or "wrapper_template_error"}, 400
    unmanaged = [
        str(fp) for fp in specs
        if fp.exists() and not _is_maskit_wrapper_file(fp)
    ]
    if unmanaged and not overwrite:
        return {
            "ok": False,
            "error": "existing_unmanaged_wrapper",
            "files": unmanaged,
        }, 409
    target_dir.mkdir(parents=True, exist_ok=True)
    with _sub_fs_lock:
        reg = _load_wrapper_registry()
        entry = {"cli": cli, "target_dir": str(target_dir), "native_binary": real_bin, "files": {}}
        for fp, content in specs.items():
            bak_path = fp.with_name(fp.name + ".maskit.bak")
            if fp.exists() and not _is_maskit_wrapper_file(fp) and not bak_path.exists():
                shutil.copy2(fp, bak_path)
            file_mode = 0o755 if (sys.platform != "win32" and fp.suffix == "") else None
            _sub_atomic_write_text(fp, content, encoding="utf-8", newline="", mode=file_mode)
            sha = hashlib.sha256(fp.read_bytes()).hexdigest()
            entry["files"][fp.name] = {
                "path": str(fp),
                "sha256": sha,
                "backup": str(bak_path) if bak_path.is_file() else "",
            }
        reg.setdefault("wrappers", {})[cli] = entry
        _save_wrapper_registry(reg)
    status_after = _subscription_cli_status(cli, target_dir)
    _emit_log(f"[panel] 已安装 {cli} 局部封装到 {target_dir}")
    return {"ok": True, "action": "install", "cli_status": status_after, "combined_ca": ca_info}, 200


def _uninstall_cli_wrapper(cli, target_dir):
    """卸载托管封装并原样还原 `.maskit.bak` 备份（绝不误删非托管文件）。"""
    if cli not in _SUBSCRIPTION_CLI_SPECS:
        return {"ok": False, "error": "unsupported_cli"}, 400
    with _sub_fs_lock:
        reg = _load_wrapper_registry()
        rec = (reg.get("wrappers") or {}).get(cli) or {}
        rec_files = rec.get("files") if isinstance(rec.get("files"), dict) else {}
        rec_target_norm = _norm_path_for_compare(rec.get("target_dir")) if rec.get("target_dir") else ""
        rec_dir = None
        if rec.get("target_dir"):
            try:
                rec_dir = _validate_wrapper_target_dir(rec.get("target_dir"))
            except ValueError:
                rec_dir = None
        expected_names = _expected_wrapper_names(cli)
        restored = []
        removed = []
        skipped = []
        cleaned_dirs = set()

        def _clean_dir(d):
            for name in expected_names:
                fp = d / name
                bak_path = d / (name + ".maskit.bak")
                rec_meta = rec_files.get(name) if isinstance(rec_files.get(name), dict) else {}
                is_managed = _is_maskit_wrapper_file(fp)
                if not is_managed and fp.is_file() and rec_meta.get("sha256"):
                    try:
                        is_managed = hashlib.sha256(fp.read_bytes()).hexdigest() == rec_meta["sha256"]
                    except Exception:
                        is_managed = False
                if bak_path.is_file() and (is_managed or not fp.exists()):
                    os.replace(bak_path, fp)
                    restored.append(str(fp))
                elif is_managed and fp.is_file():
                    fp.unlink()
                    removed.append(str(fp))
                elif fp.is_file():
                    skipped.append(str(fp))

        def _clean_once(d):
            key = _norm_path_for_compare(d)
            if not key or key in cleaned_dirs:
                return
            cleaned_dirs.add(key)
            _clean_dir(d)

        _clean_once(target_dir)
        if rec_dir is not None:
            _clean_once(rec_dir)
        legacy_dir = _legacy_wrapper_dir(cli)
        if legacy_dir:
            legacy_norm = _norm_path_for_compare(legacy_dir)
            legacy_ours = bool(rec_target_norm and rec_target_norm == legacy_norm)
            if not legacy_ours:
                legacy_ours = any(_is_maskit_wrapper_file(legacy_dir / n) for n in expected_names)
            if legacy_ours and legacy_norm not in cleaned_dirs:
                _clean_once(legacy_dir)
        if isinstance(reg.get("wrappers"), dict):
            reg["wrappers"].pop(cli, None)
            _save_wrapper_registry(reg)
    status_after = _subscription_cli_status(cli, target_dir)
    _emit_log(f"[panel] 已卸载 {cli} 局部封装（restored={len(restored)}, removed={len(removed)}）")
    return {
        "ok": True,
        "action": "uninstall",
        "restored": restored,
        "removed": removed,
        "skipped": skipped,
        "cli_status": status_after,
    }, 200


def _subscription_profiles_payload(sub_cfg, combined_ca_path=None, include_env=True):
    wrappers = {cid: _subscription_cli_status(cid) for cid in _SUBSCRIPTION_CLI_SPECS}
    comb = combined_ca_path if combined_ca_path is not None else _combined_ca_path()
    profiles = []
    for item in subscription_profile_catalog(sub_cfg):
        cid = item.get("cli") or ""
        enriched = dict(item)
        spec = _SUBSCRIPTION_CLI_SPECS.get(cid)
        enriched["has_cli_adapter"] = spec is not None
        enriched["cli_status"] = wrappers.get(cid) if spec is not None else None
        if spec is not None:
            enriched["verify_args"] = list(spec.get("verify_args") or [])
            enriched["inject_all_proxy"] = bool(spec.get("inject_all_proxy", True))
        if include_env:
            env_p, snip_p = (_build_subscription_env(comb, cli=cid) if spec is not None else ({}, {}))
            if spec is not None and sys.platform == "win32":
                src_wrapper_info = (wrappers.get(cid) or {}).get("files") or {}
                ps1_name = spec.get("ps1_name") or ""
                use_ps1 = False
                if ps1_name:
                    ps1_info = src_wrapper_info.get(ps1_name) or {}
                    core_managed = any(
                        (v or {}).get("managed") for k, v in src_wrapper_info.items() if k != ps1_name
                    )
                    use_ps1 = bool(ps1_info.get("managed") or not core_managed)
                w_path = Path((wrappers.get(cid) or {}).get("target_dir") or _default_wrapper_dir()) / (
                    ps1_name if use_ps1 else spec["cmd_name"]
                )
                ps_path = str(w_path).replace("'", "''")
                fn_name = spec["posix_name"]
                snip_p = dict(snip_p)
                snip_p["powershell_function"] = (
                    f"function global:{fn_name} {{\n  & '{ps_path}' @args\n}}"
                )
            elif spec is not None and sys.platform != "win32":
                w_dir = str((wrappers.get(cid) or {}).get("target_dir") or _default_wrapper_dir())
                shell_bin = os.path.basename(str(os.environ.get("SHELL") or "")).lower()
                if "fish" in shell_bin:
                    path_cmd = f"fish_add_path -p {shlex.quote(w_dir)}"
                elif "zsh" in shell_bin or (not shell_bin and sys.platform == "darwin"):
                    path_cmd = f"echo 'export PATH=\"{w_dir}:$PATH\"' >> ~/.zshrc && source ~/.zshrc"
                else:
                    path_cmd = f"echo 'export PATH=\"{w_dir}:$PATH\"' >> ~/.bashrc && source ~/.bashrc"
                snip_p = dict(snip_p)
                snip_p["shell_path_hint"] = path_cmd
        else:
            env_p, snip_p = ({}, {})
        enriched["env_preview"] = env_p
        enriched["snippets"] = snip_p
        profiles.append(enriched)
    return profiles, wrappers


@app.get("/api/subscription/status")
def api_subscription_status():
    cfg = load_config()
    sub = normalize_subscription_proxy_config(cfg.get("subscription_proxy"))
    live_ports = set(_listening_port_pids({_subscription_port(cfg)}))
    unsupported = _subscription_support_reason(cfg)
    runtime = _subscription.copy()
    process = runtime["p"]
    running_sub = bool(process and process.poll() is None)
    listening = running_sub and runtime["port"] in live_ports
    eg_url, eg_src, eg_ok = "", "", None
    if running_sub and runtime["egress_source"]:
        eg_url = runtime["runtime_egress"]
        eg_src = runtime["egress_source"]
        spec = parse_egress_proxy(eg_url)
        if spec:
            eg_ok = _probe_tcp_reachable(*spec[1])
    elif sub["enabled"] and not unsupported and state.get("proxy_requested"):
        _url, _source, reachable = _resolve_subscription_egress(cfg)
        if not reachable:
            eg_ok = False
    comb = _combined_ca_path()
    comb_exists = comb.is_file()
    comb_sha = ""
    if comb_exists:
        try:
            comb_sha = hashlib.sha256(comb.read_bytes()).hexdigest()
        except Exception:
            comb_sha = ""
    env_preview, snippets = ({}, {}) if unsupported else _build_subscription_env(comb)
    profiles, wrappers = _subscription_profiles_payload(
        sub, combined_ca_path=comb, include_env=not bool(unsupported)
    )
    default_cli = wrappers.get("agy") or next(iter(wrappers.values()), {})
    return jsonify({
        "ok": True,
        "subscription_proxy": sub,
        "profiles": profiles,
        "wrappers": wrappers,
        "listening": listening,
        "subscription_running": running_sub,
        "last_error": runtime["last_error"],
        "supported": not bool(unsupported),
        "unsupported_reason": unsupported,
        "proxy_running": bool(proc["p"] and proc["p"].poll() is None),
        "fallback_mode": str(state.get("fallback_mode") or ""),
        "effective_egress": _safe_target(eg_url),
        "egress_source": eg_src,
        "egress_reachable": eg_ok,
        "egress_degraded": bool(runtime.get("egress_degraded")),
        "ca_cert_exists": CA_CERT.exists(),
        "combined_ca_path": str(comb),
        "combined_ca_exists": comb_exists,
        "combined_ca_sha256": comb_sha,
        "remote_mode": bool(REMOTE_MODE),
        "container_local_mode": _subscription_container_local_allowed(),
        "platform": sys.platform,
        "cli_status": default_cli,
        "env_preview": env_preview,
        "snippets": snippets,
        "risk_ack_version": SUBSCRIPTION_RISK_ACK_VERSION,
    })


@app.get("/api/subscription/ca")
def api_subscription_ca():
    """下载合并后的 combined-ca.pem（供本机 Docker 容器模式或手动作用域环境变量使用）。"""
    reason = _subscription_support_reason(load_config())
    if reason:
        return jsonify({"ok": False, "error": reason}), 403
    try:
        ca_info = _ensure_combined_ca()
        raw = Path(ca_info["path"]).read_bytes()
    except FileNotFoundError as e:
        return jsonify({"ok": False, "error": str(e)}), 500
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500
    resp = make_response(raw)
    resp.mimetype = "application/x-pem-file"
    resp.headers["Content-Disposition"] = 'attachment; filename="maskit-combined-ca.pem"'
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.post("/api/subscription/prepare")
def api_subscription_prepare():
    reason = _subscription_support_reason(load_config())
    if reason:
        return jsonify({"ok": False, "error": reason}), 403
    try:
        ca_info = _ensure_combined_ca()
    except FileNotFoundError as e:
        return jsonify({"ok": False, "error": str(e)}), 500
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500
    env_map, snippets = _build_subscription_env(ca_info["path"])
    return jsonify({
        "ok": True,
        "proxy_url": f"http://127.0.0.1:{_subscription_port()}",
        "combined_ca": ca_info,
        "env": env_map,
        "orca_env": env_map,
        "snippets": snippets,
        "risk_ack_version": SUBSCRIPTION_RISK_ACK_VERSION,
    })


@app.post("/api/subscription/wrapper")
def api_subscription_wrapper():
    if REMOTE_MODE:
        return jsonify({"ok": False, "error": "remote_mode_forbidden"}), 403
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"ok": False, "error": "请求体必须是 JSON 对象"}), 400
    if body.get("confirm") is not True:
        return jsonify({"ok": False, "error": "修改本地 CLI 封装脚本需显式确认：传 confirm=true"}), 400
    action = str(body.get("action") or "").strip().lower()
    cli = str(body.get("cli") or "agy").strip().lower()
    if action not in ("install", "uninstall"):
        return jsonify({"ok": False, "error": "invalid_action"}), 400
    if cli not in _SUBSCRIPTION_CLI_SPECS:
        return jsonify({"ok": False, "error": "unsupported_cli"}), 400
    try:
        target_dir = _validate_wrapper_target_dir(body.get("target_dir"))
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400

    overwrite = bool(body.get("overwrite_existing"))
    if action == "install" and not is_valid_subscription_risk_ack_version(body.get("risk_ack_version")):
        return jsonify({"ok": False, "error": "risk_ack_required"}), 400
    if action == "install":
        payload, code = _install_cli_wrapper(cli, target_dir, overwrite=overwrite)
    else:
        payload, code = _uninstall_cli_wrapper(cli, target_dir)
    return jsonify(payload), code


@app.post("/api/subscription/toggle")
def api_subscription_toggle():
    """按订阅客户端一键启用/停用：原子协调合并证书、局部 CLI 封装备份/还原与 5802 开关。"""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"ok": False, "error": "请求体必须是 JSON 对象"}), 400
    if body.get("confirm") is not True:
        return jsonify({"ok": False, "error": "修改订阅通道与封装需显式确认：传 confirm=true"}), 400
    profile_id = str(body.get("profile_id") or "").strip()
    if profile_id not in DEFAULT_SUBSCRIPTION_PROFILES:
        return jsonify({"ok": False, "error": "unknown_profile"}), 400
    enabled = body.get("enabled")
    if not isinstance(enabled, bool):
        return jsonify({"ok": False, "error": "invalid_enabled"}), 400
    # D7：启用前必须完成当前版本的风险确认；必须在任何副作用（合并证书、
    # 安装封装、写配置、重启 sidecar）之前拒绝缺省/旧版/布尔绕过。
    if enabled and not is_valid_subscription_risk_ack_version(body.get("risk_ack_version")):
        return jsonify({"ok": False, "error": "risk_ack_required"}), 400
    overwrite = bool(body.get("overwrite_existing"))
    try:
        target_dir = _validate_wrapper_target_dir(body.get("target_dir"))
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400

    meta = DEFAULT_SUBSCRIPTION_PROFILES[profile_id]
    cli = str(meta.get("cli") or "").strip().lower()
    ca_info = None
    cli_status = None
    wrapper_state = "not_required"

    if enabled:
        reason = _subscription_support_reason(load_config())
        if reason:
            return jsonify({"ok": False, "error": reason}), 409
        try:
            ca_info = _ensure_combined_ca()
        except FileNotFoundError as e:
            return jsonify({"ok": False, "error": str(e)}), 500
        except Exception as e:
            return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500
        if cli in _SUBSCRIPTION_CLI_SPECS:
            if REMOTE_MODE:
                wrapper_state = "remote_mode_skipped"
                cli_status = _subscription_cli_status(cli, target_dir)
            else:
                w_res, w_code = _install_cli_wrapper(cli, target_dir, overwrite=overwrite, ca_info=ca_info)
                if w_code == 409:
                    return jsonify(w_res), 409
                if not w_res.get("ok"):
                    if w_res.get("error") == "native_cli_not_found":
                        wrapper_state = "native_not_found"
                        cli_status = _subscription_cli_status(cli, target_dir)
                    else:
                        return jsonify(w_res), w_code
                else:
                    wrapper_state = "installed"
                    cli_status = w_res.get("cli_status")
    else:
        if cli in _SUBSCRIPTION_CLI_SPECS:
            if REMOTE_MODE:
                wrapper_state = "remote_mode_skipped"
                cli_status = _subscription_cli_status(cli, target_dir)
            else:
                cur_cli = _subscription_cli_status(cli, target_dir)
                if cur_cli.get("installed") or cur_cli.get("has_backup") or cur_cli.get("registry_recorded"):
                    u_res, u_code = _uninstall_cli_wrapper(cli, target_dir)
                    if not u_res.get("ok"):
                        return jsonify(u_res), u_code
                    wrapper_state = "restored" if (u_res.get("restored") or []) else "uninstalled"
                    cli_status = u_res.get("cli_status")
                else:
                    wrapper_state = "none"
                    cli_status = cur_cli

    warnings = []
    allow_before = None
    sub_sig_before = None
    stop_mode_before = None
    try:
        ports_before = set(_expected_listen_ports())
    except Exception:
        ports_before = set()
    with cfg_lock:
        cfg = _load_config_locked()
        allow_before = _allow_hosts_of(cfg)
        sub_sig_before = _subscription_restart_signature(cfg)
        stop_mode_before = str(cfg.get("stop_mode") or "passthrough")
        sub_obj = normalize_subscription_proxy_config(cfg.get("subscription_proxy"))
        profs = sub_obj.setdefault("profiles", {})
        profs.setdefault(profile_id, {"enabled": enabled, "mitm_hosts": list(meta.get("mitm_hosts") or [])})
        profs[profile_id]["enabled"] = bool(enabled)
        if enabled:
            sub_obj["enabled"] = True
            acks = sub_obj.get("risk_acks")
            if not isinstance(acks, dict):
                acks = {}
                sub_obj["risk_acks"] = acks
            acks[profile_id] = {
                "version": SUBSCRIPTION_RISK_ACK_VERSION,
                "at": int(time.time()),
            }
        else:
            any_prof = any(
                bool((profs.get(pid) or {}).get("enabled"))
                for pid in DEFAULT_SUBSCRIPTION_PROFILES
            )
            sub_obj["enabled"] = bool(any_prof)
        cfg["subscription_proxy"] = sub_obj
        cfg = save_config(cfg, warnings)

    restarted = _apply_config_side_effects(
        cfg, ports_before, sub_sig_before, stop_mode_before, allow_before,
        pause_reason="CLI 代理一键切换",
    )
    if not REMOTE_MODE:
        _wait_subscription_sync(timeout=min(_START_READY_TIMEOUT, 15.0))
    _emit_log(
        f"[panel] CLI 代理一键{'启用' if enabled else '停用'}: profile={profile_id} "
        f"sub_enabled={bool(cfg['subscription_proxy'].get('enabled'))} wrapper={wrapper_state}"
    )
    profiles, _wrappers = _subscription_profiles_payload(cfg.get("subscription_proxy"))
    return jsonify({
        "ok": True,
        "profile_id": profile_id,
        "enabled": bool(enabled),
        "wrapper_state": wrapper_state,
        "cli_status": cli_status,
        "combined_ca": ca_info,
        "proxy_restarted": restarted,
        "proxy_running": bool(proc["p"] and proc["p"].poll() is None),
        "subscription_proxy": cfg["subscription_proxy"],
        "profiles": profiles,
    })


@app.post("/api/cert")
def api_cert():
    # 安全闸门：安装系统根 CA 是最敏感的一次性操作，必须显式 confirm=true
    # 防止前端误调用或脚本自动装证书（审计第三批 P2）
    body = request.get_json(silent=True) or {}
    confirmed = request.args.get("confirm", "").lower() == "true" or body.get("confirm") is True
    if not confirmed:
        return jsonify({"ok": False, "error": "安装系统根 CA 需显式确认：传 confirm=true"}), 400
    ok, err = _ensure_ca_cert()
    if not ok:
        status_code = 500 if "未生成证书" in err else 200
        return jsonify({"ok": False, "error": err}), status_code
    if sys.platform != "win32":
        # 不同 Linux 发行版/桌面环境的信任库位置不一致，不能盲写系统目录或
        # 隐式 sudo。返回已生成证书和明确的手动安装提示，由用户选择信任范围。
        scope = "manual"
        return jsonify({
            "ok": False,
            "scope": scope,
            "installed": False,
            "path": str(CA_CERT),
            "error": "已生成 mitmproxy CA；当前系统未自动修改信任库，请按系统文档手动安装",
        })
    args = ["certutil"]
    scope = "LocalMachine" if is_admin() else "CurrentUser"
    if not is_admin():
        args.append("-user")
    args += ["-addstore", "-f", "Root", str(CA_CERT)]
    # certutil 可能因证书存储弹窗/挂起而永不返回，必须限时
    try:
        rc, out = _run_console(args)
    except subprocess.TimeoutExpired:
        _emit_log(f"[panel] 装证书({scope}): 超时")
        return jsonify({"ok": False, "scope": scope, "error": f"certutil 超时（>{_CMD_TIMEOUT}s），请手动双击 {CA_CERT} 安装"})
    except Exception as e:
        return jsonify({"ok": False, "scope": scope, "error": f"certutil 执行失败: {_safe_public_text(e, 240)}"})
    safe_out = _safe_public_text(out, 500)
    _emit_log(f"[panel] 装证书({scope}): rc={rc}")
    return jsonify({"ok": rc == 0, "scope": scope, "output": safe_out, "installed": rc == 0})


def _find_web_dist() -> Path:
    """按优先级寻找 Web 控制台静态资源目录：环境变量 → 打包内置 web_dist → 源码构建 frontend/dist。"""
    env_dist = os.environ.get("MASKIT_WEB_DIST")
    if env_dist and Path(env_dist).exists():
        return Path(env_dist)
    for cand in (
        _BUNDLE_ROOT / "web_dist",
        _BUNDLE_ROOT.parent / "frontend" / "dist",
        _BUNDLE_ROOT.parent / "web_dist",
        ROOT / "frontend" / "dist",
        ROOT / "web_dist",
    ):
        if cand.exists() and (cand / "index.html").exists():
            return cand
    return _BUNDLE_ROOT / "web_dist"


WEB_DIST_DIR = _find_web_dist()


def _get_web_dist_dir() -> Path:
    global WEB_DIST_DIR
    if not WEB_DIST_DIR.exists():
        WEB_DIST_DIR = _find_web_dist()
    return WEB_DIST_DIR


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_spa(path):
    """静态文件托管（Docker 与 WebUI 模式支持）。"""
    if path.startswith("api/"):
        return jsonify({"ok": False, "error": "not_found"}), 404
    web_dir = _get_web_dist_dir()
    if web_dir.exists():
        target = web_dir / path
        # Werkzeug 已规范化 ..，这里再显式钉死在 web_dist 内，不依赖上游行为
        try:
            inside = target.resolve().is_relative_to(web_dir.resolve())
        except Exception:
            inside = False
        if path and inside and target.exists() and target.is_file():
            return send_file(str(target))
        index_file = web_dir / "index.html"
        if index_file.exists():
            return send_file(str(index_file))
    return jsonify({"ok": True, "service": "Data Maskit API", "version": __version__})


def open_browser():
    import time as _t
    _t.sleep(1.2)
    webbrowser.open(f"http://127.0.0.1:{PANEL_PORT}/#token={API_TOKEN}")


# ========== 开机自启 ==========
AUTOSTART_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
# 与 Rust 壳的 AUTOSTART_VALUE 必须一致：两侧不同名会出现「面板显示未开启自启，
# 实际注册表里有一条壳写的」这种对不上的状态
AUTOSTART_VALUE_NAME = "Maskit"
# 更名前的值名，读/写时顺带清理（指向已卸载的旧 exe，开机会弹找不到文件）
AUTOSTART_VALUE_NAME_LEGACY = "LLMShield"

def autostart_enabled():
    """自启是否开启。新旧值名任一存在都算开启。

    只认新名会让「升级前开过自启」的用户在面板里看到未开启，但开机仍会被旧项拉起
    ——UI 与实情脱节比少一个功能更糟。
    """
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_KEY, 0, winreg.KEY_READ) as key:
            for name in (AUTOSTART_VALUE_NAME, AUTOSTART_VALUE_NAME_LEGACY):
                try:
                    winreg.QueryValueEx(key, name)
                    return True
                except FileNotFoundError:
                    continue
            return False
    except FileNotFoundError:
        return False
    except OSError:
        return False


def _purge_stale_legacy_autostart():
    """清掉更名前那条已失效的自启项。

    两种情形删：
    1. 新值名已存在——同一个产品不需要两条自启项，旧的那条必然是过期路径；
    2. 旧项指向的 exe 已不存在——更名后旧安装被卸载，开机弹「找不到文件」。

    旧项指向的文件还在、且新项还没写时**不删**：用户可能真在靠它自启旧版，
    不能替他决定。这种情况由壳侧 heal_autostart() 负责（只有壳知道自己的真实
    路径，能把自启项直接改指到当前 exe）——2026-08-17 实测正是这一格：
    旧项指向构建树里的 llm-shield.exe（文件还在所以没被清），新项从未写入，
    开机拉起的是几天前的构建产物而不是装好的版本。

    启动时跑一次，失败静默（自启是锦上添花，不能挡住引擎启动）。
    """
    if sys.platform != "win32":
        return
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_KEY, 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
            try:
                val, _t = winreg.QueryValueEx(key, AUTOSTART_VALUE_NAME_LEGACY)
            except FileNotFoundError:
                return
            try:
                winreg.QueryValueEx(key, AUTOSTART_VALUE_NAME)
                winreg.DeleteValue(key, AUTOSTART_VALUE_NAME_LEGACY)
                return
            except FileNotFoundError:
                pass
            # 值形如 "C:\...\llm-shield.exe" --minimized，取第一个引号对里的路径
            m = re.match(r'^\s*"([^"]+)"', str(val or ""))
            exe = m.group(1) if m else str(val or "").split(" ")[0]
            if exe and not Path(exe).exists():
                winreg.DeleteValue(key, AUTOSTART_VALUE_NAME_LEGACY)
    except Exception:
        pass


def set_autostart(enable, exe_path=None):
    try:
        import winreg
        # Tauri 架构：panel 作为引擎 sidecar 运行，sys.executable 指向 LLMShieldEngine.exe，
        # 它不是自启入口（开机后无人拉起引擎）。reg 写入由 Rust 壳的 set_autostart 命令负责
        # （写壳 exe 路径 + --minimized）。这里只同步 config，避免用引擎 exe 覆盖壳路径。
        is_engine_sidecar = getattr(sys, "frozen", False) and "Engine" in (sys.executable or "")
        if not is_engine_sidecar:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_KEY, 0, winreg.KEY_SET_VALUE) as key:
                if enable:
                    path = exe_path or sys.executable
                    winreg.SetValueEx(key, AUTOSTART_VALUE_NAME, 0, winreg.REG_SZ, f'"{path}" --minimized')
                else:
                    try:
                        winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
                    except FileNotFoundError:
                        pass
        else:
            # 引擎 sidecar：仅删除时写 reg（禁用场景需清 reg）；启用时 reg 由 Rust 壳写，这里不动
            if not enable:
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_KEY, 0, winreg.KEY_SET_VALUE) as key:
                        winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
        # 同步 config.autostart，避免与注册表实情脱节。
        # 读-改-写必须整体持 cfg_lock（与 save_config 的迁移写入并发时，
        # 单独原子写挡不住互相覆盖丢更新）。
        try:
            with cfg_lock:
                cfg = load_config()
                cfg["autostart"] = bool(enable)
                save_config(cfg)
        except Exception as e:
            _emit_log(f"[panel] 同步 autostart 到 config 失败: {e}")
        return True
    except Exception as e:
        _emit_log(f"[panel] 设置开机自启失败: {e}")
        return False


_ner_rpc_lock = threading.Lock()
_ner_rpc_server = None
_ner_rpc_cfg = {"backend": "builtin", "idle_s": 300}


def _sync_ner_for_rpc(requested_backend=None):
    """共享 NER RPC 首调/换后端前按需同步配置（不阻塞启动，也不在空闲期导入模型）。"""
    import ner_engine

    ner_engine.set_idle_release_ttl(_ner_rpc_cfg.get("idle_s", 300))
    raw_target = requested_backend or _ner_rpc_cfg.get("backend") or "builtin"
    target = _normalize_ner_backend(raw_target)
    if target != getattr(ner_engine, "_ACTIVE_BACKEND", "builtin"):
        ner_engine.set_backend(target)


def _start_ner_rpc_server():
    """启动宿主进程唯一的回环共享 NER RPC 服务（幂等；MASKIT_NER_SHARED=0 可关闭）。"""
    global _ner_rpc_server
    if (os.environ.get("MASKIT_NER_SHARED") or "").strip() == "0":
        return None
    with _ner_rpc_lock:
        if _ner_rpc_server is not None and _ner_rpc_server.running:
            return _ner_rpc_server
        try:
            import ner_rpc

            srv = ner_rpc.NerRpcServer(config_sync_cb=_sync_ner_for_rpc)
            url = srv.start()
            _ner_rpc_server = srv
            _emit_log(f"[panel] 共享 NER 推理服务已就绪：{url}（仅回环）")
            return srv
        except Exception as exc:
            _emit_log(f"[panel] 共享 NER 推理服务启动失败（代理将按配置降级）: {type(exc).__name__}")
            return None


def _stop_ner_rpc_server():
    global _ner_rpc_server
    with _ner_rpc_lock:
        srv = _ner_rpc_server
        _ner_rpc_server = None
    if srv is not None:
        try:
            srv.stop()
        except Exception:
            pass


def shutdown():
    global shutdown_done
    with shutdown_lock:
        if shutdown_done:
            return
        shutdown_done = True
    state["proxy_requested"] = False
    _stop_subscription_proxy()
    # 仅在本面板确曾拉起代理，或当前仍持有子进程句柄时才执行 stop_proxy()，
    # 杜绝未启动代理的从属/测试面板退出时越界释放系统端口
    if state.get("proxy_running") or proc.get("p") is not None:
        stop_proxy(skip_fallback=True)
    elif _passthrough.get("servers"):
        _stop_passthrough()
    _stop_ner_rpc_server()
    # 仅当存在环境备份时才恢复，禁止无备份时越界清空用户的系统代理环境变量
    if ENV_BACKUP_PATH.exists():
        restore_client_env()


def _handle_signal(signum, frame):
    shutdown()
    raise SystemExit(0)


def install_console_close_handler():
    if os.name != "nt":
        return
    try:
        import ctypes
        global _console_handler_ref
        handler_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_ulong)

        def _handler(ctrl_type):
            # CTRL_CLOSE_EVENT/LOGOFF/SHUTDOWN can terminate the process quickly;
            # keep cleanup bounded to local process/env restoration.
            shutdown()
            return False

        _console_handler_ref = handler_type(_handler)
        ctypes.windll.kernel32.SetConsoleCtrlHandler(_console_handler_ref, True)
    except Exception:
        pass


def _migrate_data_files():
    """首次启动：数据目录还没有 config.json 时，用随包的 config.example.json 初始化。

    只拷配置模板，绝不拷事件库——打包机上的 shield-events.sqlite3 是开发者自己的
    脱敏记录（含 PII 原文），曾有把它随安装包分发出去的风险。
    example 缺失也不报错：load_config 在文件不存在时会用 default_config()。
    """
    try:
        src_cfg = _BUNDLE_ROOT / "config.example.json"
        if src_cfg.exists() and not CONFIG_PATH.exists():
            CONFIG_PATH.write_text(src_cfg.read_text(encoding="utf-8"), encoding="utf-8")
    except Exception as e:
        _emit_log(f"[panel] 初始化配置失败: {e}")


# ========== 诊断包 ==========
# 存在的理由：崩溃现场、端口占用、错误事件本来就都写在 %APPDATA%\Maskit 下，
# 但用户不知道它们存在，报障时只剩一句「用不了」，来回问十轮才定位。
#
# 隐私红线（比 /api/logs/export 更严——这个文件是要发给开发者的）：
#   1. 绝不含 items[].original / dialog / req_preview / resp_preview 等还原正文
#   2. 绝不含 proxy_token、Authorization、URL 里的凭据
#   3. 日志与崩溃现场是自由文本，必须过 _scrub_text 再放进来
#   4. 不自动上报：只生成内容，由前端展示给用户看过之后自己决定发不发
# 宁可过度打码导致少一点线索，也不能泄一次原文——隐私政策白纸黑字写着
# 「原文永不离开设备」，破一次这个承诺，产品的全部卖点就没了。
# 凭据类。这一组**单独拎出来**是因为日志详情弹窗要复用它：
# 那里必须保留普通 PII 原文（脱敏↔原文对照是详情弹窗存在的理由），
# 但凭据一条都不能出现。混在一张表里就只能全打或全不打。
_SCRUB_CREDENTIAL_PATTERNS = [
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}"), r"\1 <redacted>"),
    # 常见 key 前缀（OpenAI sk-/中转 ah-/Groq gsk_/xAI xai- 等）
    (re.compile(r"(?i)\b(?:sk|ah|gsk|xai|pk|rk|ghp|glpat)[-_][A-Za-z0-9._\-]{8,}"), "<key>"),
    # 厂商固定格式：即使没有 `key=` 前缀也要清洗（上游错误页/回显常是裸值）。
    (re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35,}(?![A-Za-z0-9_-])"), "<key>"),
    (re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"), "<key>"),
    (re.compile(r"(?<![A-Za-z0-9_-])AKID[A-Za-z0-9]{13,32}(?![A-Za-z0-9_-])"), "<key>"),
    (re.compile(r"(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{50,}(?![A-Za-z0-9_-])"), "<key>"),
    (re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"), "<key>"),
    (re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd|pwd"
                r"|access[_-]?key|private[_-]?key)([\"']?\s*[:=]\s*[\"']?)([^\s\"',;&]{4,})"),
     r"\1\2<redacted>"),
    # PEM 私钥整块（历史库里实测有 468 条明文）。放在这一组而不是 PII 组：
    # 它是所有凭据里最高危的，详情弹窗同样一个字符都不能露。
    (re.compile(r"-----BEGIN[A-Z \-]*PRIVATE KEY-----[\s\S]*?-----END[A-Z \-]*PRIVATE KEY-----"),
     "<private-key>"),
    # 连接串里的密码（scheme://user:PASS@host）——捕获组就是密码本身
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s:@/]+:)([^\s@/]{4,})(@)"), r"\1<redacted>\3"),
]

# PII / 本机用户名。诊断包要打，日志详情**不打**。
_SCRUB_PII_PATTERNS = [
    # -- PII。身份证必须排在银行卡之前，否则 18 位会被当成卡号 --
    (re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "<phone>"),
    (re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"), "<idcard>"),
    (re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"), "<email>"),
    # 16-19 位连续数字：银行卡。会误伤纳秒时间戳，属可接受的过度打码
    (re.compile(r"(?<!\d)\d{16,19}(?!\d)"), "<digits>"),
    # -- 本机用户名。几乎每条路径里都有，属可识别信息 --
    (re.compile(r"(?i)([A-Z]:\\Users\\)[^\\\r\n\"']+"), r"\1<user>"),
    (re.compile(r"(/home/|/Users/)[^/\r\n\"']+"), r"\1<user>"),
]

_SCRUB_PATTERNS = _SCRUB_CREDENTIAL_PATTERNS + _SCRUB_PII_PATTERNS


def _scrub_text(s, limit=0):
    """自由文本打码。失败返回占位串而不是原文——scrub 出错时放行原文是最坏结果。"""
    try:
        out = onboarding.scrub(str(s))
        for pat, rep in _SCRUB_PATTERNS:
            out = pat.sub(rep, out)
        if limit and len(out) > limit:
            out = out[-limit:]
        return out
    except Exception:
        return "<scrub failed>"


# 凭据标签集合：唯一定义源在 credential_labels.py。
# panel 不 import transparent（那会把 mitmproxy 拖进面板进程），所以以前这里复制一份、
# 靠测试守同步——结果 event_store 那份悄悄少了两类凭据。现在改成都 import 同一个
# stdlib-only 模块，从结构上消灭漂移；保留 `_CREDENTIAL_LABELS` 这个名字给既有调用点。
_CREDENTIAL_LABELS = CREDENTIAL_LABELS


def _scrub_credentials_only(s):
    """只打凭据，保留普通 PII。

    日志详情弹窗的定位是「脱敏 ↔ 原文对照」，把手机号邮箱一起打掉这功能就没了；
    但凭据一个字符都不能露（凭据原文不得入库、不得回显）。所以这里只跑凭据那一组。
    """
    try:
        out = str(s)
        for pat, rep in _SCRUB_CREDENTIAL_PATTERNS:
            out = pat.sub(rep, out)
        return out
    except Exception:
        return "<scrub failed>"


def _scrub_legacy_event(row):
    """日志详情读侧凭据清洗。

    写侧从某个版本起就不再把凭据原文落库了，但**升级用户的历史库里还留着**——
    实测生产库有 CONNSTR、PRIVATE_KEY 等遗留明文。
    "新写入已修" 不等于安全：/api/logs/detail 是按 id 原样回源的，
    点开一条老记录照样把私钥整块渲染出来。

    清库要动用户数据（而且不可逆），读侧清洗不动任何东西、且对未来写入是免费的
    冗余保护，所以做这一层。两件事：
      1. items[] 里凭据标签的 original 换成长度 + sha256 摘要（与写侧同形）
      2. dialog / *_preview 这类自由文本过一遍凭据正则

    普通 PII 的 original 照常保留 —— 那是详情弹窗存在的理由。
    """
    if not isinstance(row, dict):
        return row
    try:
        for item in row.get("items") or []:
            if not isinstance(item, dict):
                continue
            if not is_credential(str(item.get("label", "")).upper()):
                continue
            original = item.pop("original", None)
            if original is None:
                continue
            text = str(original)
            item["length"] = len(text)
            item["hash"] = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
            item.setdefault("preview", "<redacted>")
        for key in ("dialog", "dialog_req", "resp_preview", "req_preview", "msg", "reason"):
            if isinstance(row.get(key), str):
                row[key] = _scrub_credentials_only(row[key])
    except Exception:
        # 清洗失败一律不下发正文——放行原文是最坏结果（与 _scrub_text 同一取舍）
        return {k: v for k, v in row.items()
                if k not in ("items", "dialog", "dialog_req", "resp_preview", "req_preview")}
    return row


def _safe_target(url):
    """上游地址只留 scheme+host+path，剥掉 userinfo/query/fragment。

    该函数用于诊断、日志和状态展示，不改变实际转发地址。即使用户把 key
    放进 URL，也不会因为错误信息或健康检查而回显出去。
    """
    try:
        raw = str(url or "").strip()
        if not raw:
            return ""
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
            return "<redacted-target>"
        u = urlsplit(raw)
        scheme = (u.scheme or "").lower()
        host = u.hostname or ""
        if not scheme or not host or scheme not in {"http", "https"}:
            return "<redacted-target>"
        try:
            port = u.port
        except ValueError:
            return "<redacted-target>"
        # Normalize IDN for stable diagnostics, but never include userinfo.
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return "<redacted-target>"
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if port:
            host = f"{host}:{port}"
        path = unquote(u.path or "")
        path = _safe_public_text(path, 1024)
        # A malformed path must not inject a second log/report line.
        path = "".join(ch if ord(ch) >= 0x20 and ord(ch) != 0x7F else " " for ch in path)
        return f"{scheme}://{host}{path}"
    except Exception:
        return "<redacted-target>"


def _safe_upstream_display(value):
    """清洗 upstream 展示值；允许普通配置名称，同时剥掉 URL 凭据。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        return _safe_target(text)
    return _safe_public_text(text, 160)


_ALLOWED_EXTERNAL_GITHUB_PATH = "/xiaYuTian11/maskit"


def _is_allowed_external_url(url):
    """校验面板可调用的外部浏览器 URL。

    只接受 HTTPS、无 userinfo、默认/443 端口，并要求主机和路径边界精确匹配；
    例如 `github.com/xiaYuTian11/maskit.evil`、账号密码和非 443 端口都会拒绝。
    """
    try:
        raw = str(url or "").strip()
        if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in raw):
            return False
        parsed = urlsplit(raw)
        if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
            return False
        # 外部入口只打开固定文档/仓库路径；query/fragment 可能携带 token 或
        # 把用户带到未审查的跳转参数，统一拒绝。
        if parsed.query or parsed.fragment:
            return False
        try:
            port = parsed.port
        except ValueError:
            return False
        if port not in (None, 443) or not parsed.hostname:
            return False
        host = parsed.hostname.lower()
        if host not in {"github.com", "linux.do"}:
            return False
        path = unquote(parsed.path or "/")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
            return False
        if host == "github.com":
            return path == _ALLOWED_EXTERNAL_GITHUB_PATH or path.startswith(
                _ALLOWED_EXTERNAL_GITHUB_PATH + "/"
            )
        return True
    except Exception:
        return False


def _diag_scrub_word_lists(stats):
    """把诊断包里词榜的**词面**过一遍 `_scrub_text`（计数与标签原样保留）。

    为什么必须做（实测缺陷）：`today_stats()` 的词榜在 `record_plaintext_words` 开启
    （**默认就是开**）时存的是**明文敏感值**——那是给用户自己在面板上看的数据，本来就该
    明文。但诊断包是**要发给开发者**的（见本函数调用处的隐私承诺：连日志、崩溃现场这些
    自由文本里的凭据与 PII 都要打码），明文一起带走等于把用户的手机号/邮箱/自定义词表
    原封不动外发——诊断包最不能出的就是这种错。

    只脱敏词面、保留 `label`/`count`：诊断需要的正是「哪一类、命中多少」，
    而不是「具体命中了什么」。`copy.deepcopy` 是防止污染调用方（同一份 dict 也可能
    被 `/api/stats/today` 复用）。
    """
    if not isinstance(stats, dict):
        return stats
    try:
        out = copy.deepcopy(stats)
    except Exception:
        return stats

    def scrub_pairs(pairs):
        if not isinstance(pairs, list):
            return
        for item in pairs:
            if isinstance(item, dict) and isinstance(item.get("word"), str):
                item["word"] = _scrub_text(item["word"], 120)

    def scrub_label_map(by_label):
        if isinstance(by_label, dict):
            for pairs in by_label.values():
                scrub_pairs(pairs)

    scrub_pairs(out.get("top_words"))
    scrub_label_map(out.get("by_label_words"))
    by_ingress = out.get("words_by_ingress")
    if isinstance(by_ingress, dict):
        for view in by_ingress.values():
            if isinstance(view, dict):
                scrub_pairs(view.get("top_words"))
                scrub_label_map(view.get("by_label_words"))
    return out


# PID 归属判定缓存：pid -> "mitmdump" | "panel" | "other"
_PID_KIND_CACHE = {"ts": 0.0, "data": {}}
_PID_KIND_TTL_S = 5.0


def _classify_pids(pids, fresh=False):
    """批量判定若干 PID 的归属（mitmdump / 本产品面板 / 其它）。

    为什么必须批量（0.6.0 修）：`_ports_snapshot` 原先按「每个端口的每个 PID」调
    `_is_mitmdump_pid` / `_is_shield_panel_pid`，而这两个函数**每个 PID 起两次子进程**
    （`tasklist`，认不出再拉 `powershell Get-CimInstance`，后者超时 8s）。
    20 个期望端口 × 若干 PID = 几十次子进程串在一个 Flask 请求里，机器上端口一多
    就是几十秒的卡顿 —— 而它只是给页面填一个"谁在听"的字段。
    这里合并为**最多两次**子进程（一次 tasklist 拿进程名、一次 CIM 批量拿命令行），
    再加 5s 缓存；`fresh=True`（诊断/启停）绕过缓存。

    判据与 `_is_mitmdump_pid` / `_is_shield_panel_pid` 保持一致，并由
    `test_attribution.PidClassifyConsistencyTests` 逐条比对防漂移；批量路径整体失败时
    回退到那两个逐 PID 函数（慢但结论不变）。
    """
    wanted = []
    for x in pids or ():
        try:
            pid = int(x)
        except Exception:
            continue
        if pid > 0 and pid != os.getpid():
            wanted.append(pid)
    if not wanted:
        return {}
    now = time.time()
    if not fresh and now - _PID_KIND_CACHE["ts"] < _PID_KIND_TTL_S:
        hit = {p: _PID_KIND_CACHE["data"][p] for p in wanted if p in _PID_KIND_CACHE["data"]}
        if len(hit) == len(set(wanted)):
            return hit
    kinds = {}
    if sys.platform != "win32":
        # /proc 直读，无子进程
        for pid in wanted:
            if _is_mitmdump_pid(pid):
                kinds[pid] = "mitmdump"
            elif _is_shield_panel_pid(pid):
                kinds[pid] = "panel"
            else:
                kinds[pid] = "other"
    else:
        names = _batch_process_names(wanted)
        if names is None:
            # 批量拿不到（tasklist 被策略拦截等）：退回逐 PID，慢但结论一致
            for pid in wanted:
                kinds[pid] = ("mitmdump" if _is_mitmdump_pid(pid)
                              else "panel" if _is_shield_panel_pid(pid) else "other")
        else:
            # 进程名里就带 mitmdump 的直接定案；其余（python.exe 等）才需要命令行
            need_cmd = [p for p in wanted if "mitmdump" not in (names.get(p) or "").lower()]
            cmds = _batch_process_cmdlines(need_cmd)
            for pid in wanted:
                if "mitmdump" in (names.get(pid) or "").lower():
                    kinds[pid] = "mitmdump"
                    continue
                low = (cmds.get(pid) or "").lower() if cmds else _read_process_cmdline(pid).lower()
                if "mitmdump" in low or "mitmproxy.tools" in low or "transparent.py" in low:
                    kinds[pid] = "mitmdump"
                elif any(m in low for m in _SHIELD_ENGINE_CMDLINE_MARKERS):
                    kinds[pid] = "panel"
                else:
                    kinds[pid] = "other"
    _PID_KIND_CACHE["ts"] = now
    _PID_KIND_CACHE["data"].update(kinds)
    return kinds


def _batch_process_names(pids):
    """一次 `tasklist /FO CSV /NH` 拿回 {pid: 进程名}；整体失败返回 None。"""
    try:
        _rc, out = _run_console(["tasklist", "/FO", "CSV", "/NH"],
                                timeout=min(_CMD_TIMEOUT, 10))
    except Exception:
        return None
    if not out:
        return None
    want = set(pids)
    names = {}
    for line in out.splitlines():
        parts = [p.strip().strip('"') for p in line.split('","')]
        if len(parts) < 2:
            continue
        try:
            pid = int(parts[1])
        except Exception:
            continue
        if pid in want:
            names[pid] = parts[0]
    return names


def _batch_process_cmdlines(pids):
    """一次 CIM 查询拿回 {pid: CommandLine}；失败返回 {}（调用方自行回退）。"""
    if not pids:
        return {}
    filt = " or ".join("ProcessId=%d" % int(p) for p in pids)
    script = (f"Get-CimInstance Win32_Process -Filter '{filt}' | "
              'ForEach-Object { "$($_.ProcessId)|$($_.CommandLine)" }')
    try:
        _rc, out = _run_console(["powershell", "-NoProfile", "-NonInteractive",
                                 "-Command", script], timeout=min(_CMD_TIMEOUT, 10))
    except Exception:
        return {}
    cmds = {}
    for line in (out or "").splitlines():
        if "|" not in line:
            continue
        pid_s, _, cmd = line.partition("|")
        try:
            cmds[int(pid_s.strip())] = cmd
        except Exception:
            continue
    return cmds


def _ports_snapshot(cfg, fresh=False):
    """期望端口的监听实况。

    `fresh=True` 只给**诊断/启停**这类"必须看到当下真相"的动作用（读缓存会给出过期
    结论，而"端口到底谁在听"正是判断「代理有没有真的起来」的关键）。

    UI 端点（一键自检 / 引擎指标）默认走缓存：这条路径在 Windows 上是
    `netstat` + **逐 PID** 的 `tasklist`，识别不出时还会拉 `powershell Get-CimInstance`
    （8s 超时）—— 串在一个 Flask 请求里，机器上端口一多就是几十秒的卡顿，
    而它只是给页面填一个"谁在听"的字段。
    """
    try:
        expected = set(_expected_listen_ports(cfg))
        occ = _listening_port_pids(expected, fresh=fresh)
        kinds = _classify_pids([x for pids in occ.values() for x in pids], fresh=fresh)
        return [
            {"port": p, "listening": p in occ,
             # 自身优先：面板进程自己会 bind 期望端口做 passthrough / 兜底 503，
             # 而 `_classify_pids` 与 `_is_shield_panel_pid` 都刻意排除自身 PID
             # （它们服务于“清理/杀进程”，把自己算进去会误杀），于是这些端口会落进
             # "other" → 自检 S03 在“代理已停止 + 兜底层在听”这个**默认正常态**
             # 报「端口被其他进程占用」。这里单独认一次自身。
             "holder": ("panel" if any(x == os.getpid() for x in occ.get(p, []))
                        else "mitmdump" if any(kinds.get(x) == "mitmdump" for x in occ.get(p, []))
                        else "panel" if any(kinds.get(x) == "panel" for x in occ.get(p, []))
                        else "other" if occ.get(p) else "")}
            for p in sorted(expected)
        ]
    except Exception as e:
        return {"error": _safe_public_text(e, 240)}


def _read_engine_metrics(max_age_s=180):
    """读引擎写出的运行指标（跨进程：见 transparent.write_runtime_metrics）。

    缺失或过期都返回 `{}` 并标 `stale`：自检据此把结论标成"未验证"，
    而不是拿旧数据当现状（拿过期指标下结论正是自检最容易骗人的地方）。
    """
    try:
        data = json.loads((DATA_ROOT / "engine-runtime.json").read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict) or not data:
        return {}
    age = time.time() - float(data.get("generated_at") or 0)
    data["age_s"] = round(age, 1)
    data["stale"] = age > max_age_s
    return data


def _project_engine_metrics(eng):
    """把引擎写的运行指标投影成"面板真正需要的键"，并清洗其中的自由文本。

    为什么要投影而不是原样回传（0.6.0 修）：`engine-runtime.json` 里含引擎写入的
    `ner.last_error` 等**自由文本异常串**，而这个端点的响应会进入浏览器/诊断链路 ——
    原样回传等于绕开了自检结论那条路径上的 `_scrub_text`（同一份数据两套口径）。
    投影同时也是接口契约：面板只依赖列出的键，引擎加内部字段不会自动外泄。
    """
    if not isinstance(eng, dict) or not eng:
        return {}
    out = {
        "schema": eng.get("schema"),
        "generated_at": eng.get("generated_at"),
        "pid": eng.get("pid"),
        "age_s": eng.get("age_s"),
        "stale": eng.get("stale"),
        "mask_pool": eng.get("mask_pool") or {},
        "aux_pool": eng.get("aux_pool") or {},
        "audit": eng.get("audit") or {},
    }
    for section, keys in {
        "heartbeat": ("generated_at", "loop_lag_ms"),
        "transport": ("connections", "inflight", "finished", "evictions",
                      "cancelled_after_complete",
                      "observation_errors",
                      "timers", "oldest_request_age_s", "observation_installed"),
    }.items():
        raw = eng.get(section)
        if isinstance(raw, dict):
            out[section] = {k: raw[k] for k in keys if k in raw and
                            (raw[k] is None or isinstance(raw[k], bool) or
                             (type(raw[k]) in (int, float) and math.isfinite(raw[k])))}
            if section == "transport" and isinstance(raw.get("capabilities"), dict):
                out[section]["capabilities"] = _project_connection_capabilities(raw["capabilities"])
    ner = eng.get("ner") if isinstance(eng.get("ner"), dict) else {}
    out["ner"] = {
        "enabled": bool(ner.get("enabled")),
        # P0-a/C-2：当前生效的预算上限与环境变量覆盖状态；面板据此显示"实际用的
        # 是多少秒"，而不是显示配置里那个可能被环境变量顶掉的数字。
        "req_budget_s": ner.get("req_budget_s"),
        "budget_env_override": bool(ner.get("budget_env_override")),
        "available": bool(ner.get("available")),
        "initialized": bool(ner.get("initialized")),
        "failed": bool(ner.get("failed")),
        # 异常串过清洗后才外发（与其他出口同口径）
        "last_error": _scrub_text(ner.get("last_error") or "", 200),
        "governor": ner.get("governor") or {},
        # 缓存命中/未命中（含超长文本分段次数）：冷热差实测 138 倍，
        # 没有它就只能靠人肉翻事件库对比两条 mask_ms。
        "cache": ner.get("cache") if isinstance(ner.get("cache"), dict) else {},
    }
    if eng.get("ner_error"):
        out["ner_error"] = _scrub_text(eng["ner_error"], 120)
    # 叶子结果缓存：命中率是「长会话是否仍在整段重算」的唯一直接指标。
    # 只放计数与容量，无自由文本（与 `ner.cache` 同口径，不需要 `_scrub_text`）。
    lc = eng.get("leaf_cache")
    if isinstance(lc, dict):
        out["leaf_cache"] = {
            "enabled": bool(lc.get("enabled")),
            "hit": int(lc.get("hit") or 0),
            "miss": int(lc.get("miss") or 0),
            "hit_rate": lc.get("hit_rate"),
            "size": int(lc.get("size") or 0),
            "chars": int(lc.get("chars") or 0),
            "max": int(lc.get("max") or 0),
            "chars_max": int(lc.get("chars_max") or 0),
            "poison": int(lc.get("poison") or 0),
            # sent 定向复核（2026-11-05）：`sent_pending` 是还没被历史复用过的新值
            # 个数，`sent_recheck` 是因它触发重算的叶子次数。只放计数，无自由文本。
            "sent_pending": int(lc.get("sent_pending") or 0),
            "sent_recheck": int(lc.get("sent_recheck") or 0),
            # @guard G631 miss 归因四类：引擎侧 `_leaf_cache_stats` 早就在算，
            # 但本投影是**显式白名单** —— 不补在这里，自检页与面板永远看不到，
            # 排查「长会话为什么慢」只能去翻 engine-runtime.json（2026-11-10 实测）。
            # 四者互斥且之和 ≤ miss（miss 还含「从未缓存过」）。
            "miss_token_gone": int(lc.get("miss_token_gone") or 0),
            "miss_identity": int(lc.get("miss_identity") or 0),
            "miss_gen": int(lc.get("miss_gen") or 0),
            "miss_scope": int(lc.get("miss_scope") or 0),
        }
    # 还原侧诊断（2026-11-12，G616）：本投影是**显式白名单**，不补这里就永远看不到。
    # 只透计数，无自由文本：pov_frames（p/o/v 增量帧）、pov_buffered（扣住了半截的帧）、
    # unknown_envelope_frames（无槽位且非 p/o/v，整树兜底的帧）。
    rs = eng.get("restore")
    if isinstance(rs, dict):
        out["restore"] = {
            "pov_frames": int(rs.get("pov_frames") or 0),
            "pov_buffered": int(rs.get("pov_buffered") or 0),
            "unknown_envelope_frames": int(rs.get("unknown_envelope_frames") or 0),
        }
    return out


def _selfcheck_inputs():
    """组装一键自检的输入（面板进程视角 + 引擎写来的指标 + 事件库聚合）。"""
    cfg = load_config()
    eng = _read_engine_metrics()
    try:
        import event_store
        agg = event_store.aggregate_recent(3600)
    except Exception as e:                                  # pragma: no cover
        agg = {"errors": ["%s: %s" % (type(e).__name__, e)]}
    running = bool(state.get("proxy_running"))
    ctx = {
        "app": {"version": __version__, "frozen": bool(getattr(sys, "frozen", False)),
                "python": sys.version.split()[0], "platform": platform.platform()},
        "env": {},
        "proxy": {
            "running": running,
            "capture_mode": state.get("capture_mode") or cfg.get("capture_mode", "reverse"),
            "fallback_mode": str(state.get("fallback_mode") or ""),
            "restarts": state.get("restarts"),
            "uptime_s": int(time.time() - state["started_at"]) if running and state.get("started_at") else 0,
            "last_error": _scrub_text(state.get("last_error", ""), 400),
            # 走缓存：一键自检是 UI 动作，不该为"谁在听端口"拉起一串子进程
            "ports": _ports_snapshot(cfg),
            "panel_host": PANEL_HOST,
        },
        "engine": {
            "mask_pool": (eng.get("mask_pool") or {}),
            "aux_pool": (eng.get("aux_pool") or {}),
            "audit": (eng.get("audit") or {}),
            "metrics_stale": bool(eng.get("stale")) if eng else True,
            "metrics_age_s": eng.get("age_s"),
        },
        "ner": {},
        "words": _word_table_payload(cfg),
        "events": {
            "window_s": agg.get("window_s", 3600),
            "total": agg.get("total", 0),
            "per_minute": agg.get("per_minute", 0.0),
            "by_type": agg.get("by_type", {}),
            "by_status": agg.get("by_status", {}),
            "by_block_source": agg.get("by_block_source", {}),
            "by_reason": agg.get("by_reason", {}),
            "unresolved": agg.get("unresolved", 0),
            "retry_storms": agg.get("retry_storms", []),
            "mask_ms": agg.get("mask_ms", {}),
            "upstream_ms": agg.get("upstream_ms", {}),
            "last_event_ts": agg.get("last_event_ts", 0.0),
            "aggregate_errors": agg.get("errors", []),
        },
        "settings": {
            "fail_closed": bool(cfg.get("fail_closed", True)),
            "audit_fail_closed": bool((cfg.get("audit") or {}).get("fail_closed", False)),
            "filter_enabled": bool(cfg.get("filter_enabled", True)),
            "response_scan": bool(cfg.get("response_scan", True)),
            "ner_enabled": bool(cfg.get("ner_enabled", False)),
        },
    }
    # NER 状态：模型文件是否齐备在本进程也能看（与进程无关），运行态优先取引擎那份。
    try:
        import ner_engine
        ctx["ner"] = {
            "enabled": bool(cfg.get("ner_enabled", False)),
            "available": bool(ner_engine.is_ner_available()),
            "initialized": False,
            "failed": False,
            "last_error": "",
            "skips": {},
            "governor": {},
        }
        if isinstance(eng.get("ner"), dict):
            ctx["ner"].update({k: v for k, v in eng["ner"].items() if k != "enabled"})
            ctx["ner"]["enabled"] = bool(cfg.get("ner_enabled", False))
        else:
            ctx["ner"]["skips"] = dict(getattr(ner_engine, "_SKIP_STATS", {}) or {})
    except Exception as e:                                  # pragma: no cover
        ctx["ner"] = {"enabled": bool(cfg.get("ner_enabled", False)),
                      "error": "%s: %s" % (type(e).__name__, e)}
    # 环境探测（cgroup/磁盘/核数）：容器里"CPU 100% 降不下来"的根因常在这里
    try:
        import selfcheck
        ctx["env"] = selfcheck.probe_environment(DATA_ROOT)
    except Exception as e:                                  # pragma: no cover
        ctx["env"] = {"error": "%s: %s" % (type(e).__name__, e)}
    # 事件库写入健康 + 是否发生过损坏隔离（storage.*）
    try:
        import event_store
        ctx["storage"] = {"writer": event_store.writer_stats(), "db": event_store.db_stats()}
        ctx["storage"]["db_quarantined"] = bool(getattr(event_store, "_LAST_QUARANTINE", False))
    except Exception as e:                                  # pragma: no cover
        ctx["storage"] = {"error": "%s: %s" % (type(e).__name__, e)}
    return ctx


def _scrub_selfcheck(result):
    """自检结论过一遍打码：结论会被用户复制粘贴出去，路径/主机名里的个人信息
    不该跟着走（`_scrub_text` 是唯一入口，失败时返回占位串而不是原文）。"""
    try:
        if not isinstance(result, dict):
            return result
        if result.get("summary_line"):
            result["summary_line"] = _scrub_text(result["summary_line"], 500)
        for f in result.get("findings") or []:
            if isinstance(f, dict):
                for key in ("title", "evidence", "action"):
                    if f.get(key):
                        f[key] = _scrub_text(f[key], 500)
        # 取数失败的异常串同样会被渲染（设置页"部分数据源取数失败"那行）：
        # 异常文本可能带路径/主机名，必须与其余字段同口径清洗。
        for e in result.get("input_errors") or []:
            if isinstance(e, dict) and e.get("error"):
                e["error"] = _scrub_text(e["error"], 300)
        return result
    except Exception:
        return result


def _diagnostics_payload(error_limit=60):
    """组装诊断包。任何一节取数失败都降级成错误字符串，不让整包生成失败——
    诊断包恰恰是在系统半死不活的时候才用得上。"""
    cfg = load_config()
    out = {
        # schema 2（0.6.0）：内嵌一键自检结论。
        # 为什么内嵌而不是另开一个导出：用户报障时只该点一次按钮 ——
        # 结论让人自己先看懂，原始证据留给维护者，两者同一份文件。
        "schema": 2,
        "generated_at": int(time.time()),
        "masked": True,   # 与 masked_export 同义：本包不含任何还原正文
    }

    out["app"] = {
        "version": __version__,
        "platform": sys.platform,
        "os": platform.platform(),
        "arch": platform.machine(),
        "python": sys.version.split()[0],
        "frozen": bool(getattr(sys, "frozen", False)),
        "admin": is_admin(),
        "data_root_is_appdata": str(DATA_ROOT).lower().endswith("maskit"),
    }

    running = bool(state.get("proxy_running"))
    out["proxy"] = {
        "running": running,
        "capture_mode": state.get("capture_mode") or cfg.get("capture_mode", "reverse"),
        "fallback_mode": str(state.get("fallback_mode") or ""),
        "passthrough": bool(state.get("passthrough")),
        "restarts": state.get("restarts"),
        "generation": state.get("generation"),
        "uptime_s": int(time.time() - state["started_at"]) if running else 0,
        "last_error": _scrub_text(state.get("last_error", ""), 400),
        "auto_recovered_at": state.get("auto_recovered_at"),
        "auto_recover_fail": _scrub_text(state.get("auto_recover_fail") or "", 400),
        "ca_cert_exists": CA_CERT.exists(),
    }

    out["ports"] = _ports_snapshot(cfg, fresh=True)

    out["upstreams"] = [
        {"name": u.get("name"), "port": u.get("port"),
         "target": _safe_target(u.get("target")),
         "base_path": u.get("base_path"), "use_proxy": bool(u.get("use_proxy")),
         "takeover": bool(u.get("takeover"))}
        for u in (cfg.get("upstreams") or [])
    ]

    # 配置只取开关类字段。绝不整包回传 config——里面有 sensitive 词库（用户的
    # 公司名、项目代号、客户名单），那是需要保护的内容本身，不是诊断信息。
    egress = cfg.get("egress_proxy") or {}
    out["settings"] = {
        "filter_enabled": bool(cfg.get("filter_enabled", True)),
        "fail_closed": bool(cfg.get("fail_closed", True)),
        "stream_response": bool(cfg.get("stream_response", True)),
        "stream_exclude_hosts": cfg.get("stream_exclude_hosts") or [],
        "response_scan": bool(cfg.get("response_scan", True)),
        "stop_mode": str(cfg.get("stop_mode") or "error"),
        "debug": bool(cfg.get("debug", False)),
        "diagnostic_unmatched": bool(cfg.get("diagnostic_unmatched", False)),
        "egress_proxy_enabled": bool(egress.get("enabled")),
        "egress_proxy_scheme": _safe_target(egress.get("url")).split("://")[0] if egress.get("url") else "",
        "audit_enabled": bool((cfg.get("audit") or {}).get("enabled", True)),
        "builtin_rules_on": sorted(k for k, v in (cfg.get("builtin_rules") or {}).items() if v),
        # 词库只报数量，不报内容
        "custom_word_groups": len(cfg.get("sensitive") or {}),
        "custom_word_count": sum(len(v or []) for v in (cfg.get("sensitive") or {}).values()),
    }

    out["license"] = {"edition": "community", "status": "active", "enforced": False}

    # 一键自检结论（§16）：规则引擎只吃已收集的数据，失败也只记一条 input_errors
    try:
        import selfcheck
        # 语言跟界面走：诊断包里的结论应与用户当时看到的同一语言
        try:
            _sc_lang = (request.args.get("lang") or "").strip()
        except Exception:                                    # pragma: no cover
            _sc_lang = ""
        out["selfcheck"] = _scrub_selfcheck(selfcheck.run_selfcheck(_selfcheck_inputs(), lang=_sc_lang))
    except Exception as e:
        out["selfcheck"] = {"error": _safe_public_text(e, 240)}

    # 最近的异常事件。只留元数据 + 规则标签，items 连 preview 都不带
    # （preview 虽是打码的，但发给第三方时能少给一分是一分）
    try:
        bad = {"ERR", "BLOCK", "DNS_ERROR", "SCAN_WARN"}
        keep = ("ts", "type", "sid", "host", "path", "method", "status", "http_status",
                "stream_mode", "stream_actual", "reason", "count", "restored",
                "mask_ms", "total_ms", "transport",
                "failure_phase", "upstream_may_have_executed",
                "ner_init_ms", "ner_infer_ms", "ner_budget_wait_ms", "ner_calls", "ner_windows", "ner_cache_hits", "ner_cache_misses",
                # 诊断包同样要能看出 503 来源与降级原因（0.6.0）
                "block_source", "degraded", "stream_degraded_reason", "upstream_ms",
                "engine_queue_depth", "engine_queue_bytes", "engine_busy", "queue_wait_ms",
                "aux_wait_ms",
                "ner_global_throttled", "ner_sem_wait_ms", "ner_batch_fallback",
                # 失败归因（批次 8 / P0-5）：诊断包里的 recent_errors 正是用户
                # “发过来问为什么失败”的那一段，没有责任方就只能靠肉眼猜。
                # `upstream_idle_s` 是 `reason=upstream_idle` 的证据本身：只带结论
                # 不带连续静默秒数，接包的人无法核对这条判据有没有被误触发。
                "failure_owner", "error_type", "upstream_idle_s",
                # C-2：还原失败归因（同上，诊断包里也要能区分两种「没还原」）
                "placeholder_seen")
        rows = []
        for e in fetch_events(since=0, limit=600, max_limit=EXPORT_MAX):
            if e.get("type") not in bad and int(e.get("http_status") or 0) < 400:
                continue
            row = {k: e[k] for k in keep if k in e}
            if "transport" in row:
                row["transport"] = _project_transport(row["transport"])
            row["msg"] = _scrub_text(e.get("msg") or "", 500)
            row["rules"] = sorted({str(i.get("label")) for i in (e.get("items") or [])
                                   if isinstance(i, dict) and i.get("label")})
            rows.append(row)
            if len(rows) >= error_limit:
                break
        out["recent_errors"] = rows
        out["recent_error_count"] = len(rows)
    except Exception as e:
        out["recent_errors"] = {"error": _safe_public_text(e, 240)}

    try:
        # 词榜必须过 `_diag_scrub_word_lists`：`today_stats()` 在 record_plaintext_words
        # 开启（默认）时词面是**明文**，而诊断包是要发给开发者看的（见该 helper 的说明）。
        out["stats_today"] = _diag_scrub_word_lists(today_stats())
    except Exception as e:
        out["stats_today"] = {"error": _safe_public_text(e, 240)}

    # 崩溃现场：最近 3 份，各留尾部 6KB。这是 mitmdump 静默退出唯一的归因线索
    try:
        dumps = sorted((DATA_ROOT / "crash-dumps").glob("crash-*.txt"))[-3:]
        out["crash_dumps"] = [
            {"name": f.name, "size": f.stat().st_size,
             "content": _scrub_text(f.read_text(encoding="utf-8", errors="replace"), 6000)}
            for f in dumps
        ]
    except Exception as e:
        out["crash_dumps"] = {"error": _safe_public_text(e, 240)}

    out["log_tail"] = [_scrub_text(x, 600) for x in list(log_buf)[-200:]]
    return out


@app.get("/api/selfcheck")
def api_selfcheck():
    """一键自检：返回「结论 + 证据 + 动作」，供设置页「系统状态」区块展示。

    ⚠️ 必须挂在 `/api/` 前缀下（走 api_guard 的三重校验）。绝不能扩 `/healthz`：
    那是唯一免 token、免 Host/Origin 校验的存活探针，把运行态挂上去等于绕过
    整个控制面防线（AGENTS.md 控制面红线 / C-1）。
    """
    try:
        import selfcheck
        ctx = _selfcheck_inputs()
        # 语言由前端传入：英文界面不该出现中文结论（引擎按 lang 走英文分支）
        lang = (request.args.get("lang") or "").strip()
        result = _scrub_selfcheck(selfcheck.run_selfcheck(ctx, lang=lang))
        return jsonify({"ok": True, "selfcheck": result,
                        "engine_metrics_stale": bool((ctx.get("engine") or {}).get("metrics_stale"))})
    except Exception as e:
        # 自检自己崩了也要给得出原因（它恰恰在半死不活时才被点）
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


@app.get("/api/engine/metrics")
def api_engine_metrics():
    """引擎运行指标（脱敏池/队列、审计耗时、NER 治理器）+ 端口实况。

    数据来自引擎进程写出的 `engine-runtime.json`（跨进程，见
    `transparent.write_runtime_metrics`）；过期会被如实标记，不假装是新数据。
    """
    try:
        eng = _project_engine_metrics(_read_engine_metrics())
        cfg = load_config()
        return jsonify({
            "ok": True,
            "engine": eng,
            "stale": bool(eng.get("stale")) if eng else True,
            "ports": _ports_snapshot(cfg),
            "proxy": {"running": bool(state.get("proxy_running")),
                      "fallback_mode": str(state.get("fallback_mode") or ""),
                      "restarts": state.get("restarts")},
        })
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


_VERIFICATION_LOCK = threading.RLock()
_VERIFICATION_EPOCH = secrets.token_hex(16)
_DIAGNOSTIC_PREVIEWS = {}
_DIAGNOSTIC_LOCK = threading.Lock()
_UI_HINTS_LOCK = threading.RLock()
_UI_HINT_VER_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9._-]+)?$")
_UI_HINT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_UI_HINT_MAX_FEATURES = 64


def _ui_hints_ver_key(ver: str) -> tuple:
    clean = str(ver or "").strip().lstrip("vV")
    core, _, pre = clean.partition("-")
    parts = []
    for seg in core.split(".")[:4]:
        try:
            parts.append(int(seg))
        except ValueError:
            parts.append(0)
    while len(parts) < 4:
        parts.append(0)
    if pre:
        pre_tokens = tuple(
            (0, int(seg)) if seg.isdigit() else (1, seg.lower())
            for seg in pre.split(".")
        )
        return (*parts, 0, pre_tokens)
    return (*parts, 1, ())


def _normalize_ui_hints(raw) -> dict:
    if not isinstance(raw, dict):
        raw = {}
    ver_raw = str(raw.get("whats_new_seen_version") or "").strip().lstrip("vV")[:32]
    ver = ver_raw if ver_raw and _UI_HINT_VER_RE.fullmatch(ver_raw) else ""
    feats = []
    seen = set()
    raw_feats = raw.get("whats_new_seen_features")
    if isinstance(raw_feats, list):
        for item in raw_feats:
            if not isinstance(item, str):
                continue
            cid = item.strip()
            if cid and _UI_HINT_ID_RE.fullmatch(cid) and cid not in seen:
                seen.add(cid)
                feats.append(cid)
    return {
        "whats_new_seen_version": ver,
        "whats_new_seen_features": feats[-_UI_HINT_MAX_FEATURES:],
        "onboarding_completed": bool(raw.get("onboarding_completed", False)),
    }


def _load_ui_hints() -> dict:
    with _UI_HINTS_LOCK:
        path = DATA_ROOT / "onboarding-hints.json"
        if not path.exists():
            return _normalize_ui_hints({})
        try:
            return _normalize_ui_hints(json.loads(path.read_text(encoding="utf-8")))
        except Exception:
            return _normalize_ui_hints({})


def _merge_ui_hints(current: dict, incoming: dict) -> dict:
    cur = _normalize_ui_hints(current)
    ver = cur["whats_new_seen_version"]
    inc_ver_raw = incoming.get("whats_new_seen_version")
    if isinstance(inc_ver_raw, str):
        cand = inc_ver_raw.strip().lstrip("vV")[:32]
        if cand and _UI_HINT_VER_RE.fullmatch(cand):
            if not ver or _ui_hints_ver_key(cand) >= _ui_hints_ver_key(ver):
                ver = cand
    feats = list(cur["whats_new_seen_features"])
    seen = set(feats)
    if isinstance(incoming.get("whats_new_seen_features"), list):
        for item in incoming["whats_new_seen_features"]:
            if isinstance(item, str):
                cid = item.strip()
                if cid and _UI_HINT_ID_RE.fullmatch(cid) and cid not in seen:
                    seen.add(cid)
                    feats.append(cid)
    onboarding_completed = cur["onboarding_completed"]
    if "onboarding_completed" in incoming and isinstance(incoming["onboarding_completed"], bool):
        onboarding_completed = incoming["onboarding_completed"]
    return {
        "whats_new_seen_version": ver,
        "whats_new_seen_features": feats[-_UI_HINT_MAX_FEATURES:],
        "onboarding_completed": onboarding_completed,
    }


def _save_ui_hints(hints: dict) -> bool:
    path = DATA_ROOT / "onboarding-hints.json"
    temporary = path.with_suffix(".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(hints, ensure_ascii=False).encode("utf-8")
        fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(temporary, 0o600)
        last_err = None
        for _ in range(20):
            try:
                os.replace(str(temporary), str(path))
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.05)
        if last_err is not None:
            raise last_err
        return True
    except Exception as e:
        try:
            temporary.unlink(missing_ok=True)
        except Exception:
            pass
        _emit_log(f"[panel] 持久化引导状态失败(退回内存态): {_safe_public_text(e, 160)}")
        return False


def _verification_fingerprint(cfg):
    # Restart/config changes invalidate evidence. Do not expose this digest or the
    # input: upstream configuration can contain credentials and private names.
    context = {'epoch': _VERIFICATION_EPOCH, 'upstreams': cfg.get('upstreams'),
               'subscription_proxy': cfg.get('subscription_proxy'),
               'ext_bridge_enabled': cfg.get('ext_bridge_enabled'),
               'capture_mode': cfg.get('capture_mode'), 'proxy_port': cfg.get('proxy_port'),
               'generation': state.get('generation'), 'started_at': state.get('started_at'),
               'running': state.get('proxy_running')}
    return hashlib.sha256(json.dumps(context, sort_keys=True).encode()).hexdigest()


def _verification_ext_window_active():
    """During an explicit weak-correlation window, retain even clean extension requests."""
    path = DATA_ROOT / 'onboarding-verification.json'
    if not path.exists():
        return False
    try:
        record = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        # Evidence collection must not block an otherwise valid extension request.
        _emit_log('[panel] verification state unavailable: ' + type(error).__name__)
        return False
    if not isinstance(record, dict):
        return False
    return (record.get('ingress') == 'ext' and record.get('mode') == 'window'
            and record.get('status') == 'pending' and record.get('expires_at', 0) > time.time())


def _save_verification(record):
    path = DATA_ROOT / 'onboarding-verification.json'
    temporary = path.with_suffix('.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        json.dump(record, stream)
    os.replace(temporary, path)


@app.route('/api/onboarding/verification', methods=['GET', 'POST'])
def api_onboarding_verification():
    with _VERIFICATION_LOCK:
        cfg = load_config()
        fingerprint = _verification_fingerprint(cfg)
        if request.method == 'POST':
            data = request.get_json(silent=True) or {}
            if not isinstance(data, dict):
                return jsonify(ok=False, error='invalid_verification_scope'), 400
            ingress, upstream = data.get('ingress', 'proxy'), data.get('upstream', '')
            valid_upstreams = (
                {u.get('name') for u in cfg.get('upstreams', [])}
                | _enabled_subscription_profile_ids(cfg)
            )
            if not isinstance(upstream, str) or (upstream and (ingress != 'proxy' or upstream not in valid_upstreams)):
                return jsonify(ok=False, error='invalid_verification_scope'), 400
            try:
                latest = fetch_events(limit=1)
                record, marker = onboarding.create(ingress, upstream, fingerprint,
                                                    latest[0]['seq'] if latest else 0,
                                                    data.get('mode', 'marker'))
            except ValueError:
                return jsonify(ok=False, error='invalid_verification_scope'), 400
            _save_verification(record)
            response = jsonify(ok=True, marker=marker, **onboarding.public(record))
        else:
            path = DATA_ROOT / 'onboarding-verification.json'
            if not path.exists():
                return jsonify(ok=True, status='idle')
            record = json.loads(path.read_text(encoding='utf-8'))
            expected = request.args.get('id')
            if expected and expected != record['id']:
                return jsonify(ok=False, error='verification_replaced'), 409
            rows = fetch_events(since=record['cursor'], limit=1000, ascending=True,
                                ingress=record['ingress'], event_type='MASK') if record['status'] == 'pending' else []
            record = onboarding.advance(record, rows, fingerprint, exhausted=len(rows) < 1000)
            _save_verification(record)
            response = jsonify(ok=True, **onboarding.public(record))
        response.headers['Cache-Control'] = 'no-store'
        return response


@app.route('/api/onboarding/hints', methods=['GET', 'POST'])
def api_onboarding_hints():
    """持久化桌面端 / WebUI / Docker 共用的新功能与首次引导已读状态。"""
    if request.method == 'GET':
        response = jsonify(ok=True, ui_hints=_load_ui_hints())
        response.headers['Cache-Control'] = 'no-store'
        return response
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(ok=False, error='invalid_ui_hints'), 400
    if 'whats_new_seen_version' in body and not isinstance(body['whats_new_seen_version'], str):
        return jsonify(ok=False, error='invalid_ui_hints'), 400
    if 'whats_new_seen_features' in body:
        feats = body['whats_new_seen_features']
        if not isinstance(feats, list) or any(not isinstance(x, str) for x in feats):
            return jsonify(ok=False, error='invalid_ui_hints'), 400
    if 'onboarding_completed' in body and not isinstance(body['onboarding_completed'], bool):
        return jsonify(ok=False, error='invalid_ui_hints'), 400
    with _UI_HINTS_LOCK:
        cur = _load_ui_hints()
        merged = _merge_ui_hints(cur, body)
        persisted = True if merged == cur else _save_ui_hints(merged)
    response = jsonify(ok=True, persisted=persisted, ui_hints=merged)
    response.headers['Cache-Control'] = 'no-store'
    return response


def _diagnostic_body(payload):
    # Final recursive boundary also covers names/paths/other metadata, not just
    # free-text logs. Correlation digests must not leave in a diagnostic bundle.
    return json.dumps(onboarding.scrub(payload, diagnostic=True), ensure_ascii=False, indent=2)


def _preview_body(preview_id):
    with _DIAGNOSTIC_LOCK:
        cached = _DIAGNOSTIC_PREVIEWS.get(preview_id)
        if cached and cached['expires_at'] > time.time():
            return cached['body']
        _DIAGNOSTIC_PREVIEWS.pop(preview_id, None)
    return None


@app.post('/api/diagnostics/preview')
def api_diagnostics_preview():
    body = _diagnostic_body(_diagnostics_payload())
    now = time.time()
    preview_id = secrets.token_hex(16)
    with _DIAGNOSTIC_LOCK:
        for key in list(_DIAGNOSTIC_PREVIEWS):
            if _DIAGNOSTIC_PREVIEWS[key]['expires_at'] <= now:
                del _DIAGNOSTIC_PREVIEWS[key]
        while len(_DIAGNOSTIC_PREVIEWS) >= 3:
            del _DIAGNOSTIC_PREVIEWS[next(iter(_DIAGNOSTIC_PREVIEWS))]
        _DIAGNOSTIC_PREVIEWS[preview_id] = {'body': body, 'expires_at': now + 600}
    response = jsonify(ok=True, id=preview_id, body=body, size=len(body.encode('utf-8')),
                       generated_at=now, expires_at=now + 600)
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.get("/api/diagnostics")
def api_diagnostics():
    """生成诊断包（JSON）。故意不做额度限制——报障的绝大多数是免费用户，
    把诊断能力关在付费墙后面等于自断故障来源。"""
    if 'preview_id' in request.args:
        body = _preview_body(request.args['preview_id'])
        if body is None:
            return jsonify(ok=False, error='diagnostic_preview_expired'), 410
        resp = make_response(body)
        resp.headers['Content-Type'] = 'application/json; charset=utf-8'
        resp.headers['Cache-Control'] = 'no-store'
        return resp
    try:
        payload = _diagnostics_payload()
    except Exception as e:
        # 整包失败也要给出点东西，否则用户连「生成失败」都没法报
        payload = {"schema": 1, "generated_at": int(time.time()), "masked": True,
                   "fatal": _safe_public_text(e, 240), "app": {"version": __version__}}
    body = _diagnostic_body(payload)
    resp = make_response(body)
    resp.headers["Content-Type"] = "application/json; charset=utf-8"
    return resp


@app.post("/api/diagnostics/save")
def api_diagnostics_save():
    """把诊断包写到数据目录，返回路径供前端展示 / 打开所在文件夹。

    由 panel 写盘而不是浏览器下载：Tauri webview 的下载行为不稳定，
    而写数据目录是 panel 本来就在做的事，不需要新增任何文件系统权限。
    只保留最近 5 份，避免用户反复点击堆一堆大文件。
    """
    try:
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            return jsonify(ok=False, error='invalid_request'), 400
        if 'preview_id' in data:
            if not isinstance(data['preview_id'], str):
                return jsonify(ok=False, error='invalid_request'), 400
            body = _preview_body(data['preview_id'])
            if body is None:
                return jsonify(ok=False, error='diagnostic_preview_expired'), 410
        else:
            body = _diagnostic_body(_diagnostics_payload())
        import datetime
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        path = DATA_ROOT / f"diagnostics-{ts}.json"
        path.write_bytes(body.encode('utf-8'))
        try:
            for old in sorted(DATA_ROOT.glob("diagnostics-*.json"))[:-5]:
                old.unlink(missing_ok=True)
        except Exception:
            pass
        return jsonify({"ok": True, "path": str(path), "size": path.stat().st_size})
    except Exception as e:
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500


# 注意：本辅助函数必须在**装饰器之前**定义。写在 `@app.get(...)` 与
# `def api_skill_bundle():` 之间时，装饰器会把辅助函数注册成路由（路由返回候选
# 列表而不是 zip），而真正的处理函数从未被调用——2026-10-04 抽函数时踩过。
def _skill_bundle_candidates():
    """Skill 包的候选目录（按优先级）。

    三种部署形态各占一条，**少哪一条，那条路径上的下载按钮就是 500**：
      · 打包态（PyInstaller）：spec 的 datas 把包放到 `_BUNDLE_ROOT/skill_bundle`；
      · 容器态：Dockerfile 把 `engine/` 拷成 `/app/*`，所以 `_BUNDLE_ROOT` 是 `/app`，
        包在 `/app/agent-bundle/maskit-placeholders`；
      · 源码态：仓库根的 `agent-bundle/maskit-placeholders`（`engine/` 的上一级）。

    ⚠️ 容器态那条**不能**用 `_BUNDLE_ROOT.parent` 代替：容器里 `__file__` 是 `/app/panel.py`，
    它的上一级是 `/` 而不是仓库根，2026-10-04 实测因此漏掉整条容器路径
    （`GET /api/skill/bundle` 在 Docker 部署里恒 500）。
    环境变量 `MASKIT_SKILL_BUNDLE` 优先，供非标部署显式指定。
    """
    candidates = []
    override = os.environ.get("MASKIT_SKILL_BUNDLE")
    if override:
        candidates.append(Path(override))
    candidates += [
        _BUNDLE_ROOT / "skill_bundle",                                       # 打包态
        _BUNDLE_ROOT / "agent-bundle" / skill_bundle.BUNDLE_DIRNAME,          # 容器态
        _BUNDLE_ROOT.parent / "agent-bundle" / skill_bundle.BUNDLE_DIRNAME,   # 源码态
    ]
    return candidates


@app.get("/api/skill/bundle")
def api_skill_bundle():
    """下载占位符 Skill 包（行为契约）zip。
    为什么不只放 Release：装到 Program Files / /Applications 的用户拿不到仓库文件，
    也不一定会去翻 Release。包内容与 Release 资产**同源**——同一份
    `engine/skill_bundle.py` 打同一份 `agent-bundle/maskit-placeholders`，不存在
    第二条打包路径（写两份 = 下载到的包与 Release 上的包会漂移）。

    必须挂在 `/api/` 前缀下：`api_guard` 只守这个前缀，挂到根空间等于把"谁能
    下载"交给任何人（`AGENTS.md` §3.7 的命名空间红线）。

    打包在内存里完成、不落盘：安装目录在 Windows 上可能是只读的，而写临时文件
    还要自己管并发与清理。
    """
    try:
        root = skill_bundle.find_bundle(*_skill_bundle_candidates())
        data = skill_bundle.build_zip_bytes(root)
    except Exception as e:
        # 包缺失或打包失败不能静默：面板上表现为"下载按钮点了没反应"最难排。
        return jsonify({"ok": False, "error": _safe_public_text(e, 240)}), 500
    resp = make_response(data)
    resp.headers["Content-Type"] = "application/zip"
    resp.headers["Content-Disposition"] = (
        'attachment; filename="Maskit_%s_skill.zip"' % __version__)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def start_panel_server(open_browser_on_start=True):
    """启动 Flask 面板服务。供 `panel.py` 直接运行或桌面壳 sidecar 复用。
    在主线程调用时会注册信号处理和 console 关闭钩子；在子线程（pywebview 模式）跳过。
    """
    if ENV_BACKUP_PATH.exists():
        restore_client_env()
    _migrate_data_files()
    # 启动时确保数据库就绪：自动建表/迁移，并在库文件损坏时自动隔离并重建自愈
    _ensure_db()
    load_config()  # 预热配置并同步运行时全局状态
    _start_ner_rpc_server()  # 幂等启动回环共享 NER 推理服务（代理子进程共用单份模型）
    # 重启后恢复归档清扫，即使用户此后没有打开文件工作台。
    if (DATA_ROOT / "file-exports").is_dir():
        threading.Thread(target=_file_manager, daemon=True).start()
    # 重启即关闭限时排障（§D1：trace 是临时状态，不能跨重启）。必须在
    # load_config 之后：本调用不依赖内存模式，但顺序上放在配置就绪后更直观。
    _es_stop_log_trace()
    prune_event_log()
    preload_events()
    # 保留策略后台驱动（§D3.4）：不再只依赖「用户打开日志页」触发。
    _log_prune_timer = threading.Timer(1800, _log_prune_loop)
    _log_prune_timer.daemon = True
    _log_prune_timer.start()
    # 价格目录后台自动同步（启动时 + 每 7 天过期刷新；失败静默，不阻塞启动）
    _maybe_auto_sync_prices()
    # 定期复查：桌面壳常驻数周不重启，只在启动时判断一次的话，开了
    # price_sync_enabled 的用户在进程生命周期内价格也永不刷新（审计 P2）。
    # 每 6 小时复查一次（_maybe_auto_sync_prices 内部自判是否超过同步间隔）。
    _price_sync_timer = threading.Timer(6 * 3600, _price_sync_loop)
    _price_sync_timer.daemon = True
    _price_sync_timer.start()
    # 把本次 token 写文件，供壳层/外部脚本读取。
    # 显式 0600：默认 umask 022 会落成 0644，同机其他本地用户即可读到面板令牌
    # —— 拿到它等于拿到代理开关与配置读写权限。Windows 上 mode 只影响只读位，
    # 该目录另有 ACL 收紧（仅当前用户 + SYSTEM + Administrators），两者互补。
    #
    # 为什么必须**原子替换**（2026-11-03，真机 44 次 `invalid_token` 归因）：
    # 原实现是 `O_TRUNC` 原地覆盖——truncate 与 write 之间存在一个「文件存在且为空」
    # 的窗口。壳层（`src-tauri/src/lib.rs` 的 `read_token`）就读这个文件，落在窗口
    # 里会拿到空串，前端于是带着「空 token」请求面板，全是 403 invalid_token。
    # 前端虽有重读重试兜底（`frontend/src/lib/shield-fetch.ts`），但那是**补偿**，
    # 不是消除：每次引擎启动都白扔一批 403 进日志，且把「竞态」变成长期债。
    # 改成「写临时文件 + os.replace」后，读端只会看到「旧 token 或新 token」，
    # 不存在空/半截的中间态（Windows 上 os.replace 走 MoveFileEx replace-existing）。
    token_path = ROOT / "proxy_token"
    tmp_path = ROOT / "proxy_token.tmp"
    try:
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, API_TOKEN.encode("utf-8"))
            os.fsync(fd)  # 先落盘再改名，否则崩溃时可能换上去一个空文件
        finally:
            os.close(fd)
        # 已存在的旧文件不会被 O_CREAT 的 mode 改写，必须显式再收紧一次
        os.chmod(tmp_path, 0o600)
        # Windows 上 `os.replace` 可能报 PermissionError（WinError 5）：读端
        # （壳层 `read_token`、用户的脚本、备份工具）此刻恰好以不共享删除的方式
        # 持有目标文件。**必须重试**，因为失败后果不是「这一次没写成」而是
        # 「token 文件停在旧值，前端此后永久 403」—— 本函数在启动路径上只跑一次，
        # 没有后续补偿。句柄窗口是毫秒级，短退避足矣。
        _last_replace_err = None
        for _ in range(20):
            try:
                os.replace(str(tmp_path), str(token_path))
                _last_replace_err = None
                break
            except PermissionError as _exc:
                _last_replace_err = _exc
                time.sleep(0.05)
        if _last_replace_err is not None:
            raise _last_replace_err
    except Exception as e:
        try:
            os.unlink(str(tmp_path))
        except Exception:
            pass  # 残留临时文件无害，下次写入会覆盖；不能因清理失败掩盖真错误
        # 双写：_emit_log 只进内存，而壳层的就绪条件是「/healthz 通 + token 文件存在」
        # （src-tauri/src/lib.rs 的 readiness_loop），写失败会让面板明明健康却永远判
        # 「未就绪」（前端一直转圈、API 全 401）。必须进 engine-stdout.log，否则无现场。
        _msg = f"[panel] 写 token 文件失败(壳层取不到 token): {e}"
        _emit_log(_msg)
        try:
            print(_msg, file=sys.stderr, flush=True)
        except Exception:
            pass
    atexit.register(shutdown)
    # signal/console handler 只能在主线程注册；pywebview 模式下本函数在子线程运行
    is_main = threading.current_thread() is threading.main_thread()
    if is_main:
        signal.signal(signal.SIGINT, _handle_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_signal)
        install_console_close_handler()
    if open_browser_on_start:
        threading.Thread(target=open_browser, daemon=True).start()
    # 首行带版本号：面板连不上时 UI 拿不到版本（版本徽标取自 /api/status），
    # 而“报障时先确认对方是哪个版本”只能靠这行日志。
    print(f"[panel] Data Maskit v{__version__}  http://{PANEL_HOST}:{PANEL_PORT}")
    if REMOTE_MODE:
        # 远程模式下用户只能从这里拿到 token（随机时打印明文；固定时只提示来源）
        if _env_token:
            print("[panel] remote mode: token from MASKIT_PANEL_TOKEN; open http://<host>:%d (enter token in WebUI, or quick access: .../#token=<MASKIT_PANEL_TOKEN>)" % PANEL_PORT)
        elif _LAN_ACCESS:
            # 桌面端自己打开的「局域网访问」：token 就在本机数据目录的 proxy_token（0600），
            # 没必要再往 engine-stdout.log 写一份明文——那个文件会被用户随手贴进 issue
            # 或诊断包（issue 模板就在让人贴日志）。容器/无头部署用 MASKIT_PANEL_HOST
            # 触发远程模式（_LAN_ACCESS 为假），走下面的明文分支，保持原有排障路径。
            print(f"[panel] lan access: shared token is in {ROOT / 'proxy_token'}; "
                  f"other devices open http://<this-host>:{PANEL_PORT}/#token=<token>")
        else:
            print(f"[panel] remote mode: MASKIT_PANEL_TOKEN not set, generated token = {API_TOKEN}")
            print(f"[panel] open http://<host>:{PANEL_PORT} (enter token in WebUI, or quick access: .../#token={API_TOKEN})")
    print("[proxy] stopped; click Start in the panel when needed")
    # 关掉 werkzeug 的逐请求访问日志：面板每 2.5s 轮询 /api/status，桌面端常驻一天
    # 就是几万行，而它被 shell 以 append 方式写进 engine-stdout.log，把真正的启动
    # 失败/崩溃线索彻底埋掉（这也是那个文件能涨到几百 MB 的主因）。
    # 需要时用 MASKIT_ACCESS_LOG=1 打开；被拒绝的请求另有 api_guard 的结构化日志。
    if os.environ.get("MASKIT_ACCESS_LOG", "").strip() not in ("1", "true", "yes"):
        logging.getLogger("werkzeug").setLevel(logging.WARNING)
    try:
        app.run(host=PANEL_HOST, port=PANEL_PORT, debug=False, use_reloader=False)
    finally:
        shutdown()


if __name__ == "__main__":
    # 源码态直接运行（开发/调试 UI 用）：**不自启代理、不挂 fallback 兜底**。
    # 完整引擎行为在 engine/engine_entry.py（Tauri sidecar 入口）——那边才跑
    # _autostart + _start_fallback。所以用本入口时看到上游 187xx 端口无人监听
    # 是预期现象，不要把「客户端连不上」当成脱敏链路的缺陷。
    import argparse as _ap
    _p = _ap.ArgumentParser(description="Data Maskit 引擎面板")
    _p.add_argument("--no-browser", action="store_true", help="不自动打开浏览器（测试/后台用）")
    _a = _p.parse_args()
    # 更名后的一次性清理：删掉指向已卸载旧 exe 的自启项（开机弹「找不到文件」）
    _purge_stale_legacy_autostart()
    start_panel_server(open_browser_on_start=not _a.no_browser)
