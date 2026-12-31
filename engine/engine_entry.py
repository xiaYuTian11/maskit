"""Data Maskit 引擎 sidecar 入口（Tauri 版）。

PyInstaller 入口不能带参数，本文件包装 panel 启动逻辑：ACL 收紧 → NER 预检/预热
→ 代理自启/fallback 兜底（后台线程）→ Flask 主线程阻塞，仅去掉窗口/托盘（由
Tauri 壳承担）。

⚠️ `panel.py` 里**没有** `run_panel()` 这个函数（旧版拆分后已删除），不要再按
这个名字去找「完整启动流程」——本文件就是完整流程，纯面板入口见 panel.py 的
`if __name__ == "__main__"` 分支（那个分支不自启代理）。

⚠️ 不能只调 start_panel_server()：代理自启与 fallback 兜底逻辑不属于它（v1.5.65
实测确认）——漏掉会导致「面板起了但上游端口无人监听，客户端连接被拒」。

退出路径：Rust 壳三段式（HTTP /api/proxy/stop 优雅停 → 超时 taskkill /T /F），
本进程主线程跑 Flask 时已注册 SIGINT/SIGTERM + console handler（shutdown 收尾）。
"""
# Data Maskit — 本地 LLM 敏感信息脱敏代理
# Copyright (C) 2026 TMW
#
# 本程序是自由软件：你可以依据自由软件基金会发布的 GNU Affero 通用公共许可证
# （版本 3）条款重新分发和/或修改它。
# 本程序基于「希望有用」的目的分发，但不附带任何担保；亦无对适销性或特定用途
# 适用性的默示担保。详见 GNU Affero 通用公共许可证。
# 你应已随本程序收到一份 GNU AGPL 副本；若无，见 <https://www.gnu.org/licenses/>。
import os
import sys
import threading
import time


def _run_ocr_probe_subcommand() -> None:
    """OCR 可用性/自检的隔离子进程入口（必须在 import panel 与流保护之前执行）。

    为什么不走 `python -c`：PyInstaller 打包态的 sys.executable 是 MaskitEngine.exe，
    引导器不解析 `-c`（会忽略该参数并启动整个面板主进程，抢端口并重复自启代理）。
    子进程探完用 `os._exit(0)` 立即退出，让 OS 立刻回收 OpenCV 与 OCR 模型的全部内存页，
    绝不把模型会话留在面板进程里。当前打包为 onedir，无 onefile 临时目录清理负担。
    """
    import json as _json
    mode = sys.argv[2] if len(sys.argv) > 2 else "available"
    site_dir = sys.argv[3] if len(sys.argv) > 3 else ""
    payload = {"ok": False, "why": "probe_failed"}
    try:
        if mode not in ("available", "selftest"):
            raise ValueError("bad probe mode")
        if site_dir and site_dir not in sys.path:
            sys.path.insert(0, site_dir)
        if mode == "selftest":
            import ocr_runtime
            ok_s, why_s = ocr_runtime._selftest_local()
            payload = {"ok": bool(ok_s), "why": str(why_s or "")}
        else:
            import ocr_engine
            ok_a, why_a = ocr_engine.available()
            payload = {"ok": bool(ok_a), "why": str(why_a or "")}
    except Exception as e:
        payload = {"ok": False, "why": type(e).__name__ + ": " + str(e)[:120]}
    try:
        os.write(1, (_json.dumps(payload, ensure_ascii=True) + "\n").encode("utf-8"))
    except Exception:
        pass
    os._exit(0)


if len(sys.argv) > 1 and sys.argv[1] == "--ocr-probe":
    _run_ocr_probe_subcommand()

# OpenBLAS 默认按核数预分配每线程内存池（实测单进程虚增约 480MB Private Bytes 提交内存），
# 而本地语义识别与 OCR 推理均由 onnxruntime 自带 MLAS 执行（不走 OpenBLAS），限制为 1
# 既省内存又避免线程争抢。必须在任何可能懒加载 numpy 的模块导入前生效。
if os.environ.get("MASKIT_OPENBLAS_THREADS"):
    os.environ["OPENBLAS_NUM_THREADS"] = os.environ["MASKIT_OPENBLAS_THREADS"]
else:
    os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

# PyInstaller 在 Windows GUI 模式（console=False / windowed）下，若无依附控制台，
# sys.stdin / sys.stdout / sys.stderr 会被操作系统与运行时置为 None。
# mitmproxy 的 TermLogHandler 会读取 sys.stdout 并无判空直接调用
# vt_codes.ensure_supported(file) -> file.isatty()，当为 None 时必抛
# AttributeError: 'NoneType' object has no attribute 'isatty'，
# 导致点击启动代理时直接弹窗崩溃挂起（Windows MessageBox 阻塞）。
# 此处在导入任何三方库前，确保标准流始终非空且具备完整 TextIO 行为（isatty() -> False）。
for _stream_name, _stream_mode in (("stdin", "r"), ("stdout", "w"), ("stderr", "w")):
    _stream = getattr(sys, _stream_name, None)
    if _stream is None or not hasattr(_stream, "isatty"):
        try:
            setattr(sys, _stream_name, open(os.devnull, _stream_mode, encoding="utf-8"))
        except Exception:
            pass

import threading

import panel


def _run_as_mitmdump() -> int:
    """把本 exe 当 mitmdump 用（打包态唯一可行的代理运行方式）。

    为什么必须有这个分支：panel 原来直接 spawn 裸命令 `mitmdump`，靠系统 PATH 解析。
    开发机装了 mitmproxy 所以一直正常，但**安装包里不含 mitmdump.exe**——
    干净的 Windows 上那条命令根本解析不到，代理永远起不来，客户端只能落到
    503 占位兜底（SHIELD-NO-MITMDUMP-001，2026-08-15 外部审计发现，实测确认）。

    mitmproxy 这个库本身已经打进 bundle，缺的只是命令行入口，所以让引擎自己
    以子进程形式跑 mitmproxy.tools.main.mitmdump 即可，不需要额外分发解释器。
    """
    from mitmproxy.tools.main import mitmdump
    return mitmdump(sys.argv[2:]) or 0


def _autostart() -> None:
    """按配置自启代理；未开自启也要挂 fallback 兜底（端口有人监听）。"""
    try:
        if panel.load_config().get("auto_start_proxy"):
            ok, err = panel.start_proxy()
            if not ok:
                panel._emit_log(f"[panel] 代理自启失败: {err}")
                panel._start_fallback("代理自启失败")
        else:
            panel._start_fallback("未开启代理自启")
    except Exception as e:  # noqa: BLE001 —— 自启失败绝不能让引擎进程退出
        panel._emit_log(f"[panel] 代理自启异常: {e}")
        # 异常同样要挂兜底：对比上面的失败分支，这里漏掉的话所有 upstream
        # 端口无人监听，客户端连接被拒且引擎不会自愈（审计 P2）。
        try:
            panel._start_fallback("代理自启异常")
        except Exception:  # noqa: BLE001 —— 兜底失败也不让线程带栈退出
            pass


def _warn_if_ner_unavailable() -> None:
    """启动时检查「语义识别已开启但模型不可用」，命中就打印醒目告警。

    只告警、不阻断：脱敏主链路的规则扫描不依赖 NER，缺模型只是能力降级，
    把它当成致命错误让引擎起不来反而是更大的事故（AGENTS.md：可用性优先的兜底姿态）。
    """
    try:
        import ner_engine
        cfg = panel.load_config()
        if not cfg.get("ner_enabled"):
            return
        # 先把配置里的后端应用进来：启动预检必须按**实际要用的后端**判，
        # 否则选了 AstrLink 却按内置模型报「模型缺失」（或反过来静默不报）。
        try:
            ner_engine.set_backend(str(cfg.get("ner_backend") or "builtin"))
        except Exception:
            pass
        if ner_engine.is_ner_available():
            return
        st = ner_engine.status()
        backend = st.get("backend") or "builtin"
        files = " / ".join(ner_engine.NER_BACKENDS.get(backend, {}).get("files", ()))
        panel._emit_log(
            "[engine] ⚠️ 语义识别（NER）已开启，但模型文件缺失 —— 实体识别不会生效。"
            f"当前后端：{backend}，期望路径：{st.get('model_dir')}（需要 {files}）。"
            "内置后端请在设置页点击「下载/更新模型」（约 77MB，按需下载），"
            f"或手动把模型三件套放到 {st.get('model_dir')}；也可在设置页关闭语义识别。")
    except Exception:  # noqa: BLE001
        pass          # 预检失败绝不阻断启动


def main() -> None:
    # -1. mitmdump 子进程模式：必须在任何 panel 初始化之前判断并接管，
    #     否则会在代理子进程里又起一个 Flask 面板、抢同一个端口。
    if len(sys.argv) > 1 and sys.argv[1] == "--mitmdump":
        sys.exit(_run_as_mitmdump())

    # 0. 数据目录 ACL 收紧（对齐 run_panel 步骤 0；幂等，失败不阻断）
    try:
        panel._harden_data_dir_acl()
    except Exception:  # noqa: BLE001
        pass

    # 0.5 更名后的一次性清理：删掉指向已卸载旧 exe 的自启项（开机弹「找不到文件」）。
    # panel.py 的 __main__ 分支在打包态不会执行，这里是引擎唯一入口，必须补上。
    try:
        panel._purge_stale_legacy_autostart()
    except Exception:  # noqa: BLE001
        pass

    # 0.7 语义识别可用性预检（C-3）：模型缺失时**显式告警**（纯文件检查，不加载模型）。
    _warn_if_ner_unavailable()

    # 0.8 面板主进程不在启动时预热 NER（模型会话约 160MB，流量脱敏由 mitmdump 子进程执行）。
    # 代理进程的预热在 transparent.load() 的后台线程中执行；面板内文件工作台/试验台
    # 若用到 NER 则由 extract_entities 按需懒加载，功能完整保留且平时零模型内存占用。

    # 1.2 先启动回环共享 NER RPC 服务，确保随后 _autostart 拉起的主代理与订阅代理
    #     均继承 MASKIT_NER_RPC_URL/TOKEN，整机最多只加载一份 NER 模型。
    try:
        panel._start_ner_rpc_server()
    except Exception:  # noqa: BLE001
        pass

    # 1.5 代理自启/fallback：Flask 主线程阻塞期间由后台线程触发
    threading.Thread(target=_autostart, daemon=True).start()

    # 1. Flask 主线程阻塞运行（注册信号/console handler → Rust 杀进程时能走 shutdown）
    panel.start_panel_server(open_browser_on_start=False)


if __name__ == "__main__":
    main()
