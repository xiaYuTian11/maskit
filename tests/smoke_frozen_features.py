"""冻结包端到端功能冒烟：真实启动 PyInstaller 打包的引擎控制面板并验证文件脱敏工作台。

为什么需要这个脚本：
- `unittest` 跑的是源码态，裁剪掉 PyInstaller spec 里的包（如 lxml、pkg_resources、
  mitmproxy web/console 链）后源码单测照样全绿，但冻结包运行时才可能暴露缺模块/缺字体解析依赖。
- 本脚本只使用 Python 标准库（PDF 样本生成使用打包环境必装的 pypdf），在临时目录和
  随机空闲端口启动无参 MaskitEngine（stop_mode=block、auto_start_proxy=False，
  因此不监听任何代理端口、不拉起 mitmdump、不与已安装客户端冲突），从外部用 HTTP 调：
  1. SPA 静态页与 /api/status；
  2. txt / docx / pptx / xlsx / pdf 五种载体的 上传 -> 扫描 -> 替换 -> 下载 全链路，
     验证导出文件里不再含测试敏感词。

用法：
    python tests/smoke_frozen_features.py --engine dist_engine/MaskitEngine/MaskitEngine.exe
"""
from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

WORD_ASCII = "SmokeSecret" + "Alpha99"
WORD_CJK = "机密代号" + "Beta77"
# 明显假号码，分片拼接避免任何字面量扫描误判
FAKE_PHONE = "1" + "3" + "8" + "0" * 8


def _free_port() -> int:
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
        if port not in (5801, 5802, 5803) and port > 1024:
            return port
    raise RuntimeError("no free loopback port available")


def _make_ooxml(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _docx_bytes() -> bytes:
    return _make_ooxml({
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            '</Types>'
        ),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/></Relationships>'
        ),
        "word/document.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            f'<w:body><w:p><w:r><w:t>合同编号 {WORD_ASCII} 联系人 {FAKE_PHONE} {WORD_CJK}</w:t></w:r></w:p></w:body></w:document>'
        ),
    })


def _pptx_bytes() -> bytes:
    return _make_ooxml({
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/ppt/slides/slide1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
            '</Types>'
        ),
        "ppt/slides/slide1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            f'<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>汇报 {WORD_ASCII} {FAKE_PHONE}</a:t></a:r></a:p>'
            '</p:txBody></p:sp></p:spTree></p:cSld></p:sld>'
        ),
    })


def _xlsx_bytes() -> bytes:
    return _make_ooxml({
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/sharedStrings.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
            '</Types>'
        ),
        "xl/sharedStrings.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">'
            f'<si><t>客户专线 {FAKE_PHONE}</t></si><si><t>{WORD_ASCII}</t></si>'
            '</sst>'
        ),
    })


def _pdf_bytes() -> bytes:
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    writer = PdfWriter()
    page = writer.add_blank_page(width=595, height=842)
    font = DictionaryObject({
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject("/Helvetica"),
    })
    font_ref = writer._add_object(font)
    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref}),
    })
    content = DecodedStreamObject()
    content.set_data(f"BT /F1 14 Tf 40 780 Td (Secret {WORD_ASCII} Tel {FAKE_PHONE}) Tj ET".encode("ascii"))
    page[NameObject("/Contents")] = writer._add_object(content)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _multipart(field_name: str, filename: str, payload: bytes) -> tuple[bytes, str]:
    boundary = "----MaskitFrozenSmokeBoundary42"
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8")
    tail = f"\r\n--{boundary}--\r\n".encode("utf-8")
    return head + payload + tail, f"multipart/form-data; boundary={boundary}"


def _request(port: int, method: str, path: str, *, token: str | None = None,
             body: bytes | None = None, content_type: str | None = None,
             timeout: float = 60.0) -> tuple[int, bytes]:
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method, data=body)
    if token:
        req.add_header("X-Shield-Token", token)
    if content_type:
        req.add_header("Content-Type", content_type)
    if body is not None:
        req.add_header("Content-Length", str(len(body)))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as exc:
        data = exc.read()
        raise AssertionError(f"HTTP {method} {path} failed: {exc.code} {data[:600]!r}") from exc


def _json(port: int, method: str, path: str, token: str, payload: dict | None = None) -> dict:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    ct = "application/json" if body is not None else None
    status, raw = _request(port, method, path, token=token, body=body, content_type=ct)
    assert status == 200 or status in (201, 202), f"unexpected status {status} for {path}: {raw[:300]!r}"
    return json.loads(raw.decode("utf-8"))


def _wait_job(port: int, token: str, job_id: str, target: set[str], timeout_s: float = 60.0) -> dict:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        job = _json(port, "GET", f"/api/files/jobs/{job_id}", token)["job"]
        last = job
        status = job.get("status")
        if status in target:
            return job
        if status == "failed":
            raise AssertionError(f"file job {job_id} failed: {job.get('error')} {job.get('warnings')}")
        time.sleep(0.2)
    raise AssertionError(f"timeout waiting {target} for job {job_id}; last={last}")


def _assert_clean_output(filename: str, raw: bytes) -> None:
    assert raw, f"{filename}: downloaded output is empty"
    assert WORD_ASCII.encode() not in raw and FAKE_PHONE.encode() not in raw, (
        f"{filename}: plaintext ASCII secret/phone still present in downloaded bytes")
    if filename.endswith((".docx", ".pptx", ".xlsx")):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            text = "\n".join(zf.read(n).decode("utf-8", errors="ignore") for n in zf.namelist() if n.endswith(".xml"))
        assert WORD_ASCII not in text and FAKE_PHONE not in text and WORD_CJK not in text, (
            f"{filename}: plaintext still present inside OOXML parts")
        assert "***" in text, f"{filename}: expected replacement marker missing inside OOXML"
    elif filename.endswith(".txt"):
        text = raw.decode("utf-8", errors="ignore")
        assert WORD_CJK not in text and "***" in text, f"txt replacement failed: {text[:200]!r}"
    elif filename.endswith(".pdf"):
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(raw))
        assert len(reader.pages) >= 1, "pdf output lost pages"
        extracted = " ".join(page.extract_text() or "" for page in reader.pages)
        assert WORD_ASCII not in extracted and FAKE_PHONE not in extracted, (
            f"pdf text layer still leaks secret: {extracted[:200]!r}")


def run(engine: Path) -> None:
    engine = engine.resolve()
    if not engine.is_file():
        raise SystemExit(f"engine executable not found: {engine}")

    with tempfile.TemporaryDirectory(prefix="maskit-frozen-feat-", ignore_cleanup_errors=True) as temp:
        data = Path(temp)
        for sub in ("home", "xdg-data", "xdg-config", "xdg-cache"):
            (data / sub).mkdir(parents=True, exist_ok=True)
        panel_port = _free_port()
        config = {
            "capture_mode": "reverse",
            "http2": False,
            "auto_start_proxy": False,
            "stop_mode": "block",
            "subscription_enabled": False,
            "upstreams": [],
            "ner_enabled": False,
            "filter_enabled": True,
            "fail_closed": True,
            "files_enabled": True,
            "sensitive": {"CUSTOM": [WORD_ASCII, WORD_CJK]},
            "audit": {"enabled": False},
            "debug": False,
        }
        (data / "config.json").write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")

        env = {k: v for k, v in os.environ.items()
               if not k.upper().endswith("_PROXY") and not k.startswith(("LLM_SHIELD_", "MASKIT_"))}
        home_dir = str(data / "home")
        env.update(
            LLM_SHIELD_DATA_DIR=str(data),
            LLM_SHIELD_PANEL_PORT=str(panel_port),
            PYTHONIOENCODING="utf-8",
            HOME=home_dir,
            USERPROFILE=home_dir,
            XDG_DATA_HOME=str(data / "xdg-data"),
            XDG_CONFIG_HOME=str(data / "xdg-config"),
            XDG_CACHE_HOME=str(data / "xdg-cache"),
        )
        log_path = data / "panel-frozen.log"
        proc = None
        try:
            with log_path.open("wb") as log_f:
                proc = subprocess.Popen([str(engine)], cwd=str(data), env=env,
                                        stdout=log_f, stderr=subprocess.STDOUT)
                token_file = data / "proxy_token"
                deadline = time.monotonic() + 60
                token = ""
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        raise RuntimeError(f"frozen engine exited early ({proc.returncode}):\n"
                                           + log_path.read_text(encoding="utf-8", errors="replace")[-4000:])
                    try:
                        if token_file.is_file():
                            token = token_file.read_text(encoding="utf-8").strip()
                        if token:
                            status, _ = _request(port=panel_port, method="GET", path="/api/status", token=token, timeout=3)
                            if status == 200:
                                break
                    except Exception:
                        pass
                    time.sleep(0.25)
                else:
                    raise RuntimeError("frozen panel did not become ready in 60s:\n"
                                       + log_path.read_text(encoding="utf-8", errors="replace")[-4000:])

                print("PASS: frozen Flask panel started on isolated random port", flush=True)

                status_code, html = _request(panel_port, "GET", "/", token=None)
                assert status_code == 200 and b"<html" in html.lower(), f"SPA root failed: {status_code}"
                print("PASS: embedded web_dist SPA served (200 HTML)", flush=True)

                st = _json(panel_port, "GET", "/api/status", token)
                assert st.get("fail_closed") is True and st.get("proxy_running") is False
                caps = _json(panel_port, "GET", "/api/files/capabilities", token)
                assert caps.get("ok") is True and "docx" in caps.get("extensions", [])
                print("PASS: /api/status and /api/files/capabilities healthy", flush=True)

                samples = [
                    ("note.txt", (f"联系人 {FAKE_PHONE}，代号 {WORD_ASCII} 与 {WORD_CJK}\n").encode("utf-8")),
                    ("sample.docx", _docx_bytes()),
                    ("sample.pptx", _pptx_bytes()),
                    ("sample.xlsx", _xlsx_bytes()),
                    ("sample.pdf", _pdf_bytes()),
                ]
                for filename, payload in samples:
                    body, ctype = _multipart("file", filename, payload)
                    created = json.loads(_request(panel_port, "POST", "/api/files/jobs", token=token,
                                                  body=body, content_type=ctype)[1].decode("utf-8"))
                    assert created.get("ok") is True, f"{filename}: create job failed: {created}"
                    job_id = created["job"]["id"]
                    try:
                        scan = _json(panel_port, "POST", f"/api/files/jobs/{job_id}/scan", token, {"mode": "manual"})
                        assert scan.get("ok") is True, f"{filename}: scan rejected: {scan}"
                        _wait_job(panel_port, token, job_id, {"awaiting_review", "done"})
                        hits = _json(panel_port, "GET", f"/api/files/jobs/{job_id}/hits", token).get("hits", [])
                        editable = [h for h in hits if h.get("editable")]
                        assert editable, f"{filename}: expected sensitive hits, got {len(hits)} hits"
                        edits = [{"hit_id": h["hit_id"], "action": "replace", "text": "***"} for h in editable]
                        applied = _json(panel_port, "POST", f"/api/files/jobs/{job_id}/apply", token,
                                        {"edits": edits, "redactions": [], "options": {}})
                        assert applied.get("ok") is True, f"{filename}: apply rejected: {applied}"
                        _wait_job(panel_port, token, job_id, {"done"})
                        nonce = _json(panel_port, "POST", f"/api/files/jobs/{job_id}/nonce", token)
                        url = nonce["url"]
                        assert url.startswith(f"/api/files/jobs/{job_id}/download"), f"unexpected nonce url: {url}"
                        _, raw_out = _request(panel_port, "GET", url, token=None)
                        _assert_clean_output(filename, raw_out)
                        print(f"PASS: {filename} upload/scan/replace/download verified ({len(editable)} hits)", flush=True)
                    finally:
                        try:
                            _request(panel_port, "DELETE", f"/api/files/jobs/{job_id}", token=token, timeout=10)
                        except Exception:
                            pass
        finally:
            if proc is not None and proc.poll() is None:
                if sys.platform == "win32":
                    # 只结束本测试刚创建的进程树，绝不按进程名批量结束（避免碰用户安装实例）。
                    subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                                   capture_output=True, timeout=15)
                else:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
            shutil.rmtree(data / "home" / ".mitmproxy", ignore_errors=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True, help="Path to frozen MaskitEngine executable")
    args = parser.parse_args()
    run(args.engine)
    print("FROZEN FEATURES SMOKE OK", flush=True)
