"""Release build safety using fake tools and disposable input directories."""
import ast
import json
import os
import pathlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class SlimBundleTests(unittest.TestCase):
    """0.25 起桌面安装包瘦身：NER 模型与 OCR 重依赖（cv2/rapidocr）都不随包分发。"""

    @staticmethod
    def _spec_source():
        return (ROOT / "engine/maskit-engine.spec").read_text(encoding="utf-8")

    def test_spec_does_not_bundle_ner_model_or_ocr_deps(self):
        src = self._spec_source()
        tree = ast.parse(src)
        self.assertNotIn("_model_resources", src,
                         "spec 不应再把 NER 模型打进主包（改为按需下载到数据目录）")
        string_constants = [n.value for n in ast.walk(tree)
                            if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        self.assertNotIn("models/ner_mini_zh", string_constants,
                         "spec 不应包含 NER 模型资源条目")
        keyword_lists = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg in ("excludes", "datas", "hiddenimports"):
                try:
                    vals = ast.literal_eval(node.value)
                except Exception:
                    continue
                if isinstance(vals, (list, tuple)):
                    keyword_lists.setdefault(node.arg, set()).update(
                        str(v) for v in vals)
        excludes = keyword_lists.get("excludes", set())
        self.assertIn("cv2", excludes, "spec excludes 必须排除 cv2（OCR 按需组件依赖）")
        self.assertIn("rapidocr_onnxruntime", excludes,
                      "spec excludes 必须排除 rapidocr_onnxruntime")
        self.assertTrue(all("ner_mini_zh" not in d for d in keyword_lists.get("datas", set())),
                        "datas 不应再携带 NER 模型")


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "Linux build wrapper requires bash")
class LinuxBuildSafetyTests(unittest.TestCase):
    FIXTURES = ["engine/config.json", "engine/proxy_token", "engine/shield-events.sqlite3",
                "engine/debug-test.log", "src-tauri/resources/engine/installed-marker"]
    PACKAGE_ENTRIES = ("resources/engine/MaskitEngine",
                       "resources/engine/_internal/transparent.py",
                       "resources/engine/_internal/inspection.py",
                       "resources/engine/_internal/protocol_contracts.py",
                       "resources/engine/_internal/onboarding.py",
                       "resources/engine/_internal/skill_bundle/SKILL.md")

    def run_build(self, package_listing):
        """Run build.sh --release-only against a fake toolchain; return (result, root)."""
        temp = tempfile.mkdtemp(prefix="maskit-build-test-")
        self.addCleanup(shutil.rmtree, temp, True)
        root = Path(temp)
        shutil.copy2(ROOT / "build.sh", root / "build.sh")
        (root / "engine/models/ner_mini_zh").mkdir(parents=True)
        for name in ("frontend", "src-tauri/resources/engine", "tmpdir", "stage", "bin"):
            (root / name).mkdir(parents=True)
        for name in self.FIXTURES:
            (root / name).write_text("synthetic runtime: preserve")
        for name in ("model_quantized.onnx", "tokenizer.json", "config.json"):
            (root / "engine/models/ner_mini_zh" / name).write_text("synthetic model")
        fake = root / "bin/tool.py"
        fake.write_text("#!" + sys.executable + "\n" + r'''
import json, os, pathlib, subprocess, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
root = pathlib.Path(os.environ["BUILD_TEST_ROOT"])
with (root / "calls.jsonl").open("a") as f:
    f.write(json.dumps([name, args]) + "\n")
if name == "python":
    if args[:1] == ["-"]:
        raise SystemExit(subprocess.run([os.environ["REAL_PYTHON"], *args], input=sys.stdin.buffer.read()).returncode)
    if args[:2] == ["-m", "PyInstaller"]:
        pathlib.Path(args[args.index("--workpath") + 1]).mkdir(parents=True, exist_ok=True)
        out = pathlib.Path(args[args.index("--distpath") + 1]) / "MaskitEngine"
        (out / "_internal").mkdir(parents=True)
        (out / "MaskitEngine").write_text("synthetic executable")
        (out / "MaskitEngine").chmod(0o755)
    elif args[:1] == ["tests/smoke_transport.py"]:
        assert "--engine" in args and "--ner" not in args
        assert pathlib.Path(args[args.index("--engine") + 1]).is_file()
    elif args[:1] == ["tests/smoke_packaged_panel.py"]:
        assert "--engine" in args and "--expect-ner" not in args
        assert pathlib.Path(args[args.index("--engine") + 1]).is_file()
    elif args[:1] == ["scripts/verify-all.py"]:
        assert (root / "frontend/node_modules").is_dir(), "dependencies must precede gates"
    elif args == ["--version"]:
        print("Python 3.13")
elif name == "npm":
    if "ci" in args:
        (root / "frontend/node_modules").mkdir()
    elif args == ["--version"]:
        print("10.0.0")
elif name == "dpkg-deb":
    if args[:1] == ["-c"]:
        sys.stdout.write(os.environ["BUILD_TEST_PACKAGE_LISTING"])
elif name == "node":
    if args == ["--version"]:
        print("v22.12.0")
    else:
        cfg = json.loads(args[args.index("--config") + 1])
        assert cfg["bundle"]["createUpdaterArtifacts"] is False
        assert cfg["build"]["beforeBuildCommand"] is None
        assert list(cfg["bundle"]["resources"].values()) == ["resources/engine/"]
        assert "--locked" in args
        out = pathlib.Path(os.environ["CARGO_TARGET_DIR"]) / "release/bundle/deb"
        out.mkdir(parents=True)
        (out / "synthetic.deb").write_text("synthetic package")
''')
        fake.chmod(0o755)
        for name in ("python", "node", "npm", "cargo", "rustc", "pkg-config", "dpkg-deb"):
            (root / "bin" / name).symlink_to(fake.name)
        env = {k: v for k, v in os.environ.items() if k not in (
            "CARGO_TARGET_DIR", "TAURI_SIGNING_PRIVATE_KEY", "MASKIT_UPDATER_PRIVATE_KEY",
            "MASKIT_BUILD_STAGE")}
        env.update(PATH=str(root / "bin") + os.pathsep + env.get("PATH", ""),
                   MASKIT_PYTHON=str(root / "bin/python"), BUILD_TEST_ROOT=str(root),
                   REAL_PYTHON=sys.executable, TMPDIR=str(root / "tmpdir"),
                   MASKIT_BUILD_STAGE=str(root / "stage"),
                   BUILD_TEST_PACKAGE_LISTING=package_listing)
        result = subprocess.run([shutil.which("bash"), str(root / "build.sh"),
                                 "--release-only", "--bundles", "deb"],
                                env=env, text=True, capture_output=True, timeout=60)
        return result, root

    def deb_listing(self, *entries):
        return "".join("-rwxr-xr-x 0/0 1 2026-10-02 15:00 usr/lib/Maskit/%s\n" % e
                       for e in entries)

    def test_release_only_preserves_runtime_and_uses_frozen_smoke(self):
        result, root = self.run_build(self.deb_listing(*self.PACKAGE_ENTRIES))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in self.FIXTURES:
            self.assertEqual((root / name).read_text(), "synthetic runtime: preserve")
        self.assertFalse((root / "dist_engine").exists())
        self.assertFalse((root / "src-tauri/tauri.unsigned.json").exists())
        calls = [json.loads(line) for line in (root / "calls.jsonl").read_text().splitlines()]
        self.assertTrue(any(args[:1] == ["tests/smoke_transport.py"] for _, args in calls))
        self.assertTrue(any(args[:1] == ["tests/smoke_packaged_panel.py"] for _, args in calls))
        # 暂存根与 cargo target 必须同根：一次构建的产物散在两个目录时，清理和取证都会踩空。
        self.assertTrue(list((root / "stage/tauri-target/release/bundle/deb").glob("*.deb")))
        self.assertEqual(list((root / "tmpdir").iterdir()), [], "staging must not touch TMPDIR")
        self.assertTrue(any(name == "dpkg-deb" and args[:1] == ["-c"] for name, args in calls),
                        "package contents were never inspected")
        # 源码态的模型目录不得被构建清理/移动
        for name in ("model_quantized.onnx", "tokenizer.json", "config.json"):
            self.assertTrue((root / "engine/models/ner_mini_zh" / name).is_file())

    def test_package_without_engine_aborts_release(self):
        """包里没有引擎时必须中止：这类产物体积正常、装完才在启动时报「引擎缺失」。"""
        for listing in ("", self.deb_listing(*self.PACKAGE_ENTRIES[:2])):
            result, _ = self.run_build(listing)
            self.assertNotEqual(result.returncode, 0, "empty/incomplete package was released")
            self.assertIn("缺少", result.stdout + result.stderr)

    def test_package_with_bundled_model_or_cv2_aborts_release(self):
        """轻量包反向断言：混进 NER 模型或 cv2 时必须中止发版。"""
        for extra in (
            "resources/engine/_internal/models/ner_mini_zh/model_quantized.onnx",
            "resources/engine/_internal/cv2/cv2.pyd",
        ):
            result, _ = self.run_build(self.deb_listing(*self.PACKAGE_ENTRIES, extra))
            self.assertNotEqual(result.returncode, 0, "%s was released in slim bundle" % extra)
            self.assertIn("不应包含", result.stdout + result.stderr)


class NsisHookTests(unittest.TestCase):
    def test_preinstall_cleans_stale_web_dist(self):
        """NSIS 覆盖升级前清理旧版 web_dist，避免带 hash 的历史静态资源无限堆积。"""
        hooks = (ROOT / "src-tauri" / "windows" / "hooks.nsh").read_text(encoding="utf-8")
        pre = hooks.split("!macro NSIS_HOOK_PREINSTALL", 1)[1].split("!macroend", 1)[0]
        self.assertIn("MASKIT_KILL_BY_INSTALLROOT", pre)
        self.assertIn(r'RMDir /r "$INSTDIR\resources\engine\_internal\web_dist"', pre)
        # 0.25 起 OCR 依赖（cv2/rapidocr）不再随包分发，升级时清掉旧版残留
        self.assertIn(r'RMDir /r "$INSTDIR\resources\engine\_internal\cv2"', pre)
        self.assertIn(r'RMDir /r "$INSTDIR\resources\engine\_internal\rapidocr_onnxruntime"', pre)
        # NER 模型目录不能删：新引擎首次启动会把它迁移到 %APPDATA%\Maskit\ner-models
        rmdir_lines = [ln.strip() for ln in pre.splitlines()
                       if ln.strip().startswith("RMDir") and "ner_mini_zh" in ln]
        self.assertEqual(rmdir_lines, [], "PREINSTALL 不应删除 NER 模型目录（需留给迁移逻辑）")

    def test_kill_by_installroot_skips_uninstaller_ancestors(self):
        """覆盖升级运行 `uninstall.exe _?=$INSTDIR` 时，不能把卸载器自身及安装向导一起杀掉。"""
        hooks = (ROOT / "src-tauri" / "windows" / "hooks.nsh").read_text(encoding="utf-8")
        macro = hooks.split("!macro MASKIT_KILL_BY_INSTALLROOT", 1)[1].split("!macroend", 1)[0]
        self.assertIn("$$keep", macro)
        self.assertIn("ParentProcessId", macro)
        self.assertIn("^(Maskit|MaskitEngine)", macro)


class ReleaseChecksumFormatTests(unittest.TestCase):
    """校验和文件必须用真实换行分隔（Windows 分支曾写成字面反斜杠加 n）。"""

    def test_checksum_steps_write_real_newlines(self):
        # 0.25.0-beta.3 实测：Windows 版的校验和整份 0 个真实换行，sha256sum -c 无法解析；
        # 根因是 pwsh 里的 python -c 把换行转义写成了字面反斜杠加 n（Unix 分支写对了）。
        yml = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        steps = [ln for ln in yml.splitlines() if "write_text" in ln and "SHA256SUMS-" in ln]
        self.assertEqual(len(steps), 2, "应同时保留 Windows 与 Unix 两条校验和生成步骤")
        for ln in steps:
            self.assertNotIn(r"'\\n'", ln, "字面反斜杠加 n 会把所有行挤成一行，校验工具无法解析")
            self.assertIn(r"'\n'", ln)


if __name__ == "__main__":
    unittest.main()
