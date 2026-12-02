"""`scripts/generate-latest-json.py` 的 `_release_notes` 回归测试。

latest.json 的 `notes` 是**客户端更新弹窗**里唯一会显示给用户的文字。它此前被
写死成「Data Maskit vX.Y.Z 发布更新。」—— 用户点更新时看不到任何实际变更内容，
而 CHANGELOG 里明明写着中英双语的完整条目。现在改为从 CHANGELOG 的对应版本章节
统计「新增 / 修复 / 优化」条数，生成简短的双语摘要。

锁的是：

1. 有对应章节时给出双语摘要，且**条目计数与章节实际内容一致**（多算/少算都会
   让用户看到与实际不符的数字）；
2. 找不到该版本 / 章节里没有任何条目 / CHANGELOG 文件不存在，都必须**回退到
   通用文案** —— 说明文案不完整可以接受，但绝不能因此让发版流程失败，更不能产出
   空字符串（弹窗会是空白）；
3. 中英分节标题都要认：CHANGELOG 用的是「### 新增 / Added」这种写法，只匹配
   中文会漏掉英文标题的章节；
4. 只截取**本版本**章节，不能越过下一个 `## [` 标题把别的版本的条目算进来。
"""
import importlib.util
import json
import sys
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# 文件名带连字符，不能当模块 import，只能按路径加载
_spec = importlib.util.spec_from_file_location(
    "generate_latest_json", ROOT / "scripts" / "generate-latest-json.py"
)
glj = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(glj)


SAMPLE = """# Changelog

## [1.2.0] - 2026-01-02

### 新增 / Added
- 甲
  *A*
- 乙
  *B*
- 丙
  *C*

### 修复 / Bug Fixes
- 丁
  *D*
- 戊
  *E*

## [1.1.0] - 2026-01-01

### 新增 / Added
- 不属于 1.2.0 的条目
  *not part of 1.2.0*
"""


class ReleaseNotesTest(unittest.TestCase):
    def _write(self, content: str) -> Path:
        tmp = tempfile.NamedTemporaryFile(
            "w", suffix=".md", delete=False, encoding="utf-8")
        tmp.write(content)
        tmp.close()
        self.addCleanup(Path(tmp.name).unlink, missing_ok=True)
        return Path(tmp.name)

    def test_counts_and_bilingual(self):
        """有对应章节：计数准确且中英并存。"""
        p = self._write(SAMPLE)
        notes = glj._release_notes("v1.2.0", p)
        self.assertIn("新增 3 项", notes)
        self.assertIn("修复 2 项", notes)
        # 英文摘要同源同数
        self.assertIn("3 added", notes)
        self.assertIn("2 fixed", notes)
        # 不能把 1.1.0 的那条算进来（否则新增会变成 4）
        self.assertNotIn("4 added", notes)
        self.assertNotIn("新增 4 项", notes)
        self.assertNotIn("不属于 1.2.0", notes)

    def test_missing_version_falls_back(self):
        """章节不存在 → 通用文案，不抛异常。"""
        p = self._write(SAMPLE)
        notes = glj._release_notes("v9.9.9", p)
        self.assertEqual(notes, "Data Maskit v9.9.9 发布更新。")

    def test_missing_file_falls_back(self):
        """CHANGELOG 不存在 → 通用文案（发版不能因文档缺失而失败）。"""
        notes = glj._release_notes("v1.0.0", Path("__definitely_not_here__.md"))
        self.assertEqual(notes, "Data Maskit v1.0.0 发布更新。")

    def test_empty_section_falls_back(self):
        """章节存在但没有任何条目 → 回退，不能返回空串或只有标点的串。"""
        p = self._write("## [2.0.0] - 2026-01-03\n\n### 新增 / Added\n\n")
        notes = glj._release_notes("v2.0.0", p)
        self.assertEqual(notes, "Data Maskit v2.0.0 发布更新。")

    def test_english_only_heading(self):
        """只有英文分节标题的章节也要认。"""
        p = self._write("## [3.0.0] - 2026-01-04\n\n### Added\n- x\n  *X*\n")
        notes = glj._release_notes("v3.0.0", p)
        self.assertIn("新增 1 项", notes)

    def test_notes_are_multiline(self):
        """notes 必须是中文一行、英文一行的短文（弹窗放不下长文）。"""
        p = self._write(SAMPLE)
        notes = glj._release_notes("v1.2.0", p)
        lines = [x for x in notes.splitlines() if x.strip()]
        self.assertEqual(len(lines), 2, f"应为两行（中/英），实际：{lines}")


class PickSignableTests(unittest.TestCase):
    """`_pick_sig` 必须挑到**本次发布**的产物，而不是目录里最老的那个。

    2026-11-04 实测事故：本地 `build.ps1` 的产物目录累积了历史版本，
    `glob()` 顺序由文件系统决定，直接取 `[0]` 会挑到 `Maskit_0.1.0_*.sig`，
    于是 `latest.json` 把 `v0.15.0` 的下载地址指到 0.1.0 的包上——客户端点更新
    会拉到一个两年前的安装包。CI 的 `release-assets/` 只有本次产物，抓不到这个
    问题，所以只能靠这里的用例守。
    """

    def _sigs(self, *names):
        return [Path("/tmp/nsis") / n for n in names]

    def test_prefers_tag_match_over_filesystem_order(self):
        sigs = self._sigs(
            "Maskit_0.1.0_x64-setup.exe.sig",
            "Maskit_0.15.0_x64-setup.exe.sig",
            "Maskit_0.9.0_x64-setup.exe.sig",
        )
        self.assertEqual(glj._pick_sig(sigs, "v0.15.0").name,
                         "Maskit_0.15.0_x64-setup.exe.sig")

    def test_falls_back_to_highest_version(self):
        """目录里没有本版本（例如用旧目录试跑）时取版本号最大的，不取枚举首个。"""
        sigs = self._sigs(
            "Maskit_0.1.0_x64-setup.exe.sig",
            "Maskit_0.9.0_x64-setup.exe.sig",
            "Maskit_0.10.0_x64-setup.exe.sig",
        )
        self.assertEqual(glj._pick_sig(sigs, "v9.9.9").name,
                         "Maskit_0.10.0_x64-setup.exe.sig")

    def test_prerelease_suffix_is_kept_verbatim(self):
        sigs = self._sigs(
            "Maskit_0.5.0_x64-setup.exe.sig",
            "Maskit_0.5.0-beta.1_x64-setup.exe.sig",
        )
        self.assertEqual(glj._pick_sig(sigs, "v0.5.0-beta.1").name,
                         "Maskit_0.5.0-beta.1_x64-setup.exe.sig")

    def test_empty_input_returns_none(self):
        self.assertIsNone(glj._pick_sig([], "v1.0.0"))


class ManifestChannelTests(unittest.TestCase):
    """通道隔离：预发布只能产 beta.json，正式版才产 latest.json。

    为什么必须在脚本内 fail-closed：`releases/latest` 永远指向最新正式版，一旦某个
    预发布 Release 里出现 latest.json，全体现网正式版客户端的更新端点就会被指到
    预发布上（发出去收不回）。只靠 workflow 里「记得别上传」是纸面约定——重跑、
    手工补传、复制粘贴都会绕过它，所以脚本本身要拒绝。
    """

    def test_prerelease_tag_rule_matches_release_workflow(self):
        for tag in ("v0.5.0-beta.1", "v1.2.3-dev", "v2.0.0-rc.1"):
            self.assertTrue(glj.is_prerelease_tag(tag), tag)
        for tag in ("v0.5.0", "v1.0.0", "0.22.10"):
            self.assertFalse(glj.is_prerelease_tag(tag), tag)

    def _run(self, tag, manifest, tmpdir):
        sig = Path(tmpdir) / "Maskit_0.5.0-beta.1_x64-setup.exe.sig"
        sig.write_text("sig", encoding="utf-8")
        argv = ["generate-latest-json.py", str(tmpdir), "--tag", tag, "--manifest", manifest]
        old = sys.argv
        sys.argv = argv
        try:
            code = glj.main()
        finally:
            sys.argv = old
        return code

    def test_prerelease_cannot_emit_latest_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = self._run("v0.5.0-beta.1", "latest.json", tmp)
            self.assertEqual(code, 1, "预发布产 latest.json 必须被拒绝（fail-closed）")
            self.assertFalse((Path(tmp) / "latest.json").exists())

    def test_prerelease_emits_beta_json_with_prerelease_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = self._run("v0.5.0-beta.1", "beta.json", tmp)
            self.assertEqual(code, 0)
            self.assertFalse((Path(tmp) / "latest.json").exists(), "Beta 通道不得产 latest.json")
            data = json.loads((Path(tmp) / "beta.json").read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "v0.5.0-beta.1")
            self.assertTrue(data["prerelease"])
            self.assertIn("windows-x86_64", data["platforms"])

    def test_stable_emits_latest_json_without_prerelease_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            sig = Path(tmp) / "Maskit_0.5.0_x64-setup.exe.sig"
            sig.write_text("sig", encoding="utf-8")
            old = sys.argv
            sys.argv = ["generate-latest-json.py", tmp, "--tag", "v0.5.0"]
            try:
                self.assertEqual(glj.main(), 0)
            finally:
                sys.argv = old
            data = json.loads((Path(tmp) / "latest.json").read_text(encoding="utf-8"))
            self.assertFalse(data["prerelease"])
            self.assertFalse((Path(tmp) / "beta.json").exists())


class LocalBuildManifestTests(unittest.TestCase):
    """Run the local build's manifest step without signing keys or installed processes."""

    def run_step(self, version, fail=False):
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if not shell:
            self.skipTest("PowerShell unavailable")
        temp = tempfile.TemporaryDirectory(prefix="maskit-manifest-test-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / "scripts").mkdir()
        (root / "bundle").mkdir()
        for name in ("generate-latest-json.py", "release_notes.py"):
            shutil.copy2(ROOT / "scripts" / name, root / "scripts" / name)
        if fail:
            (root / "scripts/generate-latest-json.py").write_text("raise SystemExit(3)\n", encoding="utf-8")
        bundle = root / "bundle" / f"Maskit_{version}_x64-setup.exe"
        Path(str(bundle) + ".sig").write_text("synthetic signature", encoding="utf-8")
        source = (ROOT / "build.ps1").read_text(encoding="utf-8")
        step = source.split("    # 预发布只生成 beta.json；", 1)[1].split("    # 扩展 zip：", 1)[0]
        q = lambda value: "'" + str(value).replace("'", "''") + "'"
        script = root / "step.ps1"
        script.write_text(
            "$ErrorActionPreference = 'Stop'\nfunction Restore-Version {}\n"
            + f"$newVer = {q(version)}\n$bundle = {q(bundle)}\n$sig = $bundle + '.sig'\n"
            + f"$unsignedBuild = $false\n$py313 = {q(sys.executable)}\n"
            + step.split("\n", 1)[1], encoding="utf-8-sig")
        result = subprocess.run([shell, "-NoProfile", "-File", str(script)], cwd=root,
                                capture_output=True, text=True, errors="replace", timeout=30)
        return result, root

    def test_local_signed_step_isolates_manifest_channels(self):
        for version, manifest in (("0.5.0-beta.1", "beta.json"), ("0.5.0", "latest.json")):
            with self.subTest(version=version):
                result, root = self.run_step(version)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue((root / "bundle" / manifest).is_file())
                self.assertFalse((root / "bundle" / ("latest.json" if manifest == "beta.json" else "beta.json")).exists())

    def test_local_manifest_failure_aborts_build(self):
        result, root = self.run_step("0.5.0-beta.1", fail=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((root / "bundle/beta.json").exists())


if __name__ == "__main__":
    unittest.main()
