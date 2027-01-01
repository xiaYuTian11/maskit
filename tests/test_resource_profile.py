"""低配机 / Docker cgroup 资源画像单测（模拟 cgroup v1/v2 文件，不依赖真容器）。"""
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import resource_profile as rp  # noqa: E402


class CgroupLimitTests(unittest.TestCase):
    def _fake_fs(self, files):
        reads = []

        def _read(path):
            reads.append(path)
            return files.get(path.replace("\\", "/"), "")

        return _read, reads

    def test_cgroup_v2_leaf_memory_limit(self):
        files = {
            "/proc/self/cgroup": "0::/docker/abc123",
            "/sys/fs/cgroup/docker/abc123/memory.max": "1073741824",
            "/sys/fs/cgroup/docker/memory.max": "max",
            "/sys/fs/cgroup/memory.max": "max",
        }
        read, _ = self._fake_fs(files)
        with mock.patch.object(rp.sys, "platform", "linux"), \
                mock.patch.object(rp, "_read_small_text", side_effect=read):
            self.assertEqual(rp.cgroup_memory_limit_bytes(), 1073741824)

    def test_parent_cgroup_limit_applies_when_leaf_unlimited(self):
        files = {
            "/proc/self/cgroup": "0::/docker/abc123",
            "/sys/fs/cgroup/docker/abc123/memory.max": "max",
            "/sys/fs/cgroup/docker/memory.max": "536870912",
            "/sys/fs/cgroup/memory.max": "max",
        }
        read, _ = self._fake_fs(files)
        with mock.patch.object(rp.sys, "platform", "linux"), \
                mock.patch.object(rp, "_read_small_text", side_effect=read):
            self.assertEqual(rp.cgroup_memory_limit_bytes(), 536870912)

    def test_cgroup_v1_unlimited_sentinel_ignored(self):
        files = {
            "/proc/self/cgroup": "12:memory:/docker/host",
            "/sys/fs/cgroup/memory/docker/host/memory.limit_in_bytes": "9223372036854771712",
        }
        read, _ = self._fake_fs(files)
        with mock.patch.object(rp.sys, "platform", "linux"), \
                mock.patch.object(rp, "_read_small_text", side_effect=read):
            self.assertIsNone(rp.cgroup_memory_limit_bytes())

    def test_cgroup_path_traversal_never_escapes_mount_root(self):
        files = {
            "/proc/self/cgroup": "0::/../../../../etc",
        }
        read, reads = self._fake_fs(files)
        with mock.patch.object(rp.sys, "platform", "linux"), \
                mock.patch.object(rp, "_read_small_text", side_effect=read):
            rp.cgroup_memory_limit_bytes()
        cg_reads = [p for p in reads if p != "/proc/self/cgroup"]
        self.assertTrue(cg_reads)
        for p in cg_reads:
            norm = Path(p).as_posix()
            self.assertTrue(
                norm.startswith("/sys/fs/cgroup/") or norm == "/sys/fs/cgroup",
                f"越出 cgroup 挂载根读取: {p}",
            )

    def test_non_linux_returns_none(self):
        with mock.patch.object(rp.sys, "platform", "win32"):
            self.assertIsNone(rp.cgroup_memory_limit_bytes())
            self.assertIsNone(rp.cgroup_cpu_quota())

    def test_cpu_quota_v2_parsing(self):
        files = {
            "/proc/self/cgroup": "0::/docker/cpu",
            "/sys/fs/cgroup/docker/cpu/cpu.max": "100000 1000000",
            "/sys/fs/cgroup/docker/cpu.max": "max 1000000",
        }
        read, _ = self._fake_fs(files)
        with mock.patch.object(rp.sys, "platform", "linux"), \
                mock.patch.object(rp, "_read_small_text", side_effect=read):
            self.assertAlmostEqual(rp.cgroup_cpu_quota(), 0.1)

    def test_effective_cpu_count_respects_cgroup_quota(self):
        with mock.patch.object(rp, "cgroup_cpu_quota", return_value=1.0), \
                mock.patch.object(rp.os, "cpu_count", return_value=16):
            self.assertEqual(rp.effective_cpu_count(), 1)


class CacheBudgetSuggestTests(unittest.TestCase):
    def test_1g_container_profile_is_conservative(self):
        c = rp.suggest_cache_limits(mem_limit_bytes=1024 ** 3)
        self.assertTrue(c["low_memory"])
        self.assertEqual(c["leaf_chars_cap"], 1_000_000)
        self.assertEqual(c["leaf_max_cap"], 1024)
        self.assertEqual(c["sent_max_cap"], 1024)
        self.assertEqual(c["native_scratch_keep_bytes"], 256 * 1024)
        self.assertEqual(c["native_memo_max_chars"], 32 * 1024)
        # 复用表存原文，默认 32768 条峰值 25~32MB，1G 档必须收缩
        self.assertEqual(c["recent_max_cap"], 1024)

    def test_2g_container_profile_is_intermediate(self):
        c = rp.suggest_cache_limits(mem_limit_bytes=2 * 1024 ** 3)
        self.assertTrue(c["low_memory"])
        self.assertEqual(c["sent_max_cap"], 2048)
        self.assertEqual(c["recent_max_cap"], 16384)
        self.assertEqual(c["native_scratch_keep_bytes"], 1024 * 1024)

    def test_normal_memory_keeps_defaults_and_caps_scratch_retention(self):
        c = rp.suggest_cache_limits(mem_limit_bytes=8 * 1024 ** 3)
        self.assertFalse(c["low_memory"])
        self.assertIsNone(c["leaf_chars_cap"])
        self.assertIsNone(c["sent_max_cap"])
        self.assertIsNone(c["recent_max_cap"])
        # 即便高配机，临时缓冲也设 2 MiB 保留上限，防偶发大 body 钉住线程内存
        self.assertEqual(c["native_scratch_keep_bytes"], 2 * 1024 * 1024)


class IdleReleaseTtlCapTests(unittest.TestCase):
    """低内存档的空闲卸载上限：只收紧正数，0（常驻不释放）不被改写。"""

    def test_1g_caps_idle_release_to_two_minutes(self):
        self.assertEqual(rp.idle_release_ttl_cap_s(1024 ** 3), 120)

    def test_2g_caps_idle_release_to_four_minutes(self):
        self.assertEqual(rp.idle_release_ttl_cap_s(2 * 1024 ** 3), 240)

    def test_normal_memory_has_no_cap(self):
        self.assertIsNone(rp.idle_release_ttl_cap_s(8 * 1024 ** 3))

    def test_cap_is_strictly_below_engine_defaults(self):
        """上限必须严小于引擎默认（NER 300s / OCR 600s），否则上限形同虚设。"""
        c1 = rp.idle_release_ttl_cap_s(1024 ** 3)
        c2 = rp.idle_release_ttl_cap_s(2 * 1024 ** 3)
        self.assertLess(c1, 300)
        self.assertLess(c2, 300)
        self.assertLessEqual(c1, c2)

class ProfileWiringTests(unittest.TestCase):
    """图像 → 引擎常量的接线（只能起子进程验）。

    `transparent` 是进程级单例：导入后 `_RECENT_MAX` 已算好，打补丁看不到接线顺序。
    这条用例锁死“画像常量必须在使用它的常量之前算好”——把 `_PROFILE_CAPS` 块
    移回 `_RECENT_MAX` 下面就会在这里变成 32768，容器里又按宿主机容量开缓存。
    """

    def test_recent_max_follows_profile_cap(self):
        root = Path(__file__).resolve().parents[1]
        code = "\n".join([
            "import json, sys",
            "sys.path.insert(0, 'engine')",
            "import resource_profile as rp",
            "base = rp.suggest_cache_limits(8 * 1024 ** 3)",
            "base['recent_max_cap'] = 1024",
            "rp.suggest_cache_limits = lambda *a, **k: dict(base)",
            "import transparent as tr",
            "print(json.dumps({'recent': tr._RECENT_MAX,"
            " 'default': tr._RECENT_MAX_DEFAULT, 'sent': tr._SENT_MAX}))",
        ])
        r = subprocess.run([sys.executable, "-c", code], cwd=str(root),
                           capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(got["default"], 32768, "默认上限被改了")
        self.assertEqual(got["recent"], 1024, "画像上限没接到 _RECENT_MAX")
if __name__ == "__main__":
    unittest.main()
