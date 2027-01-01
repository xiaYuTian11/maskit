"""`MASKIT_NATIVE_CORE` 急停开关的环境读取（2027-01-01，CI 当场抓到的回归）。

根因：为省 `os.environ.get` 的编码包装，改成直读 `os.environ._data`，但 **POSIX 下
_data 的键是 fsencode 后的 bytes**（Windows 才是 str）。只查 str 键 → Linux/macOS 上
`MASKIT_NATIVE_CORE=0` 完全失效（CI 的 python 模式差分对拍红）。本用例锁两种键形。
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))

import native_core as nc  # noqa: E402


class _FakeEnv(object):
    def __init__(self, data):
        self._data = data

    def get(self, k, default=None):
        return self._data.get(k, default)


class EnvFlagTests(unittest.TestCase):
    def test_posix_bytes_keys_disable(self):
        with mock.patch.object(nc.os, "environ", _FakeEnv({b"MASKIT_NATIVE_CORE": "0"})):
            self.assertTrue(nc.is_env_disabled(), "POSIX 的 bytes 键必须被识别（否则急停开关失效）")

    def test_windows_str_keys_disable(self):
        for v in ("0", "off", "FALSE", " no "):
            with mock.patch.object(nc.os, "environ", _FakeEnv({"MASKIT_NATIVE_CORE": v})):
                self.assertTrue(nc.is_env_disabled(), v)

    def test_enabled_or_unset(self):
        with mock.patch.object(nc.os, "environ", _FakeEnv({})):
            self.assertFalse(nc.is_env_disabled())
        with mock.patch.object(nc.os, "environ", _FakeEnv({"MASKIT_NATIVE_CORE": "1"})):
            self.assertFalse(nc.is_env_disabled())
        with mock.patch.object(nc.os, "environ", _FakeEnv({"MASKIT_NATIVE_CORE": ""})):
            self.assertFalse(nc.is_env_disabled())


if __name__ == "__main__":
    unittest.main()
