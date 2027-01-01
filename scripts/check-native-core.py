"""门禁：原生 Rust 热路径内核（crates/maskit-core）编译、加载与差分等价校验。

判据（双模式，缺一不可）：
1. 原生强制模式（`MASKIT_NATIVE_REQUIRE=1` + `MASKIT_NATIVE_CORE_PATH` 指向本次编译产物）：
   必须真实加载该动态库，`tests.test_native_core_parity` 全过且 **0 个 skip**
   （防止「库没加载导致原生对拍全部被 skip 还显示绿」的假阳性门禁）。
2. 纯 Python 急停模式（`MASKIT_NATIVE_CORE=0`）：同一测试模块同样全过，
   且原生专属句柄用例确实按预期 skip（证明急停开关真的切回了纯 Python 路径）。

只用 Python 标准库；由 `scripts/verify-all.py` 与 `.github/workflows/ci.yml` 共同调用。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATE_DIR = ROOT / "crates" / "maskit-core"


def _lib_path() -> Path:
    name = (
        "maskit_core.dll" if sys.platform == "win32"
        else "libmaskit_core.dylib" if sys.platform == "darwin"
        else "libmaskit_core.so"
    )
    return CRATE_DIR / "target" / "release" / name


def _run_cargo_build() -> None:
    cargo = shutil.which("cargo")
    if not cargo:
        fallback = Path.home() / ".cargo" / "bin" / (
            "cargo.exe" if os.name == "nt" else "cargo"
        )
        if fallback.is_file():
            cargo = str(fallback)
        else:
            raise SystemExit("cargo not found on PATH (required to build maskit-core)")
    cmd = [
        cargo, "build", "--release", "--locked",
        "--manifest-path", str(CRATE_DIR / "Cargo.toml"),
        "--target-dir", str(CRATE_DIR / "target"),
    ]
    print("[native-gate] " + " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=str(ROOT), check=True)


def _clean_env(base):
    env = dict(base)
    for k in ("MASKIT_NATIVE_CORE", "MASKIT_NATIVE_CORE_PATH", "MASKIT_NATIVE_REQUIRE"):
        env.pop(k, None)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


_CHECK_SNIPPET = r"""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.getcwd(), 'engine'))
sys.path.insert(0, os.getcwd())
import native_core as nc

mode = sys.argv[1]
lib = sys.argv[2]
if mode == 'native':
    nc.reset_for_tests()
    core = nc.get_core()
    if core is None:
        raise SystemExit('native core failed to load: ' + nc.last_error())
    if os.path.realpath(core.path) != os.path.realpath(lib):
        raise SystemExit('loaded wrong library: %s != %s' % (core.path, lib))
else:
    if nc.get_core() is not None:
        raise SystemExit('MASKIT_NATIVE_CORE=0 but native core loaded anyway')

from tests import test_native_core_parity as m
suite = unittest.defaultTestLoader.loadTestsFromModule(m)
res = unittest.TextTestRunner(verbosity=1).run(suite)
if not res.wasSuccessful():
    raise SystemExit('parity tests failed in mode ' + mode)
if mode == 'native' and res.skipped:
    raise SystemExit('native-required mode must not skip any test, skipped=%d' % len(res.skipped))
if mode == 'python' and not res.skipped:
    raise SystemExit('python-only mode should skip native-only handle tests')
print('MODE %s OK: run=%d skipped=%d' % (mode, res.testsRun, len(res.skipped)))
"""


def main() -> int:
    t0 = time.perf_counter()
    if not (CRATE_DIR / "Cargo.lock").is_file():
        raise SystemExit("crates/maskit-core/Cargo.lock missing (commit lockfile for --locked builds)")
    _run_cargo_build()
    lib = _lib_path()
    if not lib.is_file() or lib.stat().st_size <= 0:
        raise SystemExit("native release library missing or empty: %s" % lib)
    print("[native-gate] built %s (%d bytes)" % (lib, lib.stat().st_size), flush=True)

    env_native = _clean_env(os.environ)
    env_native["MASKIT_NATIVE_REQUIRE"] = "1"
    env_native["MASKIT_NATIVE_CORE_PATH"] = str(lib.resolve())

    env_python = _clean_env(os.environ)
    env_python["MASKIT_NATIVE_CORE"] = "0"

    for label, env, mode in (
        ("native-required", env_native, "native"),
        ("python-fallback (MASKIT_NATIVE_CORE=0)", env_python, "python"),
    ):
        print("[native-gate] running parity suite in %s mode..." % label, flush=True)
        subprocess.run(
            [sys.executable, "-B", "-c", _CHECK_SNIPPET, mode, str(lib.resolve())],
            cwd=str(ROOT), env=env, check=True,
        )
    print("[native-gate] ALL PASSED in %.1fs" % (time.perf_counter() - t0), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
