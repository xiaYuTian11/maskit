"""GitHub Actions workflow 校验：YAML 可解析 + 结构完整 + bash 步骤语法正确。

为什么需要这条校验：CI 本身不 lint workflow（没有 actionlint / yamllint），
workflow 写坏只会在「推送后 Actions 页报错」才被发现，最坏情况是拖到打 tag 发版的
那一刻才炸——而那时安装包早就构建完了。所以把「能不能跑」提前到 PR 阶段。

检查项：
1. `.github/workflows/*.yml` 全部能被 YAML 解析，且是含 `jobs` 的映射；
2. 每个 job 必须有 `runs-on`；每个 step 必须**恰好**有 `uses` 或 `run` 之一；
3. 显式 `shell: bash` / `sh` 的步骤，把 `run` 抽出来跑 `bash -n`。
   只查显式 bash：`shell: pwsh` 的步骤拿 bash 语法去验必然误报（已实测）。
4. **预发布判定口径**：tag 里出现 `-` 即预发布，三处（`release.yml` 的
   `is_prerelease`、同文件 docker job 的 `latest` enable、`docker-publish.yml` 的
   `latest` enable）必须同口径，且不得退回枚举后缀。
5. **Beta 通道隔离**：预发布 Release 必须用同一个生成器产 `beta.json`，
   且**不得**产 `latest.json`、不得覆盖 Docker `latest` 别名。

bash 的定位：Windows 上 PATH 里的 `bash` 常常是 WSL 垫片（`C:\\Windows\\System32\\bash.exe`），
根本跑不起来，所以用 `MASKIT_BASH` 指定；找不到可用 bash 就跳过第 3 项并打印警告——
CI 的 ubuntu runner 一定有真 bash，真正的 shell 校验在那里发生。

用法：`python scripts/check-workflows.py`（失败退出码 1）
依赖：`pyyaml`（见 requirements-dev.txt）
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
BASH_SHELLS = {"bash", "sh"}

# CI 里只负责「装依赖 / 准备目录」的步骤，本地门禁不需要复现，比对时跳过。
# 判据同时看 step 名与命令首词，任一命中即视为准备步骤。
_SETUP_NAME_HINTS = ("install", "prepare", "setup", "cache", "download")
_SETUP_CMD_PREFIXES = ("pip ", "python -m pip", "npm ci", "npm install", "yarn ", "pnpm ")


def _normalize_cmd(text):
    """把一条命令规范成可比较的单行文本。"""
    return " ".join(str(text).split())


def _load_verify_gates():
    """读 scripts/verify-all.py 的 GATES 清单，返回 {(cwd, 命令)} 集合。

    文件名带连字符不能直接 import，按路径加载（与 tests/test_release_metadata.py 同法）。
    """
    import importlib.util

    path = ROOT / "scripts" / "verify-all.py"
    spec = importlib.util.spec_from_file_location("_verify_all", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    gates = set()
    for gate in mod.GATES:
        argv = [t.replace("{python}", "python").replace("{node}", "node")
                 .replace("{npm}", "npm").replace("{cargo}", "cargo")
                for t in gate["argv"]]
        argv = [t[1:] if t.startswith("@") else t for t in argv]
        gates.add((gate["cwd"], _normalize_cmd(" ".join(argv))))
    return gates


def _ci_gate_commands():
    """从 **ci.yml** 抽出「真门禁」命令，返回 {(cwd, 命令)} 集合。

    只比对 ci.yml：release.yml / docker.yml 里的步骤是构建与发布动作（打包、签名、
    算校验和、推镜像），本地门禁不该也无法复现，拿它们比对必然全红。
    """
    import yaml

    path = WORKFLOWS / "ci.yml"
    if not path.exists():
        return set()
    gates = set()
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception:
        return set()
    if not isinstance(doc, dict):
        return set()
    for job in (doc.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        cwd = ((job.get("defaults") or {}).get("run") or {}).get("working-directory", ".") or "."
        for step in job.get("steps") or []:
            if not isinstance(step, dict) or "run" not in step:
                continue
            name = str(step.get("name", "")).lower()
            if any(h in name for h in _SETUP_NAME_HINTS):
                continue
            for line in str(step["run"]).splitlines():
                cmd = _normalize_cmd(line)
                if not cmd or cmd.startswith("#") or cmd.startswith("- "):
                    continue
                if cmd.startswith(_SETUP_CMD_PREFIXES):
                    continue
                gates.add((cwd, cmd))
    return gates


def _check_gate_parity(errors):
    """门禁清单漂移检查：ci.yml 与 scripts/verify-all.py 必须一一对应。

    build.ps1 走 verify-all.py，CI 走四个 job。两边漏一边就意味着「本地过了、
    云端挂掉」（或反过来），而发版路径上 tag 一旦推出去就很难回收，所以这条必须
    在 PR 阶段就拦住。
    """
    try:
        verify = _load_verify_gates()
    except Exception as exc:  # 清单本身坏了就是硬错误
        errors.append(f"无法读取 scripts/verify-all.py 的门禁清单: {exc}")
        return
    ci = _ci_gate_commands()
    if not ci:
        errors.append("无法从 .github/workflows 抽出任何门禁命令（YAML 结构变了？）")
        return
    for cwd, cmd in sorted(ci - verify):
        errors.append(f"门禁漂移：ci.yml 有而 scripts/verify-all.py 没有 -> [{cwd}] {cmd}")
    for cwd, cmd in sorted(verify - ci):
        errors.append(f"门禁漂移：scripts/verify-all.py 有而 ci.yml 没有 -> [{cwd}] {cmd}")


# 预发布判定口径守卫（2026-09-22）：**tag 里出现 `-` 即预发布**。
#
# 为什么需要这条：版本工具链接受任意后缀（`bump-version.py 1.2.3-dev` 实测返回
# Success 并改写 6 处版本文件），而原先三处判定都是「枚举 -beta/-alpha/-rc」。
# 后果是 `v1.2.3-dev` 走进正式版分支：Release 不标 Pre-release、**生成并上传
# latest.json**（全体现网客户端把非正式构建当正式更新拉走，不可逆），且
# `ghcr.io/...:latest` 被非正式构建覆盖。这条守卫把「枚举法回归」挡在 PR 阶段。
#
# 判据是「必须出现的片段」而不是解析表达式：metadata-action 的 tags 是多行字符串，
# 真要求值得起一个 GitHub 环境，静态断言足够拦住回归。
_PRERELEASE_GATE_REQUIRED = {
    "release.yml": (
        '== *"-"*',                        # is_prerelease 的 bash 判据
        "!contains(github.ref_name, '-')",  # docker job 的 latest 别名
    ),
    "docker-publish.yml": (
        "!contains(inputs.tag, '-')",       # 手动发布路径的 latest 别名
    ),
}
# 只拦**带引号的枚举**，两种引号都算：`release.yml` 的 is_prerelease 用双引号
# （`*"-beta"*`）、docker 的 enable 表达式用单引号（`'-beta'`），都得拦住；
# 而注释里写「不要枚举 -beta/-alpha/-rc」是说明，没带引号，不该被误报。
_PRERELEASE_GATE_FORBIDDEN = tuple(
    f"{q}-{s}{q}" for q in ("'", '"') for s in ("beta", "alpha", "rc"))


def _check_prerelease_gate(errors):
    """三处预发布判定必须同口径，且不得退回枚举后缀。"""
    for fname, needles in _PRERELEASE_GATE_REQUIRED.items():
        path = WORKFLOWS / fname
        if not path.exists():
            errors.append(f"预发布口径守卫：找不到 {fname}")
            continue
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle not in text:
                errors.append(
                    f"预发布口径守卫：{fname} 缺少判据 {needle!r}"
                    "（口径=tag 含 `-` 即预发布，见 AGENTS.md）")
        for bad in _PRERELEASE_GATE_FORBIDDEN:
            if bad in text:
                errors.append(
                    f"预发布口径守卫：{fname} 出现枚举后缀 {bad}"
                    "，会漏判 vX.Y.Z-dev 这类 tag（当正式版发布 + 产出 latest.json）")


# Beta 通道隔离的落点（release.yml release-draft job 的 bash 步骤）。
# 判据是「有没有用同一个生成器 + 产物名对不对 + 有没有反向清理」，
# 而不是匹配整段脚本——整段比对会在无关文案调整时误报。
_BETA_CHANNEL_REQUIRED = (
    "--manifest beta.json",
    "--manifest latest.json",
    "beta.json",
    "generate-latest-json.py",
)


def _check_beta_channel_gate(errors):
    """预发布只能产 beta.json；正式版才产 latest.json。

    为什么必须有：`releases/latest` 永远指向最新正式版，一旦某个预发布 Release 里
    出现 latest.json，全体现网正式版客户端的更新端点就被指到预发布上（不可撤回）。
    生成器自身已 fail-closed，但 workflow 仍可能「预发布分支里直接调用不带 --manifest
    的生成器」，于是产物默认叫 latest.json —— 这条守的就是这种回归。
    """
    path = WORKFLOWS / "release.yml"
    if not path.exists():
        errors.append("Beta 通道守卫：找不到 release.yml")
        return
    text = path.read_text(encoding="utf-8")
    for needle in _BETA_CHANNEL_REQUIRED:
        if needle not in text:
            errors.append(
                f"Beta 通道守卫：release.yml 缺少 {needle!r}"
                "（预发布必须用同一生成器产 beta.json，正式版产 latest.json）")

    # 预发布分支里必须显式带 --manifest beta.json，不能靠生成器默认值。
    if "is_prerelease" not in text:
        errors.append("Beta 通道守卫：release.yml 缺少 is_prerelease 分支")
    # Docker latest 别名不得在预发布时启用（与 _check_prerelease_gate 同源，这里再钉一次
    # 是因为「顺手把 beta 也打上 latest」是本功能最容易引入的副作用）。
    if "type=raw,value=latest" in text and "!contains(github.ref_name, '-')" not in text:
        errors.append("Beta 通道守卫：docker latest 别名缺少预发布排除条件")


def _find_bash():
    """返回一个真能用的 bash；Windows 上要绕开 WSL 垫片。"""
    override = os.environ.get("MASKIT_BASH")
    if override:
        # 覆盖值指向不存在的文件时告警并回退（实测：路径拼错 → FileNotFoundError
        # 直接把整个 version 门禁带崩，报错还指向 _winapi，很难归因到 MASKIT_BASH）
        if os.path.isfile(override):
            return override
        print(f"check-workflows: 警告 MASKIT_BASH={override} 不存在，忽略并回退自动探测")
    found = shutil.which("bash")
    if found and os.name == "nt" and "system32" in found.lower():
        return None
    return found


def main():
    errors = []
    files = sorted(WORKFLOWS.glob("*.yml"))
    if not files:
        print(f"check-workflows: FAIL 没有找到 workflow 文件：{WORKFLOWS}")
        return 1

    bash = _find_bash()
    if bash is None:
        print("check-workflows: 警告 本机没有可用的 bash，跳过 shell 语法校验（CI 的 ubuntu runner 会做）。")
    shell_checked = 0

    with tempfile.TemporaryDirectory() as tmpdir:
        script = pathlib.Path(tmpdir) / "step.sh"
        for path in files:
            try:
                doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            except yaml.YAMLError as exc:
                errors.append(f"{path.name}: YAML 解析失败: {exc}")
                continue
            if not isinstance(doc, dict) or "jobs" not in doc:
                errors.append(f"{path.name}: 顶层必须是含 jobs 的映射")
                continue

            for job_name, job in doc["jobs"].items():
                label = f"{path.name}: job {job_name}"
                if not isinstance(job, dict) or "runs-on" not in job:
                    errors.append(f"{label} 缺少 runs-on")
                    continue
                for step in job.get("steps") or []:
                    if not isinstance(step, dict):
                        errors.append(f"{label} 的 step 不是映射")
                        continue
                    name = step.get("name", "(未命名)")
                    has_uses, has_run = "uses" in step, "run" in step
                    if has_uses == has_run:
                        errors.append(f"{label} / {name}: step 必须恰好有 uses 或 run 之一")
                    if has_run and bash and str(step.get("shell", "")).lower() in BASH_SHELLS:
                        shell_checked += 1
                        script.write_text(step["run"], encoding="utf-8", newline="\n")
                        proc = subprocess.run([bash, "-n", str(script)], capture_output=True)
                        if proc.returncode != 0:
                            errors.append(
                                f"{label} / {name}: bash -n 失败\n"
                                + proc.stderr.decode("utf-8", "replace")
                            )
            print(f"check-workflows: OK   {path.name} ({len(doc['jobs'])} jobs)")

    print(f"check-workflows: 共 {len(files)} 个 workflow，bash 步骤校验 {shell_checked} 个")
    _check_gate_parity(errors)
    _check_prerelease_gate(errors)
    _check_beta_channel_gate(errors)
    if errors:
        print("\n".join(f"check-workflows: FAIL {e}" for e in errors))
        return 1
    print("check-workflows: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
