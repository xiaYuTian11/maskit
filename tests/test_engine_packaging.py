"""打包产物完整性：`engine/maskit-engine.spec` 必须覆盖全部引擎模块。

为什么单独一个文件：这类缺陷**只在打包态出现**，本地门禁与源码态永远绿。
`hiddenimports` 是逐个枚举引擎模块的（见 spec 里的既有条目与注释），而
`engine/selfcheck.py` 是 0.6.0 新增的 —— 加它的人（我）忘了同步 spec，
**源码态一切正常、打包态才会 ImportError**。

具体后果别夸大也别缩小：`panel.py` 里 `import selfcheck` 写在函数内（懒加载），
PyInstaller 的静态分析通常能捞到函数级 import，所以大概率仍会被打进包里；
但它**依赖分析器的运气**，而本项目其他 8 个引擎模块都显式枚举了 —— 漏一个就是
"打包机正常、用户机少功能"这一类最难排查的漂移（自检点了没反应，日志里只有
被 except 吞掉的导入错误）。所以：显式补上，并加这条守卫防止下一个新模块再漏。
"""
import ast
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "engine" / "maskit-engine.spec"


class EngineSpecCoverageTests(unittest.TestCase):
    def _engine_modules(self):
        """engine/ 下的一级模块名（排除 spec 自身与包）。"""
        return {p.stem for p in (ROOT / "engine").glob("*.py")}

    def _spec_source(self):
        return SPEC.read_text(encoding="utf-8")

    def test_spec_exists_and_lists_hiddenimports(self):
        self.assertTrue(SPEC.is_file(), "找不到 %s" % SPEC)
        src = self._spec_source()
        self.assertIn("hiddenimports", src, "spec 里没有 hiddenimports？")
        self.assertIn("pathex=[str(ENGINE_DIR)", src.replace(" ", ""),
                      "pathex 必须含 ENGINE_DIR，否则引擎模块解析不到")

    def test_every_engine_module_is_reachable_from_the_spec(self):
        """每个引擎模块都要能被 spec 找到（在 hiddenimports 里，或被 import 链带到）。

        判据不是"字面出现在 hiddenimports 里"这么窄：被 spec 里已列出的模块
        **导入**到的模块本来就会被 PyInstaller 带上。所以这里两路合并：
          ① hiddenimports 字面列出的；
          ② 从那些模块出发做一次导入闭包（含 `from x import y` 与 `import x`）。
        两条都不覆盖的引擎模块 = 打包态可能缺失，必须报出来。
        """
        modules = self._engine_modules()
        src = self._spec_source()
        listed = set(re.findall(r"'([a-z_]+)'", src)) & modules
        self.assertIn("panel", listed, "解析不到 hiddenimports 列表（spec 格式变了？）")

        # 导入闭包：把 engine/ 下的模块 import 关系走一遍
        declared = set(listed) | {"engine_entry"}
        seen = set()
        frontier = list(declared)
        while frontier:
            name = frontier.pop()
            if name in seen:
                continue
            seen.add(name)
            path = ROOT / "engine" / (name + ".py")
            if not path.is_file():
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        frontier.append(a.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    frontier.append(node.module.split(".")[0])

        missing = sorted(m for m in modules if m not in seen and m not in listed)
        self.assertEqual(missing, [],
                         "这些引擎模块既没在 hiddenimports 里、也不在任何已列模块的导入链上："
                         "%s（打包态可能缺模块，源码态完全看不出来）" % missing)

    def test_transport_modules_are_shipped_as_source(self):
        src = self._spec_source()
        for name in ("connection_policy", "mitm_transport_adapter"):
            self.assertIn("'" + name + "'", src)
            self.assertIn("ENGINE_DIR / '" + name + ".py'", src)

    def test_file_workbench_modules_are_explicitly_listed(self):
        """文件工作台四个模块必须显式进 hiddenimports（panel 全是函数内懒加载）。

        它们不在 mitmdump 的脚本导入链上，所以不能靠 datas 兜底；靠 PyInstaller
        分析器捞函数级 import 属于“运气”，漏了就是打包态页面在、接口 500。
        """
        src = self._spec_source()
        for name in ("file_workbench", "file_carriers", "file_visual", "file_job_store"):
            self.assertIn("'" + name + "'", src,
                          "spec 的 hiddenimports 里缺 %s（文件工作台打包态会缺模块）" % name)

    def _engine_import_closure(self, root):
        """engine/ 内从 `root` 出发能走到的模块（含函数体内的懒 import）。"""
        modules = self._engine_modules()
        seen, frontier = set(), [root]
        while frontier:
            name = frontier.pop()
            if name in seen or name not in modules:
                continue
            seen.add(name)
            path = ROOT / "engine" / (name + ".py")
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    frontier += [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    frontier.append(node.module.split(".")[0])
        return seen

    def test_transparent_import_closure_is_shipped_as_source(self):
        """`transparent.py` 的引擎导入闭包必须**逐个**出现在 spec 的 datas 里。

        既有那条 `test_every_engine_module_is_reachable_from_the_spec` 只建模 **PYZ
        可达性**：函数级 import 通常被分析器捞到，于是「hiddenimports 没写、datas
        也没写」照样绿。而打包态真正的加载方式是 mitmdump 把 transparent.py 当**脚本**
        读，靠 PYTHONPATH 指向 `_BUNDLE_ROOT` 找同级明文文件——PYZ 里有、磁盘上没有，
        就是「takeover 开了却从不生效」（`upstream_sidecar` / `upstream_retry` /
        `credential_labels` 2026-10-10 审计时正是这个状态：三个都在闭包里，datas 一个都没有）。
        """
        src = self._spec_source()
        shipped = set(re.findall(r"ENGINE_DIR / '([a-z_]+)\.py'", src))
        closure = self._engine_import_closure("transparent")
        self.assertIn("upstream_sidecar", closure,
                      "transparent 里已经取不到 upstream_sidecar 了？同步这条判据前先确认 C1 还在")
        missing = sorted(name for name in closure if name not in shipped)
        self.assertEqual(missing, [],
                         "这些模块被 transparent.py 的导入链用到，却没作为明文文件进包：%s"
                         "（打包态是 ImportError，源码态永远绿）" % missing)

    def _shipped_under_internal(self):
        """由 spec 推导出产物 `_internal/` 下会出现的相对路径（三种形状）。

        spec 里 datas 的源目录 → 产物里的 `_internal/<源相对路径>`（PyInstaller 的
        onefile/onedir 都是这个布局）。目录型的用前缀记（带尾部斜杠）。
        形状若变了这条会不匹配，正是想要的效果：让人回来同步断言。
        """
        src = self._spec_source()
        shipped = {"_internal/" + name for name in re.findall(r"ENGINE_DIR / '([^']+)'", src)}
        if "_skill_bundle(ROOT_DIR)" in src:
            shipped.add("_internal/skill_bundle/")
        # NER 模型（0.25 起）不再随桌面包分发，改为按需下载到数据目录
        self.assertNotIn("_model_resources(ENGINE_DIR)", src)
        return shipped

    def test_release_does_not_require_ner_model_in_desktop_bundle(self):
        """轻量包约定：release.yml 的桌面产物断言不得再要求 NER 模型在包里。"""
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        required = set(re.findall(r"resources/engine/(\S+)", workflow))
        self.assertNotIn("_internal/models/ner_mini_zh/model_quantized.onnx", required,
                         "桌面安装包已改为按需下载模型，不能再断言包内必须有模型")

    def test_every_release_asserted_file_is_produced_by_the_spec(self):
        """`release.yml` 断言“包里必须有”的文件，spec 必须真的产出它。

        为什么单钉一条：两处清单是**手写**的，分属两个文件、不同时间由不同人维护。
        2026-10-04 实测：`inspection.py` / `protocol_contracts.py` 已加进 release.yml 的
        断言与 `test_release_build.PACKAGE_ENTRIES`，**唯独 spec 的 datas 没加** ——
        本地门禁全绿，产物里却没有这两个文件，发版时那一步断言会把整条流水线拦下
        （拦下已是最好的结果；若哪天断言被弱化，就是打包实例 ImportError）。
        这条把「断言」与「构建输入」钉在一起：只改一边必红。
        """
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        required = set(re.findall(r"resources/engine/(\S+)", workflow))
        self.assertIn("_internal/transparent.py", required,
                      "解析不到 release.yml 的包内容断言（workflow 格式变了？请同步这条）")
        shipped = self._shipped_under_internal()

        def produced(path):
            return path in shipped or any(
                path.startswith(d) for d in shipped if d.endswith("/"))

        missing = sorted(
            "_internal/" + p[len("_internal/"):] for p in required
            if p.startswith("_internal/") and not produced(p))
        self.assertEqual(missing, [],
                         "release.yml 断言这些文件必须在包里，但 spec 的 datas 产不出它们："
                         "%s（本地门禁看不出来，发版那步会直接红）" % missing)

    def test_backports_zstd_is_explicitly_listed(self):
        """`backports.zstd` 必须显式在 hiddenimports 里（命名空间包，2026-11-05）。

        body_buffer 顶层 `from backports import zstd`（与 mitmproxy 12.3.1 同库同
        语义），而 `backports` 是命名空间包：PyInstaller 对命名空间包内模块的
        静态分析靠不住（与 selfcheck 同类的「分析器运气」问题）。打包态缺了它，
        表现是**所有压缩响应解码失败**而不是启动报错 —— 静默失灵，比崩溃难查。
        """
        src = self._spec_source()
        self.assertIn("'backports.zstd'", src,
                      "hiddenimports 里没有 'backports.zstd'（打包态压缩响应解码会整条失效）")

    def test_selfcheck_is_explicitly_listed(self):
        """`selfcheck` 必须**显式**在 hiddenimports 里（0.6.0 漏过一次）。

        它由 panel 在函数内懒加载，且被三处调用点包在 try 里 —— 万一打包态缺它，
        表现是"自检点了没反应"而不是报错。所以即使导入闭包能覆盖它，也要求显式列出。
        """
        src = self._spec_source()
        self.assertRegex(src, r"hiddenimports[\s\S]{0,800}?'selfcheck'",
                         "hiddenimports 里没有 'selfcheck'（0.6.0 新增模块漏登记过）")

    def test_visual_redactor_is_explicitly_listed(self):
        """`visual_redactor` 必须显式在 hiddenimports 里（图片多模态脱敏）。

        与 `selfcheck` 同一个风险面：panel 在函数内懒加载、且调用点包在 try 里，
        打包态缺了它不会崩，只会表现成「开关开了但图片一律阻断
        （`visual_redactor_unavailable`）」—— 用户看到的是一场功能失灵，
        而本地门禁与源码态完全正常。
        """
        src = self._spec_source()
        head, _, rest = src.partition("hiddenimports =")
        block = rest.split("\n# PyInstaller expects")[0]
        self.assertIn("'visual_redactor'", block,
                      "hiddenimports 里没有 'visual_redactor'（图片脱敏打包后会整条失效）")

    def test_certifi_is_explicitly_bundled(self):
        """`certifi` 模块与根证书数据文件必须显式收集（`combined-ca.pem` 依赖它）。"""
        src = self._spec_source()
        self.assertIn("'certifi'", src, "hiddenimports 里缺少 'certifi'")
        self.assertIn("collect_data_files('certifi')", src, "datas 里缺少 collect_data_files('certifi')")

    def _spec_excludes(self):
        """用 AST 精确解析 spec 中 `Analysis(..., excludes=[...])` 的字面量列表。"""
        tree = ast.parse(self._spec_source())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Analysis":
                for kw in node.keywords:
                    if kw.arg == "excludes":
                        return list(ast.literal_eval(kw.value))
        raise AssertionError("未能在 spec 的 Analysis(...) 中解析到 excludes 列表")

    def test_mitmproxy_startup_import_closure_not_excluded(self):
        """mitmdump 启动链的「模块级裸 import 闭包」绝不能命中 `excludes`。

        2026-12-31 实测连环事故（源码态永远绿、仅冻结态启动崩溃）：
        瘦身把 `mitmproxy.addons.onboardingapp` 和 `ldap3` 塞进 `excludes`
        （excludes 优先级高于 hiddenimports），但默认 addon 加载链：
          addons/__init__.py → onboarding.py（模块级 from ...onboardingapp import app）
                           → proxyauth.py（模块级 import ldap3）
        均顶层裸依赖它们。`onboardingapp` 因数据目录被 collect_data_files 保留而代码被排除，
        退化为 namespace package 报 `ImportError: cannot import name 'app' (unknown location)`；
        修掉它后下一个 `proxyauth` 会继续报 `ModuleNotFoundError: No module named 'ldap3'`。

        判据精确建模「模块被 import 时会执行的 import」：
        - 不进入函数体 / 类体（运行时懒加载，如 mitmweb() 里的 tools.web）；
        - 跳过 `if TYPE_CHECKING:` 与 `if __name__ == "__main__":` 维护块（如 emoji.py 尾部的抓表脚本）；
        - `try/except` 内 import 视为有保护的可选依赖，不判为必崩；
        - 已被 `excludes` 排除的 mitmproxy 子树不再向下展开（打包态不会执行其代码）；
        - 仅用文件系统路径定位 mitmproxy 内部模块源码，不执行 import 避免副作用。
        """
        excludes = self._spec_excludes()
        self.assertTrue(all(isinstance(e, str) for e in excludes),
                        "spec excludes 必须全部是字符串字面量")
        excl_set = set(excludes)

        def excl_hit(mod):
            parts = mod.split(".")
            for i in range(1, len(parts) + 1):
                pref = ".".join(parts[:i])
                if pref in excl_set:
                    return pref
            return None

        import mitmproxy  # 仅读取开发机安装目录路径

        site_root = Path(mitmproxy.__file__).resolve().parent.parent

        def find_local_file(mod):
            base = site_root.joinpath(*mod.split("."))
            init_py = base / "__init__.py"
            if init_py.is_file():
                return init_py, True
            py = base.with_suffix(".py")
            if py.is_file():
                return py, False
            return None, False

        def module_level_imports(py_path, cur_mod, is_pkg):
            t = ast.parse(py_path.read_text(encoding="utf-8", errors="replace"))
            results = []

            def visit(node, guarded):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    return
                if isinstance(node, ast.If):
                    test_src = ast.unparse(node.test)
                    if test_src in ("TYPE_CHECKING", "typing.TYPE_CHECKING") or "__name__" in test_src:
                        for o in node.orelse:
                            visit(o, guarded)
                        return
                    for o in node.body + node.orelse:
                        visit(o, guarded)
                    return
                if isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
                    for o in node.body:
                        visit(o, True)
                    for h in node.handlers:
                        for o in h.body:
                            visit(o, True)
                    for o in node.orelse + node.finalbody:
                        visit(o, guarded)
                    return
                if isinstance(node, ast.Import):
                    for a in node.names:
                        results.append((a.name, guarded))
                    return
                if isinstance(node, ast.ImportFrom):
                    if node.level == 0:
                        base = node.module or ""
                    else:
                        pkg_parts = cur_mod.split(".") if is_pkg else cur_mod.split(".")[:-1]
                        keep = len(pkg_parts) - (node.level - 1)
                        base_parts = pkg_parts[:max(0, keep)]
                        if node.module:
                            base_parts += node.module.split(".")
                        base = ".".join(base_parts)
                    if base:
                        results.append((base, guarded))
                    for a in node.names:
                        if a.name != "*":
                            cand = (base + "." if base else "") + a.name
                            results.append((cand, guarded))
                    return
                for child in ast.iter_child_nodes(node):
                    visit(child, guarded)

            for stmt in t.body:
                visit(stmt, False)
            return results

        queue = [
            "mitmproxy.tools.main",
            "mitmproxy.tools.dump",
            "mitmproxy.master",
            "mitmproxy.addons",
        ]
        visited = set()
        bad = []
        while queue:
            mod = queue.pop(0)
            if mod in visited or not (mod == "mitmproxy" or mod.startswith("mitmproxy.")):
                continue
            visited.add(mod)
            f, is_pkg = find_local_file(mod)
            if f is None:
                continue
            for target, guarded in module_level_imports(f, mod, is_pkg):
                hit = excl_hit(target)
                if hit:
                    # 过滤 `from pkg import attr` 中把普通函数/常量名拼成子模块的假阳性：
                    # 对 mitmproxy.* 仅当 target 对应真实子模块文件、或其父包（非 attr）命中排除时才算冲突
                    real = True
                    if target.startswith("mitmproxy."):
                        tf, _ = find_local_file(target)
                        if tf is None and not excl_hit(".".join(target.split(".")[:-1])):
                            real = False
                    if real:
                        if guarded:
                            continue  # try 块内保护性导入允许降级
                        bad.append("%s -> %s (excluded by %s)" % (mod, target, hit))
                if target.startswith("mitmproxy.") and target not in visited and not excl_hit(target):
                    tf, _ = find_local_file(target)
                    if tf is not None:
                        queue.append(target)

        self.assertGreater(len(visited), 50, "闭包模块数异常少（解析逻辑可能失效导致假绿）")
        self.assertEqual(sorted(set(bad)), [],
                         "mitmdump 启动链的模块级裸 import 命中了 spec excludes，"
                         "打包后代理必崩（源码态看不出来）：%s" % sorted(set(bad)))

        # onboardingapp 同时不能被 spec 的 hiddenimports 过滤函数 `_is_mitm_tool_ui` 滤掉
        tree = ast.parse(self._spec_source())
        prefixes = ()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "_is_mitm_tool_ui":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "startswith":
                        prefixes = tuple(ast.literal_eval(sub.args[0]))
        self.assertTrue(prefixes, "未能解析 _is_mitm_tool_ui 的前缀过滤规则（spec 格式变了？请同步断言）")
        self.assertFalse("mitmproxy.addons.onboardingapp".startswith(prefixes),
                         "_is_mitm_tool_ui 前缀过滤误伤了 mitmproxy.addons.onboardingapp")


if __name__ == "__main__":
    unittest.main()
