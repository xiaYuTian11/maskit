"""桌面壳「托盘闲置释放界面」链路契约测试（源码 AST / 结构静态核验）。

防止后续改动把以下红线改回去：
1. 所有唤起入口（托盘菜单「显示窗口」、托盘左键单击、单实例重复启动回调、macOS Reopen）
   统一走 `ensure_main_window(app)`，不能退回 `if let Some(w) = app.get_webview_window("main")`
   ——否则窗口被闲置销毁后会出现「点托盘图标/双击桌面图标没反应」；
2. `ensure_main_window` 在窗口不存在时必须真正重建（`build_main_window_sync`），
   且重建优先读取合并平台覆盖后的 `app.config().app.windows` 中的 `"main"` 配置
   （保留 Windows `decorations:false` 无边框外观）；
3. 闲置销毁使用 `WebviewWindow::destroy()`（不触发 `CloseRequested` 的强销毁），
   而不是会再次触发关窗拦截 `hide_to_tray` 的 `close()`；
4. `.run(...)` 事件循环拦截 `RunEvent::ExitRequested` 中 `code.is_none()` 的被动退出
   （最后一个窗口销毁不导致托盘网关和 Python 引擎退出）；
5. 配置默认值与归一化（默认开启、10 分钟，分钟数钳制 1..120）。
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tests"))

LIB_RS = ROOT / "src-tauri" / "src" / "lib.rs"


class WindowIdleReleaseRustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = LIB_RS.read_text(encoding="utf-8")

    def _fn_body(self, name):
        marker = f"fn {name}("
        idx = self.src.find(marker)
        self.assertNotEqual(idx, -1, f"lib.rs 缺少函数 {name}")
        # 从函数声明后第一个 '{' 起做花括号配对（跳过字符串字面量干扰的简易处理：
        # 本测试目标函数体内含少量字符串但花括号均成对，采用平衡计数即可）
        brace_start = self.src.find("{", idx)
        depth = 0
        for i in range(brace_start, len(self.src)):
            ch = self.src[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return self.src[idx : i + 1]
        self.fail(f"函数 {name} 花括号未闭合")

    def test_all_wake_entrypoints_use_ensure_main_window(self):
        # 单实例回调
        si_idx = self.src.find("tauri_plugin_single_instance::init(")
        self.assertNotEqual(si_idx, -1)
        self.assertIn("ensure_main_window(app)", self.src[si_idx : si_idx + 220])

        # 托盘菜单 "show" 分支
        menu_idx = self.src.find('match id {\n        "show" => {')
        self.assertNotEqual(menu_idx, -1)
        self.assertIn("ensure_main_window(app)", self.src[menu_idx : menu_idx + 120])

        # 非 Linux 托盘左键 Up 分支
        tray_idx = self.src.find("tray.app_handle()")
        self.assertNotEqual(tray_idx, -1)
        self.assertIn("ensure_main_window(app)", self.src[tray_idx : tray_idx + 120])

    def test_ensure_main_window_rebuilds_with_platform_config(self):
        body = self._fn_body("ensure_main_window")
        self.assertIn("build_main_window_sync", body)
        self.assertIn("show_and_focus", body)

        build_body = self._fn_body("build_main_window_sync")
        self.assertIn("app", build_body)
        self.assertIn(".config()", build_body)
        self.assertIn(".windows", build_body)
        self.assertIn('c.label == "main"', build_body)
        self.assertIn("WebviewWindowBuilder::from_config(app, c)", build_body)
        # 外接屏拔掉后防止恢复到屏幕外
        self.assertIn("position_on_any_monitor", build_body)

    def test_idle_destroy_uses_destroy_and_preserves_exit(self):
        self.assertIn("cur.destroy()", self.src)
        self.assertIn("RunEvent::ExitRequested", self.src)
        exit_idx = self.src.rfind("RunEvent::ExitRequested { code, api, .. } => {")
        self.assertNotEqual(exit_idx, -1, "未找到 ExitRequested 代码分支")
        seg = self.src[exit_idx : exit_idx + 240]
        self.assertIn("code.is_none()", seg)
        self.assertIn("api.prevent_exit()", seg)
        # 闲置释放守护线程确实在 setup 中启动
        self.assertIn("ui_idle_reaper_loop(app_idle)", self.src)

    def test_show_and_focus_win32_placement_and_main_thread_order(self):
        body = self._fn_body("show_and_focus")
        # 必须先 show 再 unminimize：隐藏态 unminimize 会被 tao 判定无变化而跳过
        self.assertLess(
            body.index("let _ = w.show();"),
            body.index("let _ = w.unminimize();"),
            "show_and_focus 必须先 w.show() 再 w.unminimize()",
        )
        self.assertIn("win32_normalize_placement(w)", body)

        norm = self._fn_body("win32_normalize_placement")
        self.assertIn("SetWindowPlacement", norm)
        self.assertIn("SW_SHOWNORMAL", norm)
        self.assertIn("SW_SHOWMAXIMIZED", norm)

        disp = self._fn_body("dispatch_show_and_focus")
        self.assertIn("main_thread_id()", disp)
        self.assertIn("run_on_main_thread", disp)

        # 后台非主线程重建路径必须在主线程闭包内同时完成 build 与 show_and_focus
        ensure = self._fn_body("ensure_main_window")
        self.assertIn("build_main_window_sync(&handle)", ensure)
        self.assertIn("show_and_focus(&w)", ensure)
        self.assertNotIn("rx.recv_timeout", ensure)


class WindowIdleReleaseConfigTests(unittest.TestCase):
    def test_config_defaults_and_normalization(self):
        import panel

        d = panel.default_config()
        self.assertIs(d["ui_idle_release"], True)
        self.assertEqual(d["ui_idle_release_minutes"], 10)
        self.assertEqual(d["ocr_idle_release_s"], 600)

        example = json.loads(
            (ROOT / "engine" / "config.example.json").read_text(encoding="utf-8")
        )
        self.assertIs(example["ui_idle_release"], True)
        self.assertEqual(example["ui_idle_release_minutes"], 10)
        self.assertEqual(example["ocr_idle_release_s"], 600)

        # 用户显式写 false 时保留 false（Rust 端据此完全关闭闲置释放）
        n = panel.normalize_config({"ui_idle_release": False, "ui_idle_release_minutes": 0}, [])
        self.assertIs(n["ui_idle_release"], False)
        self.assertEqual(n["ui_idle_release_minutes"], 1)

    def test_draft_helper_avoids_sensitive_fields(self):
        src = (ROOT / "frontend" / "src" / "lib" / "draft.ts").read_text(encoding="utf-8")
        self.assertIn("localStorage", src)
        self.assertIn("restoreLastRoute", src)
        self.assertIn("rememberLastRoute", src)
        # 草稿 key 仅由调用方显式传入白名单字符串；检查 Settings 接入点非凭据字段
        settings_src = (ROOT / "frontend" / "src" / "pages" / "Settings.tsx").read_text(encoding="utf-8")
        self.assertIn("useDraftState('settings.advQuery'", settings_src)
        self.assertIn("useDraftState('settings.newExcludeHost'", settings_src)
        self.assertNotIn("useDraftState('settings.demoApiKey'", settings_src)
        self.assertNotIn("useDraftState('settings.testApiKey'", settings_src)


if __name__ == "__main__":
    unittest.main()
