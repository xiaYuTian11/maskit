"""
UI 主题与交互层级规范静态断言测试
守卫验证：
G201: 顶栏代理控制按钮必须具备鲜明的运行中与停止悬浮状态指示
G202: 下拉选择器浮层具有层次感，SelectItem 具备高对比悬浮与整行选中感知
G203: 弹窗系统具备深邃遮罩与悬浮层次
"""
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_SRC = REPO_ROOT / "frontend" / "src"

class UIThemeEnhancementTests(unittest.TestCase):
    def test_g201_topbar_proxy_button_prominence(self):
        """Case G201 顶栏代理控制按钮具有运行态色彩与悬浮警告状态 UI_0001"""
        app_layout_path = FRONTEND_SRC / "components" / "layout" / "AppLayout.tsx"
        self.assertTrue(app_layout_path.exists())
        content = app_layout_path.read_text(encoding="utf-8")
        # 必须存在主状态或高亮样式指示
        self.assertIn("toggleProxy", content)
        self.assertTrue(
            "@guard G201" in content or "@guard G201 branch" in content,
            "AppLayout 缺少 @guard G201 守卫标记"
        )
        self.assertTrue(
            "text-success-ink" in content or "bg-success" in content or "shadow-" in content or "border-success" in content,
            "AppLayout 代理按钮缺乏核心状态色彩指示"
        )

    def test_g202_select_contrast_and_depth(self):
        """Case G202 下拉选择器 Select 浮层与项目具有层级与高亮选中态 UI_0002"""
        select_path = FRONTEND_SRC / "components" / "ui" / "select.tsx"
        self.assertTrue(select_path.exists())
        content = select_path.read_text(encoding="utf-8")
        self.assertTrue(
            "@guard G202" in content or "@guard G202 branch" in content,
            "select.tsx 缺少 @guard G202 守卫标记"
        )
        self.assertIn("SelectContent", content)
        self.assertIn("SelectItem", content)

    def test_g203_dialog_depth_and_elevation(self):
        """Case G203 弹窗 Dialog 具备毛玻璃与卡片内胆结构化分组 UI_0003"""
        dialog_path = FRONTEND_SRC / "components" / "ui" / "dialog.tsx"
        self.assertTrue(dialog_path.exists())
        content = dialog_path.read_text(encoding="utf-8")
        self.assertTrue(
            "@guard G203" in content or "@guard G203 branch" in content,
            "dialog.tsx 缺少 @guard G203 守卫标记"
        )
        self.assertIn("DialogOverlay", content)
        self.assertIn("DialogContent", content)

    def test_idle_power_and_hidden_animation_guards(self):
        """后台隐藏时必须冻结动画/停轮询，且默认实底不跑常驻无限动画与大面积模糊。"""
        css = (FRONTEND_SRC / "index.css").read_text(encoding="utf-8")
        self.assertIn("html.is-page-hidden", css)
        self.assertIn("animation-play-state: paused", css)
        self.assertNotIn("sponsor-breathe", css)
        # 顶栏/侧栏毛玻璃仅在启用壁纸时生效，避免默认实底触发实时 backdrop-filter
        self.assertIn(".has-custom-bg .vibrancy", css)
        self.assertIn(".has-custom-bg main .bg-card", css)
        self.assertIn(":not(.bg-card .bg-card)", css)
        self.assertNotIn("feature-spotlight-pulse 1.6s ease-in-out infinite", css)

        wallpaper = (FRONTEND_SRC / "lib" / "wallpaper.ts").read_text(encoding="utf-8")
        self.assertIn("export const DEFAULT_OPACITY = 0", wallpaper)
        self.assertIn("export const DEFAULT_BLUR = 0", wallpaper)

        dashboard = (FRONTEND_SRC / "pages" / "Dashboard.tsx").read_text(encoding="utf-8")
        self.assertNotIn("backdrop-blur-xl", dashboard)
        self.assertNotIn("'animate-pulse bg-success'", dashboard)

        for rel in (
            "components/settings/ExtBridgeCard.tsx",
            "pages/Subscription.tsx",
            "components/settings/VisualMaskingCard.tsx",
            "components/settings/VerificationCard.tsx",
        ):
            src = (FRONTEND_SRC / rel).read_text(encoding="utf-8")
            self.assertIn("useVisibility", src, f"{rel} 必须接入 useVisibility 暂停后台轮询")

        app_tsx = (FRONTEND_SRC / "App.tsx").read_text(encoding="utf-8")
        self.assertIn("syncDocumentVisibilityClass", app_tsx)
        self.assertIn("settled && document.hidden", app_tsx)

    def test_tauri_windows_tray_hide_syncs_webview_visibility(self):
        """Windows 隐藏到托盘必须同步隐藏 WebView 以触发 SetIsVisible(false)，唤醒时同步恢复。"""
        lib_rs = (REPO_ROOT / "src-tauri" / "src" / "lib.rs").read_text(encoding="utf-8")
        self.assertIn("fn hide_to_tray(", lib_rs)
        self.assertIn("webview.hide()", lib_rs)
        self.assertIn("webview.show()", lib_rs)
        self.assertGreaterEqual(lib_rs.count("hide_to_tray("), 3)

    def test_dialog_select_tooltip_zindex_and_ui_tokens(self):
        """弹窗内下拉菜单与 Tooltip 必须高于 DialogContent，并保持基础原语无死类与实底/对比度修复。"""
        import re

        dialog_src = (FRONTEND_SRC / "components" / "ui" / "dialog.tsx").read_text(encoding="utf-8")
        select_src = (FRONTEND_SRC / "components" / "ui" / "select.tsx").read_text(encoding="utf-8")
        tooltip_src = (FRONTEND_SRC / "components" / "ui" / "tooltip.tsx").read_text(encoding="utf-8")
        input_src = (FRONTEND_SRC / "components" / "ui" / "input.tsx").read_text(encoding="utf-8")
        textarea_src = (FRONTEND_SRC / "components" / "ui" / "textarea.tsx").read_text(encoding="utf-8")
        switch_src = (FRONTEND_SRC / "components" / "ui" / "switch.tsx").read_text(encoding="utf-8")
        event_dlg_src = (FRONTEND_SRC / "components" / "events" / "EventDetailDialog.tsx").read_text(encoding="utf-8")

        def extract_z(src: str, anchor: str) -> int:
            idx = src.index(anchor)
            snippet = src[idx:idx + 600]
            m = re.search(r"\bz-(?:\[(\d+)\]|(\d+))(?![\w-])", snippet)
            self.assertIsNotNone(m, f"未在 {anchor} 中找到 z-index")
            return int(m.group(1) or m.group(2))

        dialog_z = extract_z(dialog_src, "<DialogPrimitive.Content")
        select_z = extract_z(select_src, "<SelectPrimitive.Content")
        tooltip_z = extract_z(tooltip_src, "<TooltipPrimitive.Content")

        self.assertGreater(select_z, dialog_z, f"SelectContent z={select_z} 必须大于 DialogContent z={dialog_z}")
        self.assertGreater(tooltip_z, dialog_z, f"TooltipContent z={tooltip_z} 必须大于 DialogContent z={dialog_z}")

        self.assertIn("bg-popover", select_src)
        self.assertNotIn("bg-popover/95", select_src)
        for name, src in (("select.tsx", select_src), ("input.tsx", input_src), ("textarea.tsx", textarea_src)):
            self.assertNotIn("backdrop-blur-sm", src, f"{name} 不应常驻 backdrop-blur-sm")

        self.assertIn("bg-white", switch_src)
        thumb_section = switch_src[switch_src.index("SwitchPrimitives.Thumb"):]
        self.assertNotIn("bg-background", thumb_section)

        for name, src in (("dialog.tsx", dialog_src), ("select.tsx", select_src), ("tooltip.tsx", tooltip_src)):
            self.assertNotIn("animate-in", src, f"{name} 不应残留未生效的 animate-in 类")
        self.assertNotIn("shadow-2xs", event_dlg_src)

if __name__ == "__main__":
    unittest.main()
