# -*- mode: python ; coding: utf-8 -*-
"""数据面具 Maskit 引擎 sidecar PyInstaller spec（Tauri 版）。

入口 engine_entry.py（复刻 app.py 的自启/fallback 逻辑，方案 §4.11）。
产物：dist_engine/MaskitEngine/（onedir，exe + _internal），整体携带进
Tauri resources/engine/。

与旧 shield.spec（app.py 入口，pywebview 壳）的区别：
- 排除 webview/pystray/templates（前端资产与托盘由 Tauri 壳承担）
- console=False：无控制台窗口；mitmdump 子进程黑框由 panel.py:1508 的
  CREATE_NO_WINDOW 保证（已核查）
"""
from PyInstaller.utils.hooks import collect_submodules, collect_data_files

import os
import sys
from pathlib import Path

spec_dir = Path(globals().get("SPECPATH") or globals().get("__file__") or (Path.cwd() / "engine")).resolve()
ENGINE_DIR = spec_dir if spec_dir.name == "engine" else (spec_dir / "engine")
ROOT_DIR = ENGINE_DIR.parent

# mitmproxy 动态 import 较多，必须收集全部子模块。
# 轻量包只使用 mitmdump（tools.dump / tools.main）与核心代理库：
# tools.web 拖入 argon2 / tornado web 模板，tools.console 拖入 urwid / publicsuffix2 终端界面，
# 均为产品从不调用的死重（已用冻结冒烟验证代理面、控制面、NER 与 PDF/Office 文件脱敏）。
def _is_mitm_tool_ui(mod_name):
    return mod_name.startswith(("mitmproxy.tools.web", "mitmproxy.tools.console"))


mitmproxy_hidden = [m for m in collect_submodules('mitmproxy') if not _is_mitm_tool_ui(m)]
mitmproxy_data = [
    entry for entry in collect_data_files('mitmproxy')
    if not any(part in str(entry[0]).replace('\\', '/') for part in ('/tools/web/', '/tools/console/'))
]
certifi_data = collect_data_files('certifi')

hiddenimports = (
    mitmproxy_hidden
    + [
        'flask',
        'shield_defaults',
        'event_store',
        'transparent',
        # WS 协议状态机：transparent.py 模块级 import；与 datas 同步（见下）。
        'ws_protocol',
        'connection_policy',
        'mitm_transport_adapter',
        'panel',
        # 文件脱敏工作台（2026-11-24）：panel 全部在函数内懒加载它们，
        # 且 file_visual 进一步懒加载 OCR/PDF 依赖。按 selfcheck 的同类教训显式枚举，
        # 避免打包态「页面在、接口 500」这种只在用户机器上出现的缺模块。
        'file_workbench',
        'file_carriers',
        'file_visual',
        'file_job_store',
        'credential_labels',
        'onboarding',
        # 与 datas 同步：transparent.py（被 mitmdump 当脚本加载）在模块级 import 它们，
        # 而它靠 PYTHONPATH 指向 _BUNDLE_ROOT 找文件，打进 PYZ 的 import 未必够得着。
        # 两者必须同进 datas：漏了 datas 但只有 hiddenimports 时，产物里没有明文文件，
        # 而 release.yml 的「Assert packaged engine contents」会因此把发版拦下（已实测）。
        'inspection',
        'zh_names',
        'protocol_contracts',
        'audit_signals',
        'audit_engine',
        'ner_engine',
        'ner_rpc',
        # 0.6.0 新增（一键自检）：panel.py 里是**函数内**懒加载 `import selfcheck`，
        # 且三处调用点都包在 try 里 —— 万一打包态缺它，表现是“点了自检没反应”
        # 而不是报错（分析器的运气不能当保证）。tests/test_engine_packaging.py 锁这条。
        'selfcheck',
        'body_buffer',
        # body_buffer 顶层 `from backports import zstd`（与 mitmproxy 12.3.1 同库
        # 同语义）：`backports` 是命名空间包，PyInstaller 对命名空间包内模块的
        # 静态分析历来靠不住（与 selfcheck 同类「分析器运气」问题），显式列出。
        'backports.zstd',
        # 图片多模态脱敏：panel 在函数内懒加载 `import visual_redactor`，
        # 缺它时表现是「开关开了但图片一律阻断」（pillow_missing/unavailable），
        # 而不是崩——和 selfcheck 同一类“分析器运气”问题，所以显式列出。
        # Pillow 本身由这个模块的顶层 import 带进包（excludes 里没有 PIL）。
        'visual_redactor',
        # PDF 载体脱敏：同上（懒加载 + 缺它时表现是 pdf_dependency_missing）。
        'pdf_redactor',
        # 本地 OCR 引擎与实体定位：panel/visual_redactor 懒加载，显式枚举防分析器漏
        'ocr_engine',
        'locator',
        # 可选 OCR 组件的下载/校验/自检/回滚（panel 的 /api/ocr/runtime/*）
        'ocr_runtime',
        # C1 上游传输接管：transparent.py 在模块级 import upstream_retry，又在
        # `_c1_ensure_started()` 里懒加载 upstream_sidecar。两者原先都不在 spec 里
        # （全靠分析器捞），datas 也缺——打包态一旦捞不到，症状是「takeover 开了却
        # 从不生效」，日志里只留一行被吞掉的 ImportError。
        'upstream_retry',
        'upstream_sidecar',
        'credential_labels',
        'onnxruntime',
        'tokenizers',
        # mitmdump 命令行入口：安装包不含 mitmdump.exe，引擎要自己当 mitmdump 跑
        # （engine_entry._run_as_mitmdump）。漏了它 = 干净机器上代理永远起不来。
        'mitmproxy.tools.main',
        'mitmproxy.tools.dump',
        # mitmproxy 某些运行路径动态依赖 unittest（截图报错 No module named 'unittest'）
        # PyInstaller 分析遗漏时会在打包机正常、用户机启动代理失败。
        'unittest',
        # 原生加速内核 ctypes 加载器与低配资源画像（transparent/zh_names 动态或回退导入）
        'native_core',
        'resource_profile',
        # 官方订阅通道 combined-ca.pem 合并标准 Mozilla 根证书束
        'certifi',
    ]
)

# PyInstaller expects the native icon format for each host. Linux does not need an
# application icon for the sidecar; passing the Windows ICO there causes a noisy
# conversion warning and can fail on builders without Pillow image plugins.
if sys.platform == "win32":
    bundle_icon = str(ROOT_DIR / "src-tauri/icons/icon.ico")
elif sys.platform == "darwin":
    bundle_icon = str(ROOT_DIR / "src-tauri/icons/icon.icns")
else:
    bundle_icon = None

def _skill_bundle(root_dir):
    """占位符 Skill 包（agent-bundle/maskit-placeholders）随引擎分发。

    面板的 `GET /api/skill/bundle` 直接把它打成 zip 给用户下载，所以它必须在产物里：
    装到 Program Files 的用户拿不到仓库文件，而这份契约是「模型看到占位符怎么用」的
    唯一来源（缺了它，模型会自己发明规则）。

    与随包分发的模型资源不同：本目录已入库，缺它就是打包事故，
    必须让构建当场失败而不是出一个「面板下载按钮 500」的包。
    """
    bundle = root_dir / 'agent-bundle' / 'maskit-placeholders'
    for name in ('contract.md', 'SKILL.md', 'templates/AGENTS.snippet.md'):
        if not (bundle / name).is_file():
            raise SystemExit('Missing placeholder skill bundle file: %s' % (bundle / name))
    return [(str(bundle), 'skill_bundle')]


datas = (
    mitmproxy_data
    + certifi_data
    # 这几个必须以**明文源文件**随包分发：transparent.py 是被 mitmdump 当脚本加载的，
    # 它在自己的模块空间里 import 下面几个，靠 PYTHONPATH 指向 _BUNDLE_ROOT 才找得到，
    # 打进 PYZ 它够不着。代价是引擎规则对用户可见——这是架构决定的，改不了。
    + [(str(ENGINE_DIR / 'transparent.py'), '.')
       , (str(ENGINE_DIR / 'ws_protocol.py'), '.')
       , (str(ENGINE_DIR / 'connection_policy.py'), '.')
       , (str(ENGINE_DIR / 'body_buffer.py'), '.')
       , (str(ENGINE_DIR / 'mitm_transport_adapter.py'), '.')
       , (str(ENGINE_DIR / 'shield_defaults.py'), '.')
       , (str(ENGINE_DIR / 'credential_labels.py'), '.')
       , (str(ENGINE_DIR / 'upstream_retry.py'), '.')
       , (str(ENGINE_DIR / 'upstream_sidecar.py'), '.')
       , (str(ENGINE_DIR / 'event_store.py'), '.')
       , (str(ENGINE_DIR / 'onboarding.py'), '.')
       , (str(ENGINE_DIR / 'inspection.py'), '.')
       , (str(ENGINE_DIR / 'zh_names.py'), '.')
       , (str(ENGINE_DIR / 'protocol_contracts.py'), '.')
       , (str(ENGINE_DIR / 'audit_signals.py'), '.')
       , (str(ENGINE_DIR / 'audit_engine.py'), '.')
       , (str(ENGINE_DIR / 'ner_engine.py'), '.')
       , (str(ENGINE_DIR / 'ner_rpc.py'), '.')
       # 图片 OCR 脱敏：`transparent.py` 在 `_mask_tree` 的叶子处理里懒加载它，
       # 而 transparent 是被 mitmdump 当**脚本**加载的（靠 PYTHONPATH 指向
       # `_BUNDLE_ROOT` 找同级明文文件），打进 PYZ 它够不着。
       # `tests/test_engine_packaging.py::test_transparent_import_closure_is_shipped_as_source`
       # 钉住这条：漏了就是「打包态图片不脱敏，而源码态完全正常」。
       , (str(ENGINE_DIR / 'visual_redactor.py'), '.')
       # 图片脱敏的定位与本地 OCR 引擎：同样是 transparent 的导入闭包成员
       # （visual_redactor 顶层 import locator，函数内懒加载 ocr_engine），
       # mitmdump 以脚本方式加载时只能从同级明文文件解析到它们。
       , (str(ENGINE_DIR / 'locator.py'), '.')
       , (str(ENGINE_DIR / 'ocr_engine.py'), '.')
       # 可选 OCR 组件的下载/校验/自检（ocr_engine 懒加载它注入 sys.path）
       , (str(ENGINE_DIR / 'ocr_runtime.py'), '.')
       , (str(ENGINE_DIR / 'native_core.py'), '.')
       , (str(ENGINE_DIR / 'resource_profile.py'), '.')
       , (str(ENGINE_DIR / 'config.example.json'), '.')]
    # 本地 NER 模型（98MB）**不再随包分发**（0.25 起）：桌面安装包改为按需下载，
    # 用户首次开启语义识别时下载到 %APPDATA%/Maskit/ner-models/ner_mini_zh。
    # 老版本升级残留的内置模型由 ner_engine 启动时一次性迁移，不丢能力。
    # OCR 重依赖（cv2 / rapidocr_onnxruntime，约 200MB）由已有 OCR 组件下载器
    # （ocr_runtime，%APPDATA%/Maskit/ocr-runtime）提供，主包不再携带（见 excludes）。
    # 打包前端静态构建产物（若存在），支持在浏览器直接访问引擎端口展现 WebUI/登录页
    + ([(str(ROOT_DIR / 'frontend' / 'dist'), 'web_dist')] if (ROOT_DIR / 'frontend' / 'dist').exists() else [])
    # 占位符 Skill 包：面板 /api/skill/bundle 的数据源（见 _skill_bundle）
    + _skill_bundle(ROOT_DIR)
)

def _native_binaries():
    """原生加速内核 cdylib（crates/maskit-core，由构建脚本在 PyInstaller 前 cargo build --release）。

    目标目录 `'.'`：PyInstaller 6 onedir 会落到 `_internal/<libname>`，
    `native_core._candidate_paths()` 显式覆盖 `_internal` 与 `sys._MEIPASS`。
    若构建前未编译（如开发者直接手动跑 PyInstaller），返回空列表不阻塞打包，
    运行时自动回退纯 Python；正式构建入口（build.sh / build.ps1 / release.yml）
    均在 PyInstaller 前构建并断言产物存在。
    """
    name = ('maskit_core.dll' if sys.platform == 'win32'
            else 'libmaskit_core.dylib' if sys.platform == 'darwin'
            else 'libmaskit_core.so')
    tdir = ROOT_DIR / 'crates' / 'maskit-core' / 'target'
    for profile in ('release', 'debug'):
        p = tdir / profile / name
        if p.is_file():
            return [(str(p), '.')]
    return []


a = Analysis(
    [str(ENGINE_DIR / 'engine_entry.py')],
    pathex=[str(ENGINE_DIR), str(ROOT_DIR)],
    binaries=_native_binaries(),
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['tkinter', 'pytest', 'webview', 'pystray',
              # OCR 按需组件依赖（约 200MB）：桌面端由 ocr_runtime 下载器装进数据目录，
              # 主包只保留 onnxruntime / numpy / tokenizers（NER 推理需要）。
              # 不排除的话 PyInstaller 会顺着 ocr_engine 的懒 import 把 cv2 与
              # rapidocr 整包拖进来（实测 cv2 一项就 137MB，安装包白胖一倍）。
              'cv2', 'rapidocr_onnxruntime',
              'matplotlib', 'PyQt6', 'PyQt6.QtCore', 'PyQt6.QtGui', 'PyQt6.QtWidgets',
              # PyInstaller 的 excludes 是**大小写敏感**的模块名。
              # 原来只写了小写 'ipython'，而实际包名是 IPython —— 排除项形同虚设。
              # 实测 0.1.5 正式包里 IPython 90K、numpy 6.9M、numpy.libs 21M 全都在，
              # 45MB 安装包里有 28MB 是产品一行都不调用的科学计算库
              #（构建环境装了 langchain/transformers/numba 那一堆，它们把 numpy 拖了进来）。
              # 引擎只用 mitmproxy + flask + stdlib。
              # ⚠️ 例外：numpy / tokenizers **不能排除**——本地 NER 引擎依赖
              # onnxruntime（自身强依赖 numpy）与 tokenizers。PyInstaller 的 excludes
              # 优先于 hiddenimports，两者同时存在时正式包会缺依赖，
              # 表现为「装了包、开了 NER，却什么都没识别到」。
              'IPython', 'ipython', 'jedi', 'parso', 'PIL.ImageQt',
              'pandas', 'scipy', 'numba', 'llvmlite',
              'transformers', 'torch', 'huggingface_hub',
              'sklearn', 'sympy', 'notebook', 'jupyter_core', 'zmq',
              # 精简包实测验证的无损排除项：
              # - console/web UI 链残留依赖（urwid/pyreadline3/pythonnet 在 flask.cli 交互 shell 才懒 import）
              # - lxml：engine 的 Office 脱敏走 zipfile + 标准库 xml.etree.ElementTree，pypdf 仅用 xml.etree 回退
              # - pkg_resources：setuptools 旧接口 shim（现代包用 importlib.metadata）
              # - onnxruntime 量化/训练转换工具链子包（推理 runtime 不引用）
              # - test/_pytest：标准库与测试框架自身测试套件
              'tornado', 'urwid', 'wcwidth', 'publicsuffix2',
              'pyreadline3', 'pythonnet', 'clr', 'clr_loader', 'lxml', 'pkg_resources',
              # Tier 1 瘦身（2026-12-31；onboardingapp 与 ldap3 误排除已回滚）：
              # - mitmproxy web/console：堵住 mitmproxy.tools.web/.console 漏网入口（它们仅在
              #   tools/main.py 的 mitmweb()/mitmproxy() 函数体内懒 import，mitmdump 不触发，排除安全）。
              #   ⚠️ 严禁把 mitmproxy.addons.onboardingapp 加进 excludes：默认 addon 加载链
              #   mitmproxy/addons/__init__.py → onboarding.py 顶层 `from ...onboardingapp import app` 必经它；
              #   排除代码而保留数据目录会让它退化为 namespace package，mitmdump 启动即抛
              #   `ImportError: cannot import name 'app' ... (unknown location)`（界面报「引擎异常」）。
              #   ⚠️ 严禁排除 ldap3：同一加载链下一个默认 addon proxyauth.py 顶层无条件 `import ldap3`，
              #   排除后 mitmdump 会紧跟着抛 ModuleNotFoundError。二者由
              #   tests/test_engine_packaging.py 的模块级裸导入闭包守卫测试锁死。
              # - PIL.AvifImagePlugin/_avif/_imagingcms：全仓仅支持 PNG/JPEG/WEBP/BMP/TIFF（7.8 MiB）
              # - Crypto（pycryptodome）：pypdf 已用包内 cryptography，属构建机死冗余（1.7 MiB）
              # - pygments/rich/fontTools/zopfli/bidi/future/setuptools/trio/chardet/requests/
              #   pydoc_data/numpy.{f2py,testing,polynomial,ma}：xref 实证零调用（PYZ 约 6.1 MiB）
              'mitmproxy.tools.web', 'mitmproxy.tools.console',
              'PIL.AvifImagePlugin', 'PIL._avif', 'PIL._imagingcms',
              'Crypto',
              'pygments', 'rich', 'fontTools', 'zopfli', 'bidi',
              'future', 'setuptools', 'trio', 'chardet', 'requests', 'pydoc_data',
              'numpy.f2py', 'numpy.testing', 'numpy.polynomial', 'numpy.ma',
              'onnxruntime.quantization', 'onnxruntime.tools', 'onnxruntime.datasets',
              'onnxruntime.transformers', '_pytest', 'test'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=None,
    noarchive=False,
)

# 二进制层面精简：Windows wheel 的 onnxruntime_pybind11_state.pyd 已静态链入 ORT，
# 不依赖独立的 onnxruntime.dll（17MB+ 重复权重；本机导入表与冻结 NER 冒烟均验证）。
# 严格限定 sys.platform == 'win32'：Linux/macOS 的 .so/.dylib 链接方式不同，绝不跨平台套用。
# _test*.pyd 是 CPython 自带的测试扩展，生产运行不引用。
if sys.platform == "win32":
    _drop_binary_names = {
        'onnxruntime.dll', 'onnxruntime_providers_shared.dll',
        '_testcapi.pyd', '_testlimitedcapi.pyd', '_testinternalcapi.pyd',
        '_avif.cp313-win_amd64.pyd', '_imagingcms.cp313-win_amd64.pyd',
    }
    a.binaries = [
        entry for entry in a.binaries
        if os.path.basename(entry[0]).lower() not in _drop_binary_names
        and not os.path.basename(entry[0]).lower().startswith(('_avif.', '_imagingcms.'))
    ]

pyz = PYZ(a.pure, a.zipped_data, cipher=None)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='MaskitEngine',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    # 关闭 UPX：加壳 DLL 易触发杀软误报且拖慢冷启动内存映射；开启 NSIS Solid LZMA 后体积反而更小。
    upx=False,
    console=False,  # --windowed：sidecar 无窗口
    icon=bundle_icon,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='MaskitEngine',
)
