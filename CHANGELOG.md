# Changelog

本文件记录对用户可见的变更；格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循语义化版本。

每个版本章节的**开头**必须有 `### 更新摘要 / Summary`（中英各一至三条）—— 它会被原样用作用户能看到的「版本介绍」（GitHub Release 首屏与更新弹窗），所以只写用户能感知到的变化，不写实现细节。技术条目写在摘要下面的分节里。

## [0.25.0] - 2027-01-02

### 更新摘要 / Summary

- 界面焕新为液态玻璃 2.0 质感（3 套浅色预设、左侧分类设置页）；桌面安装包体积减少一半到三分之二，本地语义模型改为首次使用时按需下载。
- Liquid Glass 2.0 UI with 3 light presets and a left-rail Settings page; installers shrink by half to two-thirds as the local model moves to first-use download.
- 内存占用大幅下降：两路代理共用一份语义识别服务、闲置自动释放模型与界面内存；内置加速内核让长对话与带图请求更快。
- Memory drops sharply with one shared engine, idle release, and a bundled native core that speeds up long chats and images.
- 代理接入新增 Claude Code 与 Codex 一键脱敏，启用前必须确认账号风险；还原、凭据预检与打包启动的多处硬伤一并修复。
- Proxy Access adds Claude Code and Codex behind a mandatory risk check, plus restoration and packaging fixes.

### 新增 / Added

- 原「官方订阅」页升级为「代理接入」：新增 Claude Code 与 Codex 配置档及一键封装，原 agy 保留；三者默认全部关闭，启用其中一个不会顺带激活其它客户端白名单。
- The former Subscriptions page is now Proxy Access, adding Claude Code and Codex profiles with one-click wrappers while keeping agy; all stay off by default and enabling one never activates another client's allowlist.
- 启用任何客户端前必须勾选封号风险确认（不提供「不再提示」），后端五个写入口统一校验风险版本；恢复旧配置只剥离启用态并保留其余字段。
- Every enable requires an account-risk confirmation with no "don't ask again" option, with risk-version checks on five backend write paths; restoring an old config strips only the enabled state.
- Windows 托管封装同时生成 `.ps1`，PowerShell 调用时保留带双引号与多行的提示词，旧 `.cmd` 封装继续兼容。
- Managed Windows wrappers now also generate a `.ps1` script so quoted and multi-line prompts survive PowerShell invocation, while legacy `.cmd` wrappers keep working.
- 封装新增 NO_PROXY 保留追加、Codex CODEX_CA_CERTIFICATE 支持与封装漂移检测，非 Windows 默认写入用户目录下的独立 bin，并提供 PowerShell 函数片段。
- Added append-preserving NO_PROXY, Codex CODEX_CA_CERTIFICATE support, wrapper drift detection, an isolated bin directory off Windows, and a PowerShell function snippet.
- 容器/远程部署新增默认关闭的本机命令行代理开关（只监听 5803 端口、不写宿主机封装），并提供合并证书下载入口。
- Added an opt-in local command-line proxy switch for container or remote deployments (off by default, binds only port 5803, never writes host wrappers) plus a combined certificate download.
- README 默认改为英文并支持一键切换中文；首次启动引导新增「选择界面语言」步骤，其余步骤与界面实时跟随语言变化。
- README now defaults to English with a one-click Chinese switch, and the first-run guide adds an interface-language step that updates the rest of the wizard live.
- 语义识别模型改为首次使用时下载（约 77 MB），界面显示进度、失败可重试，并支持镜像与自定义地址；未装模型时开启开关会先引导下载，完成后自动开启。
- Semantic models now download on first use (about 77 MB) with progress, retry, mirror and custom-address support; enabling the switch without a model guides the download first and turns on when done.
- 升级安装时自动把旧版内置模型迁移到用户数据目录，无需重新下载；下载会校验体积与哈希，坏包不会覆盖已有模型。
- Upgrades migrate the previously bundled model into the user data directory instead of re-downloading; downloads verify size and hash, and a bad package never overwrites an existing model.
- 新增本机一键自动升级脚本：全量构建后整目录备份切换，升级后核对文件哈希、进程、健康接口与版本，任一步失败自动回滚旧版本。
- Added a one-click local upgrade script that builds, switches the install directory with a backup, then verifies hashes, process health and version, rolling back on any failure.
- 跨进程共享语义识别服务：由面板进程按需托管唯一的回环共享推理端点，主代理与订阅通道共用同一份模型会话、全局并发治理与二级缓存，代理子进程不再加载重型推理库。
- Added a loopback-only shared semantic recognition service hosted lazily by the panel process so main and subscription proxies share one model session, global concurrency governor and L2 cache without loading ML libraries in proxy children.
- 桌面端与 OCR 闲置内存自动释放：界面隐藏到托盘超时后自动释放界面内存，再次打开自动恢复上次页面与未提交输入，OCR 模型空闲超时自动卸载且下次识别自动加载（均可在高级设置关闭或调整）。
- Added automatic idle memory release for desktop UI and OCR: a hidden tray window unloads after a timeout and reopens to the last page and unsaved drafts, and the OCR model unloads when idle and reloads on the next image (both configurable in Advanced Settings).
- 语义识别（NER）默认改为首次按需加载、闲置 5 分钟自动卸载：主代理与订阅代理平时不再各常驻约 200 MB 模型内存，首次新文本请求多花约 0.3 秒加载，持续对话期间保持热模型不重载；同时在途推理并发与文本缓存上限收敛，降低 CPU 尖峰与长期内存增长（选「常驻不释放」可恢复启动预热与常驻）。
- NER now loads on demand on first use and unloads after 5 idle minutes (default), so proxies no longer each hold ~200 MB of idle model memory; first new text adds ~0.3 s to load and stays hot while you chat, with bounded inference concurrency and text caches to curb CPU spikes (choose "Keep loaded" to restore startup warmup and residency).
- 侧栏新增四组语义分组；顶栏新增「外观与玻璃质感」实时预览浮层与「保护中 / 直通未脱敏」状态胶囊。
- Grouped the sidebar into four semantic sections and added an Appearance quick-preview popover plus a clear Protected vs. Unmasked passthrough status pill in the top bar.
- 高级设置新增中英文关键词搜索与快捷定位，点击结果平滑滚动并高亮对应设置卡片。
- Added keyword search and quick-jump navigation in Advanced Settings with smooth scrolling and card highlight feedback.
- 降低保护或隐私的安全开关（关闭过滤脱敏、关闭异常熔断、关闭回复敏感扫描、开启真实敏感词记录、关闭来源校验、开启局域网访问）新增统一二次风险确认弹窗。
- Added confirmation dialogs before reducing protection or privacy for sensitive switches (masking, fail-closed, response scan, origin check, plaintext-word stats and LAN access).
- 新功能导览收录液态玻璃外观与高级设置搜索亮点并支持逐项高亮定位，首次安装引导末步新增拦截日志直达与外观、文件脱敏体验入口。
- Added What's New spotlight entries for glass appearance and advanced settings search, plus last-step shortcuts to logs, appearance, and file masking in the first-run guide.

### 修复 / Fixed

- 图片脱敏在个别文本块无法定位时会把整张截图涂成纯灰，模型只看到白板；现在只遮盖失败的那一块并容忍边缘残字，文件工作台复用同一兜底。
- Fixed image masking turning a whole screenshot solid grey when one block could not be located; only that block is covered, edge-clipped text is tolerated, and the file workbench reuses the same fallback.
- 修复 PowerShell 封装把代理与证书变量留到调用终端、导致后续命令全部走本地通道的问题：退出后自动恢复原值并清理重复的 NO_PROXY 项。
- Fixed PowerShell wrappers leaking proxy and CA variables into the calling terminal; values restore on exit and duplicate NO_PROXY entries are cleaned up.
- 修复命令行通道在控制面或只读路径收到 WebSocket 握手时被提前放行的问题，未声明协议一律阻断，并按客户端配置档隔离路径。
- Fixed WebSocket handshakes on control or read-only paths being passed through on the command-line channel; undeclared protocols are blocked and paths are scoped per client profile.
- 修复含 WebSocket 推理的客户端在开启 HTTP/2 时可能握手失败，以及中文 Windows 上执行策略探测的编码报错；macOS/Linux 图形启动补上 Node.js 探测路径。
- Fixed handshake failures for WebSocket clients with HTTP/2 enabled, made the execution-policy probe encoding-safe on Chinese Windows, and added Node.js lookup fallbacks for GUI launches.
- 修复 Windows 版发布的校验和文件把所有行挤在同一行、常见校验工具无法解析的问题。
- Fixed Windows checksum files collapsing every line into one, which left common checksum tools unable to parse them.
- 修复 Windows 关机时客户端弹出 taskkill.exe 应用程序错误（0xc0000142）的问题，退出清理不再调用外部命令。
- Fixed the taskkill.exe application error (0xc0000142) shown when Windows shuts down with the app running; exit cleanup no longer spawns external commands.
- 语义模型下载失败时现在会说明具体原因并提供手动安装步骤；下载超时与重试更快更稳，中断残留的半成品目录会在下次安装时自动清理。
- Model download failures now explain the cause and offer manual installation steps; timeouts and retries are faster and steadier, and partial downloads left by interrupted installs are cleaned up on the next attempt.
- 修复已确认已知词按前缀重叠时部分词条漏补遮的问题，并治理长对话冻结历史定向复核在高度重复文本下的卡顿。
- Fixed missed known-word re-masking when learned terms overlap by prefix, and eliminated multi-second stalls when rechecking frozen history on repetitive text.

- 修复控制台顶部趋势图因全局图标尺寸兜底规则被压成中间一小段的问题，现随卡片宽度自然铺满且圆点不拉伸，同时清理同类图表隐患。
- Fixed the dashboard trend chart collapsing into a tiny strip caused by the global icon-size fallback rule; it now fills the card width cleanly without stretching dots.
- 修复控制台切到「今日」仍显示近 7 天总请求与曲线的问题：今日改为按小时展示今日趋势并取消误导性日环比，今日 Token 固定按今日口径显示，请求卡片标题随所选区间同步更新。
- Fixed the dashboard Today tab showing last-7-day totals and curves: Today now plots hourly trend since midnight without a misleading daily delta, Token usage stays on today's count, and the request card label follows the selected range.
- 恢复顶栏一键直达的平铺快捷入口，不再把帮助与新功能、检查更新、语言切换、主题切换和常用链接收进二级菜单。
- Restored one-click top-bar quick actions instead of folding help and what's new, update checks, language and theme toggles, and common links into secondary menus.
- 修复桌面打包瘦身误将 mitmproxy 默认组件（`onboardingapp`、`ldap3`）列入排除项，导致打包版 mitmdump 启动即报导入错误、代理无法启动并提示「引擎异常」的问题；新增启动导入闭包防误排除守卫测试。
- Fixed an over-aggressive packaging exclusion that dropped mitmproxy default addon dependencies (`onboardingapp`, `ldap3`) from the desktop bundle (breaking mitmdump startup and showing "engine error"), and added a guard test against excluding startup imports.
- 修复 AWS STS 临时凭据（`ASIA`）与混合大小写秘钥在预检中被跳过、PKCS#8 加密私钥漏检、OpenAI Responses 新增三类工具流式增量漏还原与 WebSocket 终态残段丢失问题。
- Fixed `ACCESS_KEY` precheck skipping `ASIA` STS keys and mixed-case AWS secrets, encrypted PKCS#8 private key matching, three missing OpenAI Responses tool delta slots, and WebSocket terminal pending flushes.
- 修复浏览器扩展 `mask-image` / `mask-file` 未校验会话标识、SW 重启离线误放行原图、`TypedArray` 切片偏移丢失、还原超时误卸载拦截及 `XHR` 恢复遗漏问题；服务端强制重签未注册的 `ext:` 会话。
- Fixed extension image/file session validation, offline fail-open after SW restarts, `TypedArray` view offset loss, premature teardown on restore timeouts, and XHR restoration; server now re-signs unregistered `ext:` session IDs.
- 修复 Windows 命令行包装脚本中文路径乱码、`.ps1`/`.sh` 会话私有 CA 拼接缺失、`upstream_sidecar` 漏 `import os` 致超时配置失效，以及 Win32 全量端口快照避免缓存子集污染。
- Fixed UTF-8 handling in Windows `.cmd` wrappers, session private CA merging in `.ps1`/`.sh` wrappers, missing `import os` in `upstream_sidecar`, and full-snapshot Win32 port scanning to avoid subset cache poisoning.
- 代理仍在转发但「过滤脱敏」已关闭时，顶栏与仪表盘原先仍显示绿色运行态及脱敏说明，现改为琥珀色「直通中 · 未脱敏」提示，且点击可直达设置开启脱敏。
- Fixed misleading green running state and masking descriptions when traffic is forwarded with masking off; both now show a clear unmasked warning with a shortcut to re-enable masking.
- 订阅监听在线期间遇到上游出口探活抖动不再误杀监听或降级为直连，并在界面区分「上游出口暂时不稳」与「本地通道断开」。
- Kept healthy active subscription listeners running (without falling back to direct traffic) during transient upstream probe failures after startup, and distinguished upstream instability from local listener failure in the UI.
- 补齐扩展令牌失配的可见性：扩展持续使用旧令牌被拒绝并直通时，仪表盘与扩展设置卡给出提醒并提供一键复制当前令牌（仅统计浏览器扩展来源，关闭扩展桥接时不误报，改对后自动消退）。
- Surfaced extension token mismatches on the dashboard and extension card with a one-click token copy, counting only extension-origin rejections while bridge is enabled and auto-clearing once resolved.
- 模型下载固定到已验证的上游提交与文件哈希，跨进程下载与目录迁移增加互斥锁并清理残留备份，避免并发覆盖与半成品目录。
- Pinned model downloads to a verified commit and file hashes, and added cross-process locking with backup cleanup to prevent concurrent corruption.
- 导出的合并根证书包与命令行包装脚本合并系统环境私有根证书，避免覆盖用户原有的企业或自签证书信任链。
- Merged custom root certificates from the environment into the exported combined CA bundle and session snippets so private trust chains are preserved.
- 补齐 Gemini 经 OpenAI 兼容端点的思想签名块豁免（按协议位置精确识别，不误豁免工具参数里的普通签名字段），并向上游升级风险配置披露。
- Exempted signed Gemini thought blocks on OpenAI-compatible endpoints by protocol position without exempting ordinary tool signature fields, and documented the exception in security notes.

### 优化 / Improved

- 桌面安装包不再携带本地语义模型与图片文字识别的本地依赖，安装与更新体积显著变小；容器镜像仍保持全量内置。
- Desktop installers no longer bundle the semantic model or the image-text recognition dependencies, making downloads and updates far smaller; container images stay all-in-one.
- 语义识别在高核机器上按核数适当增加推理线程（同一段长文本实测快 15%~25%），并在空闲时补算被预算截断的历史片段，长对话越用越快、越少漏码；1~4 核机器保持原有表现。
- Semantic recognition now scales inference threads on high-core machines (15-25% faster on long text) and backfills budget-truncated history while idle, so long chats get faster with fewer gaps; 1-4 core machines behave as before.
- 图片打码的实体复核改为直传像素数组，省掉每处一次的图片编解码；低内存容器下语义识别缓存按内存档位封顶，减少长期占用。
- Image masking now verifies entities from raw pixels instead of re-encoding every crop, and the semantic cache is capped by memory tier in low-memory containers.
- 图片复核不再给每张裁图补白边（主检测路径的白边保留），带图请求耗时再降约 15%~20%。
- Image verification no longer pads every crop before detection (the main detection path keeps its padding), cutting image request time by another 15-20%.
- 内置本地加速内核（覆盖 Windows、macOS、Linux 与 Docker 的 x64/ARM64），加快特征预筛、已知词查找、冻结历史复核与中文人名识别；按内存限额自动收紧缓存，库不可用时自动回退原实现。
- Added a bundled native acceleration core for Windows, macOS, Linux and Docker (x64 and ARM64) to speed up marker prefiltering, known-word lookup, history rechecks and Chinese name recognition, with cache budgets scaled to memory limits and automatic fallback when unavailable.
- 扩展桥接的流式还原改为游标增量读取，避免大段返回内容被反复切片复制。
- Switched extension stream restoration to cursor-based incremental scanning to avoid repeatedly slicing and copying large responses.
- 原生预筛改为按文本一次算出全部规则放行映射并精简开关读取开销，避免逐标签重复查询在多标签请求上抵消加速收益。
- Switched native marker prefiltering to compute one per-text rule pass/fail map with lighter toggle checks, avoiding repeated per-label lookups that offset the speedup on multi-rule requests.

- 优化短汉名自然语境识别并加固跨词碎片护栏：「请把张三和李四的资料交给王五」「把材料发给陈静」「会计刘敏」等自然表述中的人名首次出现也能脱敏，同时避免「商量一下」等普通动词短语被误遮。
- Improved short Chinese name recognition in natural sentences and hardened cross-word fragment guards: first-time names in requests like "请把张三和李四的资料交给王五", "把材料发给陈静" or "会计刘敏" are now masked while ordinary verb phrases such as "商量一下" stay unmasked.
- 消灭五大空闲 CPU 与磁盘写入风暴：桌面看门狗复用长连接并将稳态间隔调至 5 秒，Windows 端口与进程归因改用原生系统接口，SQLite 写线程真正攒批并复用常驻连接，代理心跳改为状态变更或 10 秒节流写盘。
- Eliminated five idle CPU and I/O storms: reused a singleton watchdog HTTP client at a 5 s steady interval, replaced Windows `netstat`/PowerShell polling with native Win32 APIs, batched SQLite writes on a persistent connection, and throttled proxy heartbeats.
- 升级至液态玻璃 2.0 视觉体系：新增 3 套浅色预设并自动随主题配对，顶栏合并为 4 组 48px 布局，侧栏精简为 3 组加底部固定设置，控制台整合单卡 Hero 与等比趋势图，设置页采用左侧分类导航并移除重复审计卡，日志工具栏收口为单行 5 元素，清除全部原始 Markdown 泄露并替换原生 `window.confirm`。
- Upgraded to Liquid Glass 2.0 with 3 auto-pairing light presets, a 4-group 48 px header, a 3-group sidebar with pinned Settings, a unified Hero dashboard with proportional sparkline, a left-rail Settings layout without duplicate audit cards, a single-row 5-control Logs toolbar, stripped raw Markdown leaks, and replaced native `window.confirm` dialogs.
- 面板控制进程不再常驻语义模型与图像识别引擎，组件状态探测与安装自检改在短生命周期隔离子进程中执行，模型预热移至代理进程后台，显著降低闲置内存占用。
- Stopped keeping semantic and OCR models resident in the control-panel process: component probes and self-tests now run in short-lived isolated subprocesses and model warm-up moved to the proxy process.
- 桌面引擎包剔除未使用的终端控制台与网页管理模块并关闭 UPX；桌面发布构建启用精简符号剥离与链接优化，进一步减小包体与启动开销。
- Removed unused console and web admin modules from the desktop engine bundle, disabled UPX, and enabled symbol-stripped optimized release linking to reduce package size and startup overhead.
- 限制本地数值计算库默认线程数，降低多进程并发时的 CPU 争抢与内存膨胀；新增环境变量可关闭模型下载的第三方镜像回退。
- Capped default math-library worker threads to reduce CPU contention and memory footprint, and added an environment variable to disable third-party mirror fallback for model downloads.
- 统一控件圆角阶梯与阴影层级，修正全站开关人为缩小导致的右边缘错位；弹窗外框固定不滚、标题与底部按钮吸顶吸底并采用磨砂质感。
- Unified radius and shadow scales, fixed right-edge misalignment from scaled-down switches, and gave dialogs a fixed frame with frosted sticky header and footer.
- 液态玻璃材质集中在壁纸态卡片、弹窗、通知与浮层上，默认纯实底保持低功耗，并遵循系统减少透明度偏好。
- Concentrated glass translucency on wallpaper-backed cards, dialogs, toasts and popovers while keeping the default solid background low-power and honoring reduced-transparency settings.
- 窗口右上角关闭按钮提示明确为「隐藏到托盘」，避免误解为退出脱敏保护。
- Clarified the window close button hint as hiding to the system tray while protection keeps running.
- 低内存容器（内存限额 ≤2.25G）按资源画像自动收紧缓存与模型空闲驻留，减少几十 MB 占用，不再容易触发容器内存超限。
- In low-memory containers (limit ≤ 2.25 GB), caches and idle model residency now shrink to the detected budget, freeing tens of megabytes and avoiding container memory-limit kills.
- 每个页面统一成一个大标题，控制台、日志、统计页标题偏小与设置页缺少页头的不一致已消除；顶栏不再重复显示同名页面名。
- Every page now shows one consistent page title, ending the smaller headings on Dashboard, Logs and Statistics and the missing header in Settings; the top bar no longer repeats the page name.
- 控制台的快捷防护开关改用与设置页一致的分组卡片，行高、说明入口与悬停反馈不再各写一套；调整壁纸模糊时不再逐帧重做全屏模糊。
- The quick protection toggles on the Dashboard now use the same grouped card as Settings instead of a separate hand-rolled row style, and adjusting wallpaper blur no longer redraws a full-screen blur every frame.

## [0.25.0-beta.3] - 2026-12-30

### 更新摘要 / Summary

- 安装包大幅瘦身：本地语义识别模型与图片文字识别的依赖改为首次使用时按需下载，安装包不再包含这些大文件；老版本升级后无需重新下载模型。
- The installer is now much smaller: the local semantic model and image-text recognition dependencies download on demand on first use, and upgrades keep working without re-downloading the model.

### 新增 / Added

- 语义识别模型改为按需下载（约 77 MB），界面展示下载进度，校验失败可重试；未安装模型时开启开关会先弹窗引导下载，下载完成后自动开启。支持通过环境变量配置镜像与自定义下载地址。
- Semantic recognition models now download on demand (about 77 MB) with progress display and retry; enabling the switch without a model prompts a download first and turns on automatically when done. Mirror and custom download URLs can be configured via environment variables.
- 升级安装时自动把旧版本内置模型迁移到用户数据目录，无需重新下载；模型下载会校验文件大小与 SHA256，坏包不会覆盖已有模型。
- Upgrades automatically migrate the previously bundled model into the user data directory without re-downloading; downloads verify size and SHA256, and a bad package never overwrites an existing model.

### 优化 / Improved

- 桌面安装包不再携带语义识别模型与图片文字识别的本地依赖，显著减小安装与更新体积；容器镜像保持全量内置。
- Desktop installers no longer bundle the semantic model or the native dependencies of image-text recognition, greatly reducing download and update size; container images remain all-in-one.

## [0.25.0-beta.2] - 2026-12-29

### 更新摘要 / Summary

- README 默认改为英文并支持一键切换中文，仓库简介同步改为英文；首次启动引导新增界面语言选择步骤。
- README now defaults to English with a one-click Chinese switch, the repository description is in English, and the first-run guide adds an interface language step.

### 优化 / Improved

- README 英文版改为默认 `README.md`，中文版独立为 `README_ZH.md`，两份顶部互相提供语言切换链接，旧 `README_EN.md` 保留跳转。
- The English README is now the default `README.md` and the Chinese version lives in `README_ZH.md`, with language links at the top of both and a redirect kept at the legacy `README_EN.md`.
- 首次启动引导新增「选择界面语言」步骤，可直接切换中文 / English，其余引导步骤与界面实时跟随语言变化。
- The first-run onboarding wizard now includes an interface language step for switching between Chinese and English, with the rest of the guide updating immediately.

## [0.25.0-beta.1] - 2026-12-22

### 更新摘要 / Summary

- 原「官方订阅」页面升级为「代理接入」，除 agy 外新增 Claude Code 与 Codex，可直接为命令行工具启用本地脱敏与还原。
- 每次启用客户端前都会弹出封号风险确认，必须自己勾选同意；Maskit 不保证账号安全，也不对封号等后果负责。
- The former Subscriptions page is now Proxy Access, adding Claude Code and Codex alongside agy for scoped local masking and restoration.
- Every enable now requires an explicit account-risk confirmation; Maskit does not guarantee account safety and is not liable for suspension or other consequences.

### 新增 / Added

- 新增 Claude Code 与 Codex 客户端配置档及一键封装，默认全部关闭，仅启用所选客户端时不激活其它客户端白名单。
- Added Claude Code and Codex profiles with one-click wrappers; all profiles are disabled by default and enabling one does not activate another's allowlist.
- 新增启用前封号风险确认弹窗（无「不再提示」）及后端五个写入口的统一风险版本校验，配置回滚只剥离启用态并保留其余字段。
- Added a mandatory account-risk confirmation dialog without a "don't ask again" option plus strict risk-version checks on five backend write paths; config restore strips enabled state while preserving other fields.
- 新增 NO_PROXY 保留追加、Codex CODEX_CA_CERTIFICATE、封装漂移检测、非 Windows 默认 ~/.maskit/bin 目录与 PowerShell 函数片段。
- Added NO_PROXY append-preserving behavior, Codex CODEX_CA_CERTIFICATE support, wrapper drift detection, non-Windows ~/.maskit/bin default isolation, and a PowerShell function snippet.
- Windows 托管封装同时生成 `.ps1` 脚本，PowerShell 调用时保留含双引号与多行的提示词；旧版仅 `.cmd` 封装继续兼容。
- Managed Windows wrappers now also generate a `.ps1` script so quoted and multi-line prompts survive PowerShell invocation; legacy `.cmd`-only wrappers remain compatible.
- 容器/远程部署新增默认关闭的本机 CLI 代理开关（仅监听 5803、不写宿主机封装），并提供合并证书下载入口与按钮。
- Added an opt-in local CLI-proxy switch for container/remote deployments (off by default, binds only to 5803, never writes host wrappers) plus a combined-CA download endpoint and button.

### 修复 / Fixed

- 修复 CLI 代理通道在控制面或只读路径收到 WebSocket 握手时被提前放行的问题，统一进入协议裁决并阻断未声明协议。
- Fixed WebSocket handshakes on control or read-only paths being passed through early on the CLI proxy channel; they are now validated and unsupported protocols are blocked.
- 修复含 WebSocket 推理的客户端在开启 HTTP/2 时可能握手失败的问题，仅对 5803 通道自动关闭 HTTP/2。
- Fixed WebSocket handshake failures for clients with WebSocket inference when HTTP/2 is enabled by forcing HTTP/2 off only on port 5803.
- 修复图片脱敏在个别文本块无法定位时把整张截图涂成纯灰、模型只看到白板的问题：现在只遮盖定位失败的那一块，其余内容照常保留。
- Fixed image masking turning an entire screenshot solid grey (leaving the model a blank image) when a single block could not be located; now only that block is covered and the rest of the image stays readable.
- 修复 Windows PowerShell 封装把代理和证书环境变量留到调用终端、导致后续命令全部走 5803 的问题：退出后自动恢复原值并按需清理，同时对 NO_PROXY 去重，避免同终端后续断网。
- Fixed PowerShell wrappers leaking proxy and CA variables into the calling terminal (which made later commands route through 5803); values now restore after exit and NO_PROXY is deduplicated so subsequent commands are not cut off.
- 收紧 5803 通道 WebSocket 路径按客户端配置档隔离，补齐 macOS/Linux 图形启动下的 Node.js 探测路径，并修复中文 Windows 上执行策略探测的编码报错。
- Scoped WebSocket path matching to the active client profile on port 5803, added Node.js lookup fallbacks for GUI launches on macOS/Linux, and made the ExecutionPolicy probe encoding-safe on Chinese Windows.
- 图片定位现在兼容边缘裁剪外扩或整行框带出的相邻文字，文件工作台也复用失败块外扩兜底，不再因个别块失败把整页判错。
- Image locating now tolerates adjacent text from edge padding or whole-line boxes, and the file workbench reuses failed-block expansion instead of failing the whole page.

## [0.24.2] - 2026-12-21

### 更新摘要 / Summary

- 机构名误报减少：日志里“获取银行”“如果银行”这类普通说法不再被当成机构名打码；模型自己编造占位符后缀时，日志会正确归因为“占位符被改写”，不再显示成“模型没提占位符”。
- 日志里不再把模型返回的用量数字误报成“凭据泄漏”，告警列表更干净；真正的密钥和令牌仍照常打码并提醒。
- Fewer false alarms on organization names such as ordinary phrases ending in "bank", and model-invented placeholder suffixes are now attributed as "placeholder rewritten" instead of "not mentioned".
- Model usage counters are no longer misreported as leaked credentials in the logs; real keys and tokens are still masked and flagged.

### 修复 / Fixed

- 收紧机构名规则的误报：把「获取银行」「如果银行」「前置机连不上银行」这类句子碎片挡在规则外，英文规则不再跨行拼出 `WinDDK Company`、也不再命中 `Name Company` 这类文档列头，减少上下文噪声。
- Tightened the organization-name rule to skip sentence fragments such as "获取银行" / "前置机连不上银行" and English column headers that were matched across lines or as field labels, cutting context noise.
- 模型自造或抄错后缀的占位符（如 `{{ORGNAME_ykhxjk}}`）现会计入“外来占位符”并归因为“占位符被改写”，不再错记为“模型没提占位符”；仍只统计、不还原。
- Placeholders whose suffix falls outside the issued alphabet (e.g. `{{ORGNAME_ykhxjk}}`) are now counted as foreign and attributed as "placeholder rewritten" instead of "not mentioned"; they are still never restored.
- 修复模型用量计数被误判为凭据的告警：`input_tokens` 等字段的 6 位数值不再触发误报，真正的 token / 密钥字段仍照常脱敏与告警。
- Fixed usage counters being misread as credentials: six-digit values in fields such as `input_tokens` no longer trigger false alerts, while real token and secret fields are still masked and flagged.

## [0.24.1] - 2026-12-17

### 更新摘要 / Summary

- 完成 0.24.0 全部更新并补齐多平台发布校验：长连接对话逐条脱敏与还原、截图按片降级与加速、机构名半遮与误遮修正，以及日志结论显示优化。
- Follows up v0.24.0 with multi-platform CI verification and includes per-frame long-connection masking/restoration, tile-level image degradation, org/name fixes, and accurate log outcomes.

### 修复 / Fixed

- 修复 `tests/test_ner_governor.py::test_long_leaf_still_reaches_inference_on_a_full_bucket` 在 4 核 Linux CI 下因未同步 mock `_NER_BUCKET_CAP_MS` 与按单倍速率充桶导致的失败，并补齐 `GovernorTests` 的令牌桶状态隔离。
- Fixed `test_long_leaf_still_reaches_inference_on_a_full_bucket` failing on 4-core Linux CI runners due to unmocked `_NER_BUCKET_CAP_MS` and under-filled bucket setup, and added bucket state cleanup to `GovernorTests`.

## [0.24.0] - 2026-12-17

### 更新摘要 / Summary

- 现在 Codex 等工具用长连接对话时也会逐条脱敏并还原，不再整条明文穿过本地代理；后台任务轮询结果同样能还原。
- 发图片不再卡：同一张截图从十几秒降到一两秒，长截图只遮读不出来的那一条，整张处理不了时换成一张说明图。
- 机构名不再只遮一半，也不再把「我们公司」当机构名遮掉；日志不再把仅记录的提示显示成红色阻断。
- Long-lived coding-agent connections now get per-message masking and restoration, and background task polling is restored too.
- Images no longer stall: a screenshot takes a second or two, and a broken image becomes a short notice.
- Organization names are no longer half-masked, generic phrases are no longer masked as names, and note-only findings no longer show as blocked.

### 新增 / Added

- 图片扫描改为按片降级：某一片扫不动只把那一条带涂掉，整张图坏了才换成一张写明原因的说明图，不再因为一张图让整条请求失败。
- Long screenshots now degrade tile by tile: only the unreadable strip is covered, and a whole-broken image is replaced by a short explanatory notice instead of failing the request.
- 语义识别新增「姓名字段标签词」设置项：填上自己单据里的写法（承租人、被保人、持卡人…），其后 2~3 字的真名不再被当成普通词跳过。
- Added a name-field-label setting: list the labels your own forms use and short real names right after them are no longer skipped as ordinary words.
- 新增 Responses WebSocket 帧级脱敏与还原：支持 `response.create`、`response.steer`、`response.cancel`，非法/二进制帧丢弃并注入结构化错误；不支持路径在失败闭合模式下直接拒绝。
- Added per-frame masking and restoration for Responses WebSocket, including `response.create`, `response.steer`, and `response.cancel`; invalid or binary frames are dropped with a structured error, and unsupported paths are rejected in fail-closed mode.
- 补齐 OpenAI Responses 的 `reasoning_summary` / `refusal` 通道、DashScope / 讯飞星火 / 文心 ERNIE 原生流、Cohere 与 Assistants 文本通道，以及 GET 轮询资源到会话的映射。
- Added OpenAI Responses summary/refusal channels, native streams for DashScope, Spark and ERNIE, Cohere and Assistants text channels, and GET-polling resource mapping back to the originating session.
- 默认路由新增 Gemini 公开 API 与 Anthropic `count_tokens`；客户端管理新增 OpenAI、Anthropic、Gemini、DeepSeek、Qwen、Kimi、GLM、Ark、混元、千帆、硅基流动等供应商模板。
- Added the Gemini public API and Anthropic `count_tokens` to default routes, plus provider presets for OpenAI, Anthropic, Gemini, DeepSeek, Qwen, Kimi, GLM, Ark, Hunyuan, Qianfan and SiliconFlow.
- 新增真实 mitmdump + 本地 WebSocket 上游的端到端冒烟，并把 `websockets` 加入开发依赖。
- Added an end-to-end smoke test using mitmdump and a local WebSocket upstream, with `websockets` added to development dependencies.

### 优化 / Improved

- 图片识别改为一律接近原生速度运行：修正了识别组件默认占满全部处理器核心的问题，单张截图从十几秒降到一两秒。
- 同一条里的多行文字改为并发识别，长截图的等待时间大约减半。
- 图片缓存加了内存上限：长时间开着不再越用越占内存，重复出现的图片依旧秒过。
- Image recognition now runs at near-native speed: the recognizer no longer grabs every CPU core by default, cutting a screenshot from ten-plus seconds to one or two.
- Multiple text lines in the same pass are recognized concurrently, roughly halving the wait on long screenshots.
- The image cache now has a memory ceiling, so a long-running session no longer keeps growing; repeated images still pass through instantly.
- 出口复检里"仅记录"的提示改为独立事件类型：日志列表不再整片红色"阻断"，统计里的告警数不再被它撑大。
- Egress findings that are only noted now have their own event type, so the log list is no longer a wall of red "blocked" rows and the alert count is no longer inflated by them.
- 扫描告警与控制面拒绝日志降噪：同一形态的短凭据示例合并成一条，启动期令牌竞态导致的拒绝只记一次。
- Scan warnings and control-plane rejections are de-noised: short credential samples of the same shape collapse into one row, and startup token races are logged once.
- 详情里的"用户发送内容"改为从配对的请求记录回源，不再在每条记录里重复存一份。
- The "user content" shown in the detail dialog is now read back from the paired request record instead of being stored again in every row.

### 修复 / Fixed

- 修复一条很长的工作内容会让接下来几条请求的语义识别被跳过的问题：识别额度的「一次性存量」原来只有「满速一秒」那么多，现在放大到能容纳一条长请求，短请求不再被连带挡下。
- 修复机构名在长对话里整段漏遮的问题：「XX有限公司」「XX银行XX支行」这类带固定后缀的机构名现在有独立的兜底识别，不再完全依赖模型，且「本公司」「贵公司」这类泛指词不会被误遮。
- Fixed a long piece of content starving the next few requests of semantic masking: the one-shot allowance is now big enough to hold a long request instead of only one second of full speed.
- Fixed whole organization names being missed in long conversations: names with fixed suffixes such as "Co., Ltd." or "Bank … Branch" now have a deterministic fallback instead of relying on the model alone, while generic phrases like "our company" are not masked.
- 修复长机构名被识别成两段（如「…银行」+「…分行」）的问题，带连接件（股份有限公司/分行/营业部…）的相邻机构名会合成一条。
- Fixed long organization names being split into two masked items when a connector such as "Co., Ltd." or "branch" sits in between.
- 修复 `法定代表人：某甲`、`开户名为某乙` 这类写法里真名被漏遮的问题（标签窗口从 8 字放宽到 12 字，并允许系词）。
- Fixed missed masking of real names in field-label forms such as "legal representative: X" or "account name is Y".
- 修复机构名只被遮住前半段的问题：模型只认出「重庆」时，后半段「恒瑞建筑工程有限公司」此前会以明文上行，现在会补齐。
- Fixed organization names being only half masked: when the model caught just the first part, the rest used to go out in the clear and is now covered.
- 修复把「我们公司」「这份合同的公司」这类泛指写法当成机构名遮掉的问题。
- Fixed generic phrases such as "our company" or "the company in this contract" being masked as organization names.
- 修复长机构名被半截连接件切开时合不成一条的问题：切口落在「股份有限」这类片段上也算连接件。
- Fixed long organization names split by half a connector (such as the first four characters of "Co., Ltd.") not being merged.
- 修复「语义检测必须完整」开关此前不生效的问题：引擎原来没有读取这个设置，现在按开关执行（打开后未识别完的请求会被拒绝）。
- Fixed the "semantic masking must complete" switch being ignored: the engine never read the setting, so it now takes effect (with it on, requests whose scan did not finish are rejected).
- 修复文件脱敏里内嵌图的状态口径与图片链路不一致的问题：整张处理不了时同样报「说明图」，不再被算成「整图遮盖」。
- Fixed embedded-image status in file masking diverging from the image path: a fully unprocessable image is now reported as "omitted" instead of counted as "fully covered".
- 修复浏览器扩展在打码超时时把原文直接发出去的问题：引擎还在、只是这一次没来得及返回时，请求会被拦下并留下记录；引擎确实没启动时仍按原样直连。
- Fixed the browser extension sending the original text when masking times out: if the engine is reachable but too slow this time, the request is now blocked and recorded; if the engine is really down it still passes through as before.
- 修复扩展打码失败时什么记录都不留的问题：现在每次失败都会在事件页留下一条，可按原因筛选，被拦下的与放行的分开显示。
- Fixed masking failures in the extension leaving no trace: every failure is now recorded on the events page, filterable by cause, with blocked and passed-through requests shown separately.
- 修复长连接对话在发出与收到两个方向都缺少出口复检与响应扫描的问题：每一条都会再检查一遍，被拆到多条消息里的值也能被发现。
- Fixed long-lived connections lacking egress re-check and response scanning in both directions: every message is checked again, and values split across several messages are now caught.
- 修复后台任务轮询结果只按任务编号还原的问题：现在还会核对来源，同一台机器上共用同一个密钥的另一个应用拿不到别人的内容。
- Fixed background-task polling restoring by task id alone: the origin is now verified, so another app on the same machine sharing the same key can no longer read someone else's content.
- 修复长连接里一条坏消息会让整条连接永久失效的问题：现在只丢弃这一条并提示，连接继续可用。
- Fixed a single malformed message permanently disabling a long-lived connection: it is now dropped with a notice and the connection stays usable.
- 修复长连接接管范围过宽的问题：只认两种标准对话路径，其它长得像的路径需要显式放行（自建中转可用 `MASKIT_WS_EXTRA_PATHS` 指定）。
- Fixed long-lived connection takeover being too broad: only the two standard conversation paths are recognized, and look-alike paths must be allowed explicitly (self-hosted relays can list theirs via `MASKIT_WS_EXTRA_PATHS`).
- 修复打码超时后后台仍在继续处理并写入会话的问题：超时会取消这次处理并归还额度。
- Fixed background work continuing and writing to the session after a masking timeout: the work is now cancelled and its budget returned.
- 修复长连接链路新增的丢帧与作用域字段在面板日志和导出里都看不到的问题；仅供本机查看的轮次与状态字段仍不导出。
- Fixed the dropped-frame and scope fields of long-lived connections being invisible in both the panel log and exports; the per-turn and status fields that are only meant for local viewing are still not exported.

## [0.23.6] - 2026-12-13

### 更新摘要 / Summary

- 修复添加或编辑客户端时「客户端类型」等下拉菜单被弹窗遮挡、选项看不见点不到的问题，并放宽输入栏布局让完整选项一目了然。
- 全面优化浅色与深色模式下的输入框、开关、下拉菜单与弹窗的对比度、圆角和滚动体验。
- Fixed dropdown menus and help hints inside dialogs (such as Client Type when adding or editing a client) being hidden behind the dialog, and widened the layout so full option labels stay readable.
- Refined light and dark theme contrast, field surfaces, switch visibility, and dialog scrolling across the desktop and web interface.

### 修复与优化 / Fixed and Improved

- 修正全局浮层叠放层级，弹窗内的下拉列表与问号提示气泡不再被弹窗本体遮盖；客户端配置弹窗改为「名称 / 端口」两列搭配整行「客户端类型」，并为高表单弹窗补齐视口边距与纵向滚动。
- Fixed overlay stacking so dropdown menus and help tooltips always appear above dialogs; reorganized the client editor with a full-width Client Type row and added viewport-safe sizing and scrolling to dialogs.
- 优化浅色与深色双主题视觉细节：表单输入框改为清晰表面色与克制圆角，开关滑块统一为高对比白色，下拉项悬浮与选中层次更明显，错误提示与兜底状态徽标对比度达标，并补齐弹窗与浮层的轻量进场过渡。
- Polished light and dark theme visuals: cleaner form field surfaces and corner radii, high-contrast white switch thumbs, clearer dropdown hover and selection states, accessible error/badge contrast, and lightweight overlay transitions.
- 统一连接策略折叠区箭头、内置规则动作下拉选择器与文件脱敏页字号/状态色，消除顶栏与页面主标题重复的标题层级，并补齐静态主题守卫测试防止回归。
- Unified collapsible section indicators, built-in rule action selectors, and file workbench typography/status colors, removed duplicate top-bar headings, and added static theme regression tests.

## [0.23.5] - 2026-12-12

### 更新摘要 / Summary

- 新增独立的语义识别页面：可以对比、切换和下载识别模型，并集中查看运行状态、降级原因与识别缓存。
- 语义识别选项不再挤在高级设置里；以后接入新模型只需在模型清单里增加一条。
- Added a dedicated semantic recognition page to compare, switch, and download models, with runtime status, degradation reasons, and cache hits in one place.
- Semantic options no longer crowd advanced settings; adding a new model now takes a single registry entry.

### 新增与修复 / Added and Fixed

- 新增语义识别独立页（侧栏「语义识别」）：识别后端改为卡片列表，支持切换与下载、单请求预算、严格模式、降级原因计数、缓存命中率与治理器实际生效值；高级设置里原区块收敛为一行入口链接。
- Added a standalone semantic recognition page: recognition backends are now cards with switching and download, plus per-request budget, strict mode, skip counters, cache hit rate, and effective governor values; the advanced-settings block is now a single link.
- 识别后端元数据（说明、语言、体积、推荐标记与英文展示名）统一登记在引擎注册表，新增后端只需加一条记录，前端无需改动。
- Backend metadata (description, languages, size, recommended flag, English display name) now lives in the engine registry, so adding a backend takes one entry and no front-end changes.
- 修复一个依赖本机模型文件的用例：在未放置模型的环境里它会误报，导致主干每次推送的自动检查失败。
- Fixed a test that depended on local model files, which failed the main-branch checks in environments without the model.
- 修复 Windows 打包机缺失解包工具导致发布构建中断的问题：改为有则用系统工具、无则用 Python 解包。
- Fixed the release build aborting on Windows packaging runners that no longer ship an unzip utility, by falling back to Python extraction.

## [0.23.3] - 2026-12-11

### 更新摘要 / Summary

- 默认恢复并推荐内置中文语义识别，可选扩展模型改为严格遵循内置敏感类型开关与格式校验，减少代码与版本号误报。
- 修复订阅通道中断日志重复、长回复漏判、双进程占位符同步，并将审计日志结论精简为 6 类核心状态。
- Restored the built-in Chinese recognizer as the default and enforced built-in rule switches and format checks on the optional engine.
- Fixed duplicate interruption logs, cross-process placeholder sync, long-response restore checks, and simplified audit logs to 6 clear states.

### 修复与优化 / Fixed and Improved

- 语义识别引擎默认回切为内置中文模型，保留 AstrLink 作为按需下载的可选后端；收紧 AstrLink 对 URL、日期、版本号、命令行参数与未开启 IP 段开关的误报约束，并清晰区分缺模型文件与缺运行依赖。
- Restored the built-in Chinese recognizer as default while keeping AstrLink downloadable on demand; tightened AstrLink filters for URLs, dates, CLI flags, and disabled IP/format rules, and separated missing-model from missing-dependency errors.
- 修复控制面绕过请求断开时重复写中断日志的问题；修复主代理与订阅代理双进程间非凭据映射无法跨进程还原及运行指标文件互相覆盖的问题，并扩大长回复占位符形态的扫描窗口。
- Suppressed duplicate interruption events on bypassed control-plane flows, added incremental cross-process mapping sync and separate runtime metric snapshots for main and subscription proxies, and widened the long-response restore attribution scan window.
- 将拦截审计日志的筛选与结论徽标精简归纳为 6 类直观状态（已脱敏 / 无需脱敏 / 有告警 / 失败 / 已中断 / 进行中），在摘要列直接说明无需脱敏原因，并兼容历史链接别名。
- Simplified audit log outcomes and dropdown filters into 6 intuitive states (Masked, No masking, Warnings, Failed, Interrupted, In progress) with clear inline reasons and backward-compatible URL aliases.
- 批量下载使用后台异步打包并修正取消清理逻辑；订阅页拆分展示通道监听、实际出口与探活状态并在代理恢复后自动重连。
- Moved batch exports to background packaging with cancel cleanup, and separated subscription listener, effective egress, and probe status with auto-reconnect.

## [0.23.0-beta.1] - 2026-12-04

### 更新摘要 / Summary
- 新增默认关闭的订阅接入与 Beta 更新选项，右上角总开关统一启停，测试版不影响稳定版更新。
- 订阅通道在代理不可达时改为明确提示并暂停转发，不再悄悄直连，代理恢复后自动重连。
- Added opt-in subscription access and Beta updates, with one top-right switch and stable update isolation.
- The subscription channel now pauses with a clear notice instead of silently going direct when the proxy is unreachable, and reconnects once it is back.

### 新增与修复 / Added and fixed
- 订阅使用独立回环通道，端口或出口故障不影响旧代理；暂停订阅明确阻断，Docker 与远程接入限制清晰提示。
- Added an isolated loopback subscription channel so port or egress failures do not affect the existing proxy; paused access is blocked and remote limits are explicit.
- 修复开机时软件先于代理工具启动会导致订阅通道长期直连的问题：出口不可达时不再当作「用户选择直连」，且代理就绪后自动恢复转发。
- Fixed a case where starting the app before the proxy tool left the subscription channel on a direct connection for good: an unreachable egress is no longer treated as a deliberate direct choice, and forwarding recovers once the proxy is up.
- 订阅页现在显示实际生效的出口与连通状态，不再只展示配置里期望的值。
- The subscription page now reports the egress actually in use and whether it is reachable, instead of only the configured value.
- 收紧订阅请求的协议豁免边界，补齐响应代码与引用信息还原，避免并行文本块相互串字。
- Tightened subscription protocol exemptions and restored response code and citations without mixing parallel text blocks.
- 补齐附件与媒体载体的校验边界，避免伪装载体漏检；支持无用户名的连接串，并收紧密钥计数词的放行范围。
- Hardened attachment and media carrier checks so disguised carriers cannot slip through; accepted connection strings without a username and narrowed the exemption for key-count words.
- 修复官方订阅证书自愈与切换等待，收紧邮箱后缀与短机构词误报，日志折叠不再丢失阻断来源。
- Fixed subscription certificate self-healing and toggle waiting, reduced false positives on email suffixes and short organization words, and kept the blocking source when log rows are merged.
- 修复托盘唤醒后窗口不显示、二次启动卡死与覆盖安装失败的问题。
- Fixed the window not reappearing after tray wake-up, hangs on a second launch, and failures when installing over an existing version.
- 简化订阅卡片为单一启停按钮；修复非 Windows 下命令封装脚本的路径处理与端口探测。
- Simplified the subscription card to a single toggle and fixed command wrapper path handling and port probing on non-Windows systems.
- Beta 更新默认关闭，独立清单与通道缓存防止误推，版本比较正确区分测试版与正式版。
- Beta updates default off, with separate manifests and cache identity to prevent accidental rollout and correct prerelease ordering.

## [0.22.1] - 2026-11-30

### 更新摘要 / Summary
- 大幅降低应用隐藏到系统托盘或窗口不可见时的后台资源占用，默认关闭全屏模糊与常驻动画以保持轻快安静运行。
- 修复多条新功能引导点击一项后后续入口失踪及已看引导重复弹出的问题，支持分步跳转下一项与全端同步已读状态。
- Significantly reduced background processor and graphics usage when minimized to tray or hidden, with solid surfaces and paused background animations by default.
- Fixed multi-feature What's New tours losing remaining steps or reappearing after dismissal, adding sequential next-step navigation and cross-surface read state sync.

### 优化与修复
- 桌面端启动最小化或关闭到系统托盘时在 Windows 同步挂起后台网页视图渲染，页面不可见时统一冻结动画过渡与后台轮询，并将个性化背景及实时磨砂改回默认按需启用，移除常驻循环动效。
- Suspended hidden Windows webview rendering when minimized to tray, paused page animations and background polling while hidden across desktop and browser/Docker surfaces, switched custom wallpaper/backdrop blur to opt-in defaults, and removed permanent idle loop animations.
- 重构新功能亮点弹窗与跨页聚焦引导：点击单个功能不再提前吞掉本版其余新功能，底部导览条支持「下一项 / 全部清单」串联跳转，并为未看功能补齐侧栏与设置标签角标及帮助中心未读计数。
- Rebuilt the What's New tour and spotlight flow so viewing one item keeps remaining features trackable with next-step/list controls, adds sidebar/settings tab/help badges, and visually separates viewed items from unseen highlights.
- 新增引擎侧引导已读状态持久化并在桌面端、浏览器控制台与 Docker 间双向同步，修复全新安装首启时的叠弹竞态，并在 Windows 安装包覆盖安装前自动清理旧版前端残留资源。
- Persisted onboarding and What's New read state cleanly in the data directory across desktop, WebUI, and Docker deployments, fixed a fresh-install dialog overlap race, and cleaned stale frontend assets during Windows installer upgrades.
- 收敛本地文件脱敏命中计数口径与成品输出路径，批次任务失败或过期清理时直接释放占用资源。
- Unified file masking hit counts and output path handling, releasing batch resources immediately on failure or cleanup.

## [0.22.0] - 2026-11-27

### 更新摘要 / Summary
- 本地文件脱敏现已支持多选与拖拽批量扫描，同一敏感词跨文件自动去重合并并共享占位符，确认后可一键生成并打包 ZIP 下载或批量另存为。
- 优化表格与长文档扫描速度和实时进度展示，重构高密度敏感词清单支持搜索、标签筛选与平滑滚动，并新增版本更新后的新功能亮点引导与聚焦提示。
- Local file masking now supports multi-file batch scanning with shared placeholders, cross-file deduplicated review, ZIP export, and batch save.
- Improved spreadsheet scan speed and live progress, rebuilt large finding lists with search, label filters, and smooth scrolling, and added What's New guidance on upgrades.

### 新增与优化
- 文件脱敏支持多选、拖拽及桌面端多文件选择自动入队扫描，同批次共享占位符并新增跨文件统一去重清单、一键批量生成、ZIP 打包下载与批量另存为。
- File workbench now supports multi-file upload/drag/desktop pick with auto-queued scanning, batch-shared placeholders, cross-file deduplicated review, batch apply, ZIP export, and batch save.
- 文件脱敏新增关键词搜索、实体标签筛选胶囊、状态过滤、批量保留/恢复遮盖与定高虚拟滚动清单，并解除左侧任务列表在长清单下的高度拉扯。
- Added keyword search, label filter pills, status filtering, bulk keep/mask/clear actions, a fixed-height virtualized findings list, and a sticky scrollable jobs list on the Files page.
- 新增版本升级后的轻量新功能亮点引导弹窗、目标区域脉冲聚焦与可消除 `NEW` 徽标，并在帮助中心补充「文件脱敏」说明条目。
- Added a lightweight post-upgrade What's New guide, cross-route feature spotlight highlighting, dismissible `NEW` badges, and a Files workbench entry in the Help Center.

### 修复
- 修复大工作表及长文档在文本扫描与命中统计阶段长时间停留在 100% 看似卡死的问题：改为按字节权重与节点推进实时进度、跳过纯索引节点并重写命中统计为单次线性查表。
- Fixed spreadsheet and large-document scans appearing frozen at 100% by weighting progress across bytes and XML nodes, skipping shared-string index nodes, and rewriting hit counting to a single linear pass.
- 修复单个文件内部同一敏感词因大小写或首尾空白差异重复展示及跨文件提示/入队竞态边界问题，同时确保图片识别等无分段阶段展示不确定动画进度条。
- Fixed duplicate findings from casing or whitespace variants within a file, batch queue dispatch and save-notice edge cases, and indeterminate progress display for single-pass image OCR.
- 修复批量打包下载把全部成品读进内存（大文件集合下会拖垮引擎）的问题，改为落盘临时文件流式下发；单个任务过期或被删时跳过，不再整包失败。
- Fixed batch ZIP download holding every output file in memory; it now streams from a temp file and skips expired or deleted jobs instead of failing the whole archive.

## [0.21.0] - 2026-11-26

### 更新摘要 / Summary
- 本地文件脱敏针对稳定性全面加固：长文档智能识别不再因限速静默漏项，支持常见中文编码无乱码回写，放宽高清大图与长图处理上限并展示实时扫描进度。
- 新增预览图点击单独取消或恢复自动框、桌面端另存为目标目录与历史记录视图，补充办公文档内嵌音视频提示与可选剥离，并提升旋转及特殊排版文档定位精度。
- Hardened local file masking stability: patient long-document recognition, auto text encoding detection, raised large/tall image caps, and live scan progress.
- Added click-to-dismiss preview boxes, desktop Save to folder and history view, audio/video media handling, and rotated document localization.

### 新增与优化
- 本地文件脱敏启用离线耐心模式与显式降级告警：长文档分段语义识别会在任务预算与可取消控制下耐心等待限速与并发槽位直到跑完，不再因代理 2 秒短窗口被静默跳过；若仍发生任何跳过必写入提示告警。
- Local file masking now runs semantic recognition in patient mode and surfaces explicit degradation warnings instead of silently dropping segments on 2-second proxy rate bounds.
- 纯文本与 CSV 支持 BOM / UTF-8 / GB18030 自动探测并在生成时按原编码回写，消除中文乱码漏检与损坏，同时改为按行边界分块扫描以支持实时进度与中途取消。
- Plain text and CSV scans now auto-detect BOM / UTF-8 / GB18030 encodings and write outputs back in the original encoding while scanning line-safe chunks with live progress and cancellation support.
- 统一工作台大图与超长图口径并放宽离线识别预算：支持高达 32MP 图片与最多 64 段超长图切片（单图/单页识别预算放宽至 180 秒），并在大文件上传、预检与页图预览链路取消 15 秒前端超时误杀。
- Unified offline image size limits up to 32MP and up to 64 tiles for tall screenshots with a 180-second recognition budget, and removed the 15-second frontend timeout from file uploads and previews.
- 新增扫描实时进度条、预览图点击单框取消或恢复自动检测框（凭据与整页遮盖仍不可取消）、桌面端本机路径选择与另存为目标目录、匿名脱敏历史记录视图，以及 Office 内嵌音视频提示与可选剥离开关。
- Added live scan progress bars, click-to-dismiss/restore auto-detected preview boxes (excluding credentials and full covers), desktop local path pickers and Save to folder, anonymous history view, and Office audio/video media alerts/stripping.

### 修复
- 增强 PDF 旋转页（90°/180°/270°）、竖排文字与缺失字形框的坐标定位与邻域桥接回退，避免旋转页一刀切整页涂灰并防止全退化字形框漏脱。
- Improved PDF coordinate mapping across 90°/180°/270° rotations, vertical text, and missing-glyph neighborhood bridging with fail-closed fallback.

## [0.20.1] - 2026-11-26

### 更新摘要 / Summary
- Word、PPT、Excel 文件脱敏现在会默认扫描文档里的内嵌图片并自动打码；未安装文字识别组件时会跳过内嵌图片并给出明确提示，不影响正文文字脱敏。
- PDF 和图片预览现在会直接标出自动识别到的敏感区域，装好文字识别组件后默认开启自动识别，常见失败原因也改为易懂提示。
- Word, PowerPoint, and Excel scans now redact embedded images by default, or skip them with a clear notice when OCR is not installed.
- PDF and image previews now highlight detected regions, default to Auto detect when OCR is ready, and show plain failure messages.

### 新增与优化
- Word / PowerPoint / Excel 文件脱敏工作台默认开启内嵌图片识别与像素打码（支持自定义敏感词与白名单）；不支持或无法定位的图片格式（如矢量图/动图）会替换为灰色遮盖占位图，本机未安装文字识别组件时自动跳过内嵌图片并给出提醒，确保正文文本脱敏正常完成。
- Word, PowerPoint, and Excel file workbench scans now enable embedded image OCR and redaction by default (respecting custom words and allowlists), replace unsupported or unlocalized media formats (such as vector graphics or animated images) with gray placeholders, and skip embedded images with a clear notice when OCR is unavailable so text masking completes normally.
- PDF 与图片预览在待确认阶段直接叠加展示自动识别到的敏感区域框（切换「保留原文」时同步隐藏），能力探测发现本机文字识别组件就绪后默认选用「自动识别」，并将常见错误码翻译为可读的双语提示；生成脱敏文件后的覆盖统计保留扫描阶段记录，排队任务的扫描选项也能正确传递。
- PDF and image previews now overlay auto-detected redaction boxes during review (syncing with keep-original toggles), default visual scans to Auto detect when OCR is ready, translate internal error codes into readable messages, preserve scan coverage stats after build, and retain scan options across queued jobs.

### 修复
- 修复配置热重载时在代理视觉开关关闭场景下未同步清理图片脱敏缓存、导致修改敏感词或白名单后内嵌图片仍命中旧缓存的问题，并清理待确认视觉清单中的临时原文残留。
- Fixed config hot-reload not clearing the image redaction cache when proxy vision is off so embedded image scans immediately reflect custom word or allowlist updates, and stripped temporary plaintext fields from staged visual manifests.

## [0.20.0] - 2026-11-26

### 更新摘要 / Summary
- 新增文件脱敏工作台：把 Word、PDF、图片或文本拖进来，先在本机找出敏感信息，逐项确认后下载打码副本。
- 日志页现在把「脱敏成功」和「没发现敏感词」分开显示，不再满屏绿色「成功」分不清哪些请求真的被保护过。
- 网页版 AI 里粘贴大段文本时，脱敏不会再提前放弃并把原文发出去，大段内容会等够处理时间。
- New File Workbench: drop in Word, PDF, image, or text files, review what was found locally, then download a masked copy.
- The logs page now tells "masked successfully" apart from "nothing to mask" instead of showing one green "success" for both.
- Pasting long text into web AI no longer gives up early and sends the original through; large inputs now wait for processing to finish.

### 新增
- 新增「文件脱敏」页：支持 Word / PowerPoint / Excel、纯文本、PDF 与图片；扫描后命中项可逐项替换或保留，PDF/图片可在预览上画框、画笔遮盖，成品通过一次性链接下载。
- Added a File Workbench page: supports Word, PowerPoint, Excel, plain text, PDF, and images; after scanning, each finding can be replaced or kept, PDF/image previews accept rectangle and brush redactions, and the result downloads through a one-time link.
- 文件任务默认全程在本机处理，不向互联网发起请求；OCR 默认走本机或环回服务，只有显式开启远端 OCR 才会外发页图。历史只保留打码后的文件名与计数，不保存原文、命中清单或真实文件名。
- File jobs stay on this machine by default with no internet requests; OCR uses a local or loopback service unless remote OCR is explicitly enabled. History keeps only masked file names and counters, never originals, hit lists, or real file names.

### 修复
- 文件脱敏页的「覆盖情况」和提示改成能读懂的文案，不再把引擎内部字段 JSON 直接糊在界面上。
- The file workbench now phrases coverage and notes as readable sentences instead of dumping internal JSON field names.
- Linux 下 `systemctl list-units` 输出里的 systemd 单元名（如带实例的 `本地@实例.单元后缀`）不再被当成邮箱脱敏，agent 能正常看出是哪个单元，从而继续做系统诊断。
- systemd unit names in `systemctl list-units` output are no longer masked as email addresses, so agents can still tell which unit is which during system diagnosis.
- 网页版 AI 的文本脱敏改为按内容长度分档设置等待时间，并保证页面等待长于本地处理，避免大段内容在页面先放弃后被原样发出。
- Text masking in the web extension now scales its wait time with input size and always waits longer than local processing, so large inputs are no longer forwarded unmasked.
- 代理启动失败时，故障快照现在会带上子进程的启动输出，并且一次失败只留一份快照。
- Failed proxy startups now record the child process output in the crash snapshot, and each failure leaves a single snapshot instead of two.

### 优化
- 日志筛选下拉删除了与相邻入口筛选重复的一项。
- Removed a duplicate entry from the log filter dropdown that overlapped the adjacent source filter.
- 文件脱敏工作台的纯文本文件超过 128 MB 会在本机直接拒绝，大日志不会再把引擎内存吃满；上限可在配置文件里调整。
- The file workbench rejects plain-text files above 128 MB locally so a huge log can no longer exhaust engine memory; the cap is configurable in config.json.

## [0.17.0] - 2026-11-19

### 更新摘要 / Summary
- Windows 桌面端全新升级无边框一体式顶栏，支持顶栏拖拽、双击最大化、圆角窗口控制三键以及深浅主题同步；macOS、Linux 与网页版保持原有体验。
- 对话回复里带编码的链接占位符现在也能正常还原，不再在日志里误报未还原。
- Redesigned the Windows desktop app with a frameless unified title bar, drag and double-click maximize, rounded window controls, and synced dark/light theme; macOS, Linux, and Web/Docker keep their native experience.
- Placeholders inside encoded links in model replies are now restored properly without false unresolved warnings.

### 新增与优化
- Windows 桌面端启用无边框一体式毛玻璃顶栏：通过平台专属配置 `tauri.windows.conf.json` 仅对 Windows 生效，保留 macOS / Linux 原生边框与 Web / Docker 零入侵行为；补齐顶栏与 Logo 区拖拽穿透、双击最大化、圆角胶囊控制三键、失焦弱化、非最大化 1px 描边、弹窗期拖动与三键可点以及顶层错误边界兜底控制条。
- Upgraded the Windows desktop client to a frameless unified frosted title bar via platform-specific `tauri.windows.conf.json` (keeping native frames on macOS/Linux and zero impact on Web/Docker), with drag regions, double-click maximize, rounded window controls, blur dimming, a 1px unmaximized border, modal-friendly titlebar controls, and a fallback control bar on root error boundaries.
- 补齐深浅主题跨端同步：配置窗口初始暗色底色防启动闪白，补齐 CSS `color-scheme`、`theme-color` 与 WebView2 原生主题联动。
- Synced dark/light theme across window startup background, CSS `color-scheme`, `theme-color`, and WebView2 native theme to avoid white flashes on launch.

### 修复
- 修复模型生成 `file:///` 等链接时对占位符及中文标签做 URL 百分号编码导致还原遗漏、且尾字节被误计为未还原（`unresolved`）的问题，并扩展流式切分扣留边界。
- Fixed percent-encoded placeholders and CJK labels inside links (such as `file:///`) failing to restore and triggering false `unresolved` counts, with extended streaming holdback.

## [0.16.3] - 2026-11-17

### 更新摘要 / Summary
- Windows 开机自启不再闪现主窗口或弹出黑框：后台静默启动时全程保持隐藏状态。
- Windows autostart no longer flashes the main window or pops up console windows: silent background startup stays hidden throughout.

### 修复
- 修复桌面端以 `--minimized` 开机自启时主窗口先闪现再隐藏的问题：窗口默认保持隐藏，仅在非静默启动时显式显示。
- Fixed the main window briefly flashing before hiding on `--minimized` autostart: the window now starts hidden by default and is shown explicitly on normal launch.
- 修复 Windows 后台进程探测频繁拉起 `tasklist` 及 OCR 运行时检测缺少 `CREATE_NO_WINDOW` 导致的偶发黑框弹窗：改用原生 Win32 `OpenProcess` / `QueryFullProcessImageNameW` / `GetExitCodeProcess` 探测，并为子进程补齐无窗口标志，同时保持 Linux / macOS / Docker 端兼容。
- Fixed occasional console window popups on Windows caused by `tasklist` polling and missing `CREATE_NO_WINDOW` in OCR runtime probing: switched process inspection to native Win32 APIs and added the no-window flag while preserving Linux / macOS / Docker behavior.

## [0.16.2] - 2026-11-12

### 更新摘要 / Summary
- 网页版 AI 的回复里不会再漏出占位符：上游把占位符拆成几段发送时，现在会先拼合再还原成真实内容。
- Replies in web-based AI chats no longer show raw placeholders: when the upstream splits a placeholder into several parts, they are now joined back and restored.
- 点击「停止代理」后，顶栏不会再短暂显示成「启动中」。
- The top bar no longer briefly shows "Starting" after you click "Stop Proxy".

### 修复
- 修复网页版对话里偶发还原失败：上游把占位符拆成多段下发时，拼不回来的部分会原样留在页面上，而日志里却显示「已还原」；现在按路径分通道拼接后再还原，并把这部分漏还原如实计入诊断。
- Fixed occasional restore failures in web-based chats: when the upstream split a placeholder across chunks, the fragments stayed on screen while the logs said "restored"; they are now joined per channel before restoration, and any leftover is reported honestly.
- 修复点击「停止代理」后顶栏短暂显示成「启动中」的问题：启停方向改为按点击动作判定，不再从代理状态反推。
- Fixed the top bar briefly showing "Starting" right after clicking "Stop Proxy": the direction now comes from the click itself instead of being inferred from the proxy state.

## [0.16.1] - 2026-11-10

### 更新摘要 / Summary
- 以前漏发出去的内容，下一轮会补上打码：已确认敏感的值，即使在更早的对话里没被认出来，也会在历史重发时遮住。
- Content that slipped through earlier is now masked on the next turn: confirmed values get masked even in older parts of the conversation that missed them.
- 长对话有时候会突然慢上十几二十秒，现在不会再反复重算同一段历史了。
- Long conversations no longer slow down for tens of seconds by re-processing the same history.
- 日志里那条「有残留（已放行）」现在能点开看到残留的是哪个值、属于什么类型、出现了几次。
- The "residual (forwarded)" log entry now shows which value was left over, its label, and how many times it appeared.

### 修复
- 修复已发送的历史文本沿用旧结果、导致其后才确认的敏感值继续以原文重发的问题：只在文本真的含该值时重算一次，之后恢复字节稳定。
- Fixed already-sent history replaying an old result, which kept resending a value that was only confirmed sensitive later: the text is now recomputed once, only when it really contains that value.
- 修复短名跨请求不一致：同一个名字在更早的消息里裸出现时，以前每个请求都会被当成普通词跳过。
- Fixed short names being inconsistent across requests: a name that appeared bare in earlier messages used to be skipped as an ordinary word in every request.
- 修复两处缓存口径问题：带已知值的文本一直命中不了结果缓存；模型从不可用变为可用后旧结果不再失效。
- Fixed two cache-key issues: text that went through known-value replacement could never hit the result cache, and cached results stayed valid after the model became available.
- 修复长对话偶发整段重扫、单次请求慢到十几二十秒的问题：映射表满时优先淘汰本轮没用到的条目，正在复用的历史不再被顶掉。
- Fixed long conversations occasionally re-scanning the whole history and taking tens of seconds: when the mapping table is full, entries this round did not reuse are evicted first, so history in active use is no longer pushed out.
- 修复事件详情把处置结论显示成英文裸词 `flagged` 的问题，并补上出口复检的残留明细（标签 / 长度 / 出现次数 / 掩码预览），不再只报结论不报证据。
- Fixed the event detail rendering the bare English word `flagged` as the verdict, and added the egress re-check residual details (label / length / occurrences / masked preview) instead of a verdict without evidence.

### 优化
- 缓存里不再保留没有命中任何敏感词的整段文本副本，内存占用与说明口径一致。
- The cache no longer keeps a copy of text that had nothing to mask, so memory use matches what the documentation claims.
- 运行指标新增「待复核的新值」与「定向重算次数」，面板能看出这条兜底是否在干活。
- Runtime metrics now show pending newly-confirmed values and how often a targeted recompute ran.
- 自检页能看出缓存为什么没命中，设置页会显示日志库当前占多大，方便判断该不该缩短保留天数。
- The self-check page now explains why cached entries were missed, and settings show how much space the log database takes, so you can decide whether to shorten retention.

## [0.16.0] - 2026-11-05

### 更新摘要 / Summary
- 对话里打码过的名字，换个位置再出现也会被打码，不再以原文发出去。
- Names masked earlier in a conversation stay masked wherever they reappear, instead of going out as plaintext.
- 长对话（尤其是编程助手类客户端）每轮不再把整段历史重新打码一遍，回复明显变快，打码与还原结果不变。
- Long conversations with coding agents no longer re-mask the entire history every turn — replies get faster, masking and restoration unchanged.
- 带图片的对话不再因为图片打码失败而整条发不出去，多图请求也放宽了处理时间。
- Conversations with images no longer fail outright when image masking is slow, and multi-image requests get more time.

### 修复
- 修复同一对话里已打码的值在无姓名语境的位置被当成误报放行、原文随请求发出的问题：已确认敏感的值在其后出现时直接沿用同一占位符，不再逐处重新判断；请求照常发出，不新增任何阻断。
- Fixed session-known values being skipped as false positives when reappearing without name context and leaking as plaintext: confirmed values now reuse the same placeholder everywhere instead of being re-judged per occurrence; requests are never blocked.
- 修复安全审计的探针结果可能被正常流量的记录挤出读取范围、检查结论误显示为无异常的问题。
- Fixed audit probe findings being evicted from the read window by normal-traffic records, which could render a falsely clean result.
- 修复界面一批问题：自动恢复时间显示成 1970 年、统计页把加载失败显示成无数据、复制按钮在部分环境静默失败、扩展地址复制成固定端口；托盘开关代理失败时不再误显示为已切换。
- Fixed several UI issues: auto-recovery time shown as 1970, stats load failures shown as empty data, silent copy failures in some environments, and the extension address copied with a fixed port; the tray no longer shows a switched state when toggling the proxy failed.
- 关于页拉取更新说明增加超时与失败回退，网络不佳时不再长时间空白。
- The About page now times out and falls back when fetching release notes instead of staying blank on poor networks.
- 修复长对话每轮重复处理整段历史、大请求可慢到十几秒的问题：已处理过的历史直接复用上次结果，打码与还原逐字一致。
- Fixed long conversations re-processing their entire history on every request, which could slow a large request to over ten seconds: processed history now reuses its previous result, with masking and restoration byte-identical.
- 修复首页「已阻断」把仅记录的风险事件也算成拦截、数字虚高一个数量级的问题。
- Fixed the home page's blocked count including flagged-only events and overstating blocks by an order of magnitude.
- 修复用 IPv6 回环地址打开控制台时被拒绝的问题。
- Fixed the console rejecting requests when opened through the IPv6 loopback address.
- 修复界面切英文后托盘菜单仍是中文的问题。
- Fixed the tray menu staying in Chinese after switching the interface to English.
- 修复带图片的对话里，图片已经涂掉却整条请求报错失败的问题：现在照常发出，多图请求也放宽了处理时间，不再因为超时被拦。
- Fixed image-bearing conversations failing with an error even though the images had already been covered: the request now goes through, and multi-image requests get more processing time instead of being blocked by a timeout.
- 损坏或不完整的压缩响应不再被部分放行，而是按失败处理并记录原因；同时升级代理内核修复安全漏洞。
- Corrupt or truncated compressed responses now fail outright instead of being partially accepted; the proxy core was upgraded to patch a security issue.

### 优化
- 运行指标新增缓存命中率，自检与面板能直接看出长对话是否还在重复处理历史。
- Runtime metrics now include the cache hit rate, so self-check and the panel can show whether long conversations are still being re-processed.
- 升级响应解压组件到修复版本，并给诊断日志加上时间，排查时能定位到具体时刻。
- Upgraded the response decompression component to a patched release and added timestamps to diagnostic logs.
- 面板端口设成桌面端不支持的取值时，界面直接说明原因和替代做法，不再只是连不上。
- When the panel port is set to a value the desktop app cannot use, it now explains why and how to work around it instead of just failing to connect.

## [0.15.1] - 2026-11-04

### 更新摘要 / Summary
- 普通词语不再被当成人名打码：像「简洁」「边界」这样的日常词，模型读到的是原文而不是占位符。
- Ordinary words are no longer masked as person names, so the model reads your text instead of placeholders.

### 修复
- 修复普通词语被误判成人名并替换成占位符的问题：短词必须处在明确的姓名语境里才打码，数字、英文短语与过长的片段不再当作人名。
- Fixed ordinary words being mistaken for person names. Short candidates now need clear name context, and numbers, English phrases and over-long fragments are no longer treated as names.

## [0.15.0] - 2026-11-04

### 更新摘要 / Summary
- 日志里能看出「脱敏的是什么」了：每条显示打码后的形态，不再空白或只显示类别。
- 自定义敏感词的分类名会出现在占位符里（如「人名」），模型能分清人名与单位。
- 图片脱敏定位不准时不再卡死对话，深色背景截图正常可用。
- Log details now show what was masked: each entry keeps the masked form instead of a blank row.
- Custom word categories now appear inside placeholders, so the model can tell a person from an organisation.
- Image masking no longer stalls a conversation when text cannot be located; dark-background screenshots work again.

### 修复
- 修复「已还原」标记误报：最小记录模式下原本什么都没还原，界面却给每一项都打上了已还原。
- 修复最小记录模式下日志明细只剩类别名、看不到脱敏形态的问题（脱敏词排行榜同样只显示问号）。
- 修复事件详情里「已还原 / 未出现 / 状态未知」三种情况被混为一谈：现在如实区分，状态未记录时说明原因。
- 修复日志页被大量「脱敏后仍有原文」提示刷满的问题：含空格的进程名、以连字符开头的命令行参数不再被当成人名或机构名。
- 修复引擎启动瞬间的一批「令牌无效」拒绝：令牌改为原子写入，界面不会再读到空令牌。
- 修复图片脱敏定位不准时整条对话卡死：改为整图遮盖，图片内容零保留，请求正常完成。
- Fixed a false "restored" badge: in minimal-logging mode nothing had been restored, yet every item was marked as restored.
- Fixed log details showing only category names in minimal-logging mode, with the masked form invisible (the masked-word ranking showed question marks too).
- Fixed the event detail view conflating "restored", "not in this response" and "state not recorded"; it now tells them apart and explains when the state was not saved.
- Fixed the log page being flooded with "original text still present after masking" notices: spaced process names and leading-hyphen command-line flags are no longer treated as person or organization names.
- Fixed a burst of "invalid token" rejections right after engine start: the token is now written atomically, so the UI never reads an empty one.
- Fixed whole-conversation stalls when image text could not be precisely located: the image is now fully covered instead, keeping zero pixel content while letting the request complete.

### 新增
- 自定义敏感词分类名现在可以出现在占位符里（例如人名、密级），中文分类不再被统一压成一个通用标签。存量日志与对话不受影响。
- 新增分类级「凭据类」标记：被标记的分类只保存打码形态与摘要，原文永不落库。用于把密钥放进中文分类的场景。
- Custom word category names can now appear inside placeholders; Chinese categories are no longer collapsed into one generic tag. Existing logs and conversations are unaffected.
- New per-category "credential" mark: marked categories store only the masked form and a digest, never the plaintext.

### 优化
- 最小记录模式的词级统计改为保存打码形态（如「张*」）而不是问号，排行榜与明细重新有信息量；原文仍然不落盘。
- Minimal-logging word stats now keep the masked form instead of a question mark, so the ranking and details are informative again; plaintext is still never stored.

## [0.14.1] - 2026-11-02

### 更新摘要 / Summary
- 修复日志页大量「凭据泄漏」误报：讲解配置示例时不再误报警告。
- 中文姓名识别不再只看开头一段：长文档里的人物姓名现在都能识别到。
- 修复几处影响使用的问题：引擎重启后界面空白、OCR 组件装不上、改配置时反复重连。
- Fixed a wave of false "credential leak" warnings on the log page: configuration examples are no longer flagged.
- Chinese name detection no longer stops partway through: names anywhere in a long document are now detected.
- Fixed several usability issues: blank UI after an engine restart, OCR component install failing, and repeated reconnects while editing settings.

### 修复
- 修复大量「凭据泄漏」误报：讲解配置示例（如 `password=changeme`）不再被当成真凭据告警，真凭据仍会告警。
- Fixed a wave of false "credential leak" warnings: configuration examples such as `password=changeme` are no longer flagged, while real credentials still are.
- 中文姓名识别不再只看前 32KB：长正文里的人物姓名现在都能识别到（旧实现超过 32KB 就整段跳过）。
- Chinese name detection no longer stops at the first 32 KB: names anywhere in a long document are now detected (previously anything past that point was skipped).
- 语义识别开启但缺少运行依赖时，设置页会明确告知缺哪个依赖，而不是静默无效果。
- When semantic detection is enabled but a runtime dependency is missing, the settings page now names the missing dependency instead of silently doing nothing.
- OCR 组件的下载地址会正确传递给后台服务，不再出现“点安装却提示未配置地址”。
- The OCR component download address is now correctly passed to the background service, so "install" no longer fails with a missing-address error.
- 引擎重启后界面不再出现大面积的“令牌无效”空白（此前会一直用旧令牌重试）。
- After an engine restart the UI no longer goes blank with token errors (it previously kept retrying with the stale token).
- 改动客户端配置时不再触发连环重启：短时间内的多次改动会合并成一次。
- Editing client settings no longer triggers a chain of restarts: multiple quick edits are merged into one.

## [0.14.0] - 2026-11-01

### 更新摘要 / Summary
- 新增「图片内嵌文字脱敏」：截图、文档里的图片、以及 PDF 页面先在本机识别并打码，再发给 AI。
- 开关默认关闭，不开时行为与 0.13.0 完全一致；开关在主设置页「高级选项」里。
- 修复应用内更新下载失败、半角冒号后邮箱漏检两处问题。
- Optional on-device OCR masking for images, pictures embedded in Office files, and PDF pages, before anything is sent.
- Off by default; the switch lives under Advanced in the main settings page.
- Fixed in-app update downloads failing, and an email miss typed right after a half-width colon.

### 新增
- 新增图片多模态脱敏：代理链路的截图、扩展上传的图片、Office 内嵌图片、PDF 页面都先经本机 OCR 识别，命中的文字在图上物理打码后上行（默认关闭，只走识别与打码，不把图转成文本）。
- Optional multimodal masking: screenshots (proxy path), uploads, Office-embedded images and PDF pages are scanned by a local OCR service and sensitive text is physically redacted (off by default; masking only, never image-to-text).
- PDF 逐页扫描：干净页保留矢量原文，只有含敏感文字的页变成位图；页数/耗时超限时直接阻断并提示拆分。
- PDF support: clean pages keep their vector text, only pages with sensitive text become bitmaps; oversized documents are blocked with a hint to split them.
- OCR 支持指向自建网关的视觉模型（`ocr_endpoint` + `ocr_allow_remote` + `MASKIT_OCR_MODEL` / `MASKIT_OCR_API_KEY`），提示词与重试按实测调优（标记合规率 50% → 3/3）。
- OCR can point at a self-hosted gateway vision model (`ocr_endpoint` / `ocr_allow_remote` / `MASKIT_OCR_MODEL` / `MASKIT_OCR_API_KEY`); prompt and retry tuned from measurements (tag compliance 50% → 3/3).
- 设置页新增开关；引擎新增 `ocr_endpoint` / `MASKIT_OCR_ENDPOINT`（默认只允许本机地址，自建网关需显式打开 `ocr_allow_remote`）。
- New settings switch; `ocr_endpoint` / `MASKIT_OCR_ENDPOINT` default to loopback only, self-hosted gateways require the explicit `ocr_allow_remote` opt-in.
- OCR 改为**本机 det+rec 引擎**（零出网、真检测框），坐标不再依赖模型"报数"；打码改为**实体级精遮**并用「裁图复认」保证不漏字。
- OCR now uses a local det+rec engine (no egress, real detection boxes) instead of model-reported coordinates; masking is entity-level and self-verified by re-recognition.
- 新增「OCR 组件」按需下载（可选运行时）：主安装包不变，启用时自动下载/校验/自检/回滚。
- New optional OCR runtime downloaded on demand: the main installer stays small, with automatic verify, self-test and rollback.
- OCR 组件下载地址内置官方默认（固定预发布位，不干扰主程序更新），内网/镜像可用环境变量指向自己的清单；配套发布流水线已就位。
- The OCR component now has a built-in official download location (a fixed pre-release, separate from app updates); air-gapped or mirrored setups can point it at their own manifest, and the release pipeline is in place.
 - OCR 输出新增「坐标覆盖率」闸门：模型只标了部分行时按「没定位全」处理（阻断或整页遮盖），不拿漏掉的行赌运气。
- New tag-coverage gate: if the OCR model only tags part of the lines, the page is treated as not fully localised and is blocked or fully covered.

### 修复
- 修复审计在时间预算截断时不留「解析已跳过”痕迹的问题，排障数据不再在这种路径上缺口。
- Fixed audit time-budget truncation not recording the "parse skipped" marker; diagnostic data no longer has a gap on that path.
- 复用表容量提升 4 倍：重度使用（一天几千次请求）下，早前对话的占位符不再因容量淘汰而偶尔还原不了。
- Reuse-table capacity raised 4x: under heavy daily use, placeholders from earlier conversations no longer occasionally fail to restore due to capacity eviction.
- 修复“接管模式”冒烟验收长期误报：接管其实一直生效（连接复用正常），只是子进程日志被缓冲，判据读不到启动行。
- Fixed a long-standing false failure in the takeover smoke test: takeover was working (connection reuse intact), but the child process log line was stuck in stdio buffering.
- 修复高并发图片识别的验收误判：排队等待属于设计内的保护行为，不再计为失败。
- Fixed a concurrency-test false alarm: queue-wait backpressure is by design and no longer counts as a failure.
- 修复邮箱漏检：「邮箱:」半角冒号后紧跟地址时（无空格）此前不脱敏，纯文字请求同样受影响；连接串密码仍由连接串规则保护，不受影响。
- Fixed an email miss: an address typed directly after a half-width colon (no space) was previously not masked, affecting plain text requests too; connection-string passwords remain protected by the connection-string rule.
- 图片打码框增加上下留白，盖住英文降部与高位数字的笔画残边。
- Image redaction boxes now include vertical padding to cover descenders and tall digits.
- 图片打码框增加随行宽缩放的左右留白：中文前缀较窄的字体（如微软雅黑）上，宽行的实体框起点会系统性右偏导致首位数字露边，现已修复。
- Redaction boxes now add width-proportional horizontal padding: on fonts with narrower CJK glyphs (e.g. Microsoft YaHei), entity boxes on wide lines started systematically too far right and exposed the leading digits; fixed.
- 修复超宽单行截图漏检，校正手机照片方向；图片元数据与 PDF 的作者、注释、表单、书签、文本附件里的敏感值现在会被替换，其余内容原样保留；暂不支持的动图会阻断。
- Fixed missed detections on extra-wide screenshots and phone-photo orientation; sensitive values in image metadata and in PDF authors, comments, forms, bookmarks and text attachments are now replaced while everything else is kept; unsupported animations are blocked.
- 修复引擎热重载将最小日志模式重置为详细模式的问题，避免意外保存普通个人信息原文。
- Fixed engine reloads reverting minimal logging to detailed mode, preventing unintended retention of ordinary personal data.
- 修复应用内更新下载失败：下载限时过短，安装包稍大或网速不快就必失败（浏览器手动下载则正常）。
- Fixed in-app update downloads failing: the download time limit was too short, so larger installers on slower connections always failed (manual browser downloads worked fine).
- 图片/文档/PDF 脱敏开关与 OCR 组件管理从「浏览器扩展」卡片拆到主设置页「高级选项」的独立卡片：这是引擎级全局能力，不是扩展专属，不用扩展的用户此前找不到入口。
- Moved the image/document/PDF masking switch and OCR runtime management out of the browser-extension card into its own card in the main settings page: this is an engine-wide capability, not extension-specific, and was previously unreachable for users who don't use the extension.

## [0.13.0] - 2026-10-30

### 更新摘要 / Summary
- 全新视觉体验与暗色优先质感：控制台新增趋势走势图，日志表格自适应小屏幕宽度。
- 图片与文件附件不再被误打码：上传图片与文件时不再损坏二进制数据，避免上游拒收请求。
- 还原归因更精准：普通编号与版本号等普通标识符不再被误判为占位符被改写，状态显示更准确。
- Fresh dark-first visual design, a live trend sparkline on the dashboard, and a responsive logs table.
- Images and file attachments are no longer corrupted by text masking, preventing upstream request rejections.
- Plain identifiers and version numbers are no longer mistaken for rewritten placeholders.

### 新增
- 全新 macOS 风格设计系统与通用模式组件（PageHeader/Section/StatCard/Toolbar/Hint），统一页面排版节奏与交互质感。
- Mac-styled design system with reusable pattern components (PageHeader, Section, StatCard, Toolbar, Hint) for consistent typography and spacing.
- 控制台新增原生趋势走势图，日志表格优化列宽自适应紧凑屏幕。
- Native trend sparkline on Dashboard and optimized Logs table columns for compact screens.

### 修复
- 还原失败归因不再把普通标识符当占位符：普通编号与版本号裸串不再计入占位符被改写，假阳性归零。
- Restore attribution no longer flags plain identifiers and version tags as rewritten placeholders.
- `SECURITY.md` 补注：出口复检的拦截事件按判定结果区分放行与真阻断。
- `SECURITY.md` now documents that egress-recheck block events distinguish forwarded and blocked decisions.
- 自动更新元数据固定优先取 macOS 的 `.app.tar.gz`，消除目录枚举顺序依赖。
- macOS update metadata now always prefers `.app.tar.gz` to avoid 404s on client auto-updates.
- 图片与文件附件不再被当文本脱敏：媒体专属键下的内联二进制整块豁免，浏览器扩展链路同步上报豁免计数。
- Binary images and file attachments under media keys are exempted from text masking, and the extension bridge reports counts in sync.

## [0.12.2] - 2026-10-28

### 更新摘要 / Summary
- 日志页不再满屏黄色告警：同一个值在别处重复出现时，不再逐条记成残留。
- 中文姓名识别更准：普通词不再被替换成占位符，正文和代码保持原样。
- 长对话里语义识别不再被整段跳过，检测结果更可靠。
- Fewer yellow warnings in the logs: repeated occurrences of the same value are no longer logged one by one as leftovers.
- Chinese names are recognised more accurately: ordinary words are no longer replaced with placeholders.
- Semantic detection is no longer skipped wholesale in long conversations, so results are more reliable.

### 修复
- 中文人名检测不再把「简洁」「边界」「项目规」这类普通词当成姓名打码：此前它们会把正文换成占位符，模型据此分析或改代码必然出错。
- Chinese name detection no longer masks ordinary words (common two-to-three-character terms) as personal names, which used to rewrite the text the model reads.
- 形如 `hugging-face` 的全小写英文复合词不再被当成人名打码。
- Lowercase English hyphenated words such as `hugging-face` are no longer masked as personal names.
- 出口复检不再对同一个长值在别处的重复出现逐条报「有残留」：本轮已判定为敏感值就全文一并遮盖。
- The egress recheck no longer reports a leftover for every repeat of the same long value: once a value is classified as sensitive this turn, every occurrence is masked.
- 修复长会话里语义识别被整段跳过的问题（已知值正向打码后坐标映射失同步），「检测不完整」告警相应减少。
- Fixed semantic detection being skipped entirely in long conversations (the offset map lost sync after known-value masking), which also cuts the "incomplete scan" warnings.

## [0.12.1] - 2026-10-26

### 更新摘要 / Summary
- 修复更新到 0.12.0 后日志页几乎每条请求都标「检测不完整」的问题，告警恢复正常。
- 修复部分请求会整条失败、客户端一直重试失败的问题，涉及工具定义、结构化输出与出口复检。
- 网关不再因为「检测到某个值可能没遮住」就拦截请求：现在只在日志里提示，请求照常转发，不会让微信机器人、编辑器助手这类服务整条不可用。
- Fixed nearly every request showing "incomplete scan" after updating to 0.12.0.
- Fixed requests failing outright and the client retrying forever.
- The gateway no longer blocks requests over a possibly unmasked value: it logs a note and forwards them, so chat bots and editor assistants stay online.

### 修复
- 「检测不完整」告警不再被长对话误触发：中文姓名补漏只扫前 32KB 是**有界设计**，此前它把整条请求判成降级，于是长对话（每轮重发整段历史）几乎每条都标黄；现在它仍可见，但不再算作检测未完成。
- 工具定义里 `type` 写成数组（`["string","null"]`）或对象时不再整条报错：此前请求侧会直接失败（503），响应侧会让整段流式还原降级。
- 上游返回的 `choices` 不是数组时不再中断还原：此前这类畸形响应会让整段回复以未还原形态透传。
- The "incomplete scan" badge is no longer triggered by long conversations: the 32KB cap on Chinese-name detection is intentional, but it used to mark the whole request as degraded, so long conversations (which resend full history every turn) were almost always flagged.
- Tool definitions whose `type` is an array (`["string","null"]`) or an object no longer break the request: previously the request failed outright, and responses fell back to passing text through unmasked.
- Responses whose `choices` is not an array no longer interrupt restoration.
- 出口复检不再把「本来就该放过的写法」当成泄漏：同一个值在别处以更长数字串、带字母边界、结尾多一个点的形式出现时，规则本就主动放过它，此前会被判成泄漏并让整条请求失败（客户端重试也一样失败）。现在复检与扫描规则同口径，真泄漏仍然拦截。
- 出口复检不再被占位符「拼接」骗过：当对话正文里出现「部分被遮」的示例时，此前把占位符删掉会让两侧文字拼回原文，误判成泄漏；现在占位符按分隔符处理，不会拼出原文。
- The egress recheck no longer treats "forms the rules deliberately skip" as leaks: when the same value appears elsewhere as part of a longer digit run, with letter boundaries, or followed by a trailing dot, the rules intentionally skip it — this used to be flagged as a leak and fail the whole request (client retries failed too). The recheck now uses the same criteria as the scanner, while real leaks are still blocked.
- The egress recheck is no longer fooled by placeholder "splicing": when the conversation text contains a "partially masked" example, deleting the placeholder used to glue the surrounding text back into the original value and misreport a leak. Placeholders are now treated as separators, so no such value can be reconstructed.
- 出口复检默认改为「只记录、不拦截」：命中时日志里留下原因与残留明细，请求照常上行。阻断会让整条业务链路不可用，而漏掉的值可以事后从日志里补规则；需要旧行为的用户可显式开启拦截开关。
- 修复部分地址在含全角字符的文本里被误判为需要打码、而在纯英文文本里又不需要，导致同一条请求被反复拦截的问题。
- The egress recheck now records instead of blocking by default: a hit leaves the reason and the leftover details in the log while the request is forwarded. Blocking takes a whole service offline, whereas a missed value can be fixed later from the log; users who want the old behaviour can turn the block switch on explicitly.
- Fixed addresses being masked in text containing full-width characters but not in plain text, which made the same request get blocked repeatedly.

## [0.12.0] - 2026-10-25

### 更新摘要 / Summary
- 数据库密码、API 密钥这类配置项现在能正确识别带前缀的写法，以前只认裸关键词。
- 日志页现在能分清「模型没提到敏感值」和「真的没还原」，不再把两种情况都显示成同一个状态。
- 新增「只提醒」「拦截」两种处理方式和值级白名单，误报可以只放行那一个值，不必关掉整条规则。
- Credentials written the way .env files actually look are now detected; previously only the bare keyword was.
- The log page now tells "the model never mentioned the value" apart from "the value was not restored", instead of showing one status for both.
- Added "warn only" and "block" per-rule handling plus a per-value allowlist, so a false positive can be released without disabling the whole rule.

### 修复
- 凭据识别覆盖 `.env` 真实写法：`DB_PASSWORD` / `MYSQL_ROOT_PASSWORD` / `OPENAI_API_KEY` / `db.password` 等带前缀或点号的键名以前全部漏检，现在正常脱敏。
- 工具定义区不再被改写：工具名、命名空间、参数结构、语法约束以前会被打码，导致上游拒绝请求；现在只扫描其中的说明文字。
- 视觉等价写法不再绕过：零宽字符插入、全角数字与符号（`１３８…`、`alice＠example.com`）以前整条漏检，现在能识别，且发出去的内容与用户输入逐字节一致。
- 已知敏感值不再重复出网：某个值一旦被确认敏感，之后在任何位置出现都会被替换，不必再靠 `password=` 这类锚点。
- 新增出口前复检：脱敏后仍能匹配到原文的请求会被拦下，不再上行。
- 新增中文姓名补漏与剔误：`客户陈建国` 这类句式不再漏检，`张开的括号` 这类普通词不再被当成人名。
- 还原状态细分：`no_placeholder_in_response` 拆成「模型没提」「模型提了但形态坏了」「响应没走完」，日志页可区分。
- 「只提醒」「拦截」两种处理方式现在对所有规则都生效（此前只对部分规则有效），且放行记录会显示在日志里。

### 新增
- 每条规则可选「脱敏 / 只提醒 / 拦截」三种处理方式。
- 值级白名单：可放行单个具体值，大小写不敏感，最多 200 条。
- 脱敏取证：可在日志页查看最近 50 条「实际发出去的内容」，仅内存、不落盘。
- 高熵凭据检测（默认关闭）：覆盖没有厂商前缀、也没有赋值标签的内部服务令牌。

### Fixed
- Credential detection now covers real `.env` key names (`DB_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `OPENAI_API_KEY`, `db.password`), which were previously missed entirely.
- Tool definitions are no longer rewritten: tool names, namespaces, parameter schemas and grammar constraints used to be masked, causing upstream rejections; only their descriptions are scanned now.
- Visually equivalent spellings no longer bypass masking: zero-width insertions and full-width digits/symbols (`１３８…`, `alice＠example.com`) were missed entirely; they are now detected, and what leaves the machine stays byte-identical to what the user typed.
- A value once confirmed sensitive is now masked wherever it appears, without needing a `password=`-style anchor.
- New pre-egress re-check: a request that still matches an original value after masking is rejected instead of being sent upstream.
- Chinese name completion and rejection: "role word + name" phrases (customer, contact, author …) are no longer missed, and ordinary words that merely start with a surname are no longer treated as names.
- Restore status is now split: `no_placeholder_in_response` becomes "the model never mentioned it", "the model rewrote the placeholder", or "the response did not finish".
- "Warn only" and "block" now apply to every rule (previously only some), and what was let through is shown in the log.

### Added
- Each rule can be set to mask, warn only, or block.
- Per-value allowlist: release a single concrete value (case-insensitive, up to 200 entries).
- Masking forensics: the log page can show the last 50 bodies actually sent upstream (memory only, never written to disk).
- High-entropy credential detection (off by default) for internal service tokens with neither a vendor prefix nor an assignment label.

## [0.11.4] - 2026-10-20

### 更新摘要 / Summary
- 客户端名称现在支持空格，不再出现输入空格导致配置重置为默认客户端的问题。
- 敏感词库支持一键导出备份与导入，方便跨设备迁移与词条管理。
- 敏感词库增加大小写自动覆盖与中文整词匹配指引，词条匹配更清晰。
- Client names now support spaces without resetting your configured clients to defaults.
- Sensitive words can now be exported and imported for easier backups and multi-device setup.
- Word lists now include case-insensitive matching tips and clearer guidance for Chinese words.

### 修复
- 客户端名称支持空格：输入包含空格的客户端名称时不再被忽略，更不会因所有客户端失效而误把配置重置为默认客户端。
- 客户端修改校验：保存客户端时对名称与目标地址进行前置检查，非法输入即时提示，避免配置损坏。

### 新增
- 词库导入导出：设置页敏感词库新增一键导出备份，支持通过文件或粘贴导入，提供增量合并与完全覆盖两种模式。
- 词条变体提示：同分类下录入大小写变体时主动提醒已自动覆盖，并补充中文独立词正则用法说明。

### Fixed
- Client names with spaces are now accepted and no longer trigger an accidental reset to default clients.
- Added preflight checks for client name and target URL to catch invalid input before saving.

### Added
- Word list export and import: backup custom sensitive words as a JSON file, or import via file or paste with merge and overwrite options.
- Case-variant duplicate hints and clearer guidance on regex patterns for isolated Chinese words.

## [0.11.3] - 2026-10-20

### 更新摘要 / Summary
- 流式回复不会再中途断掉：模型最后那段回答以前可能整段丢失，客户端还会误报成网络异常。
- Windows 安装装得更干净：不再弹一段红色报错，桌面上也不会多出一个重复图标。
- 同一局域网的其它设备现在也能打开控制台，需要先在设置里手动开启。
- Streaming replies no longer break near the end — the model's final chunk used to vanish and clients reported a network error.
- The Windows installer is cleaner: no red error output, and no duplicate desktop icon.
- Other devices on your network can now open the console, after you turn it on in settings.

### 修复
- 流式回复不再整段丢失：响应里出现对象或数组形态的字段时还原会中断，客户端只收到后半截数据。
- Windows 安装与卸载不再弹 PowerShell 报错；那条终止旧进程的命令此前每次都语法失败，进程实际没被杀掉。
- 安装不再多出一个桌面快捷方式：改由安装程序按「创建桌面快捷方式」勾选与升级模式决定。
- 反馈模板里的诊断包入口改回真实路径。

### 新增
- 局域网访问开关：设置 → 高级选项，开启后同一局域网的其它设备可访问控制台与代理端口（重启引擎生效）。

### Fixed
- Streaming replies are no longer truncated when a response field holds an object or array instead of a string.
- The Windows installer and uninstaller no longer throw a PowerShell syntax error; that command had never actually terminated the old processes.
- The installer no longer creates a duplicate desktop shortcut — creation follows the checkbox and the update mode.
- The diagnostics-bundle entry in the bug report template now points at the real path.

### Added
- LAN access toggle under Settings → Advanced; other devices on the same network can reach the console and proxy ports (engine restart required).

## [0.11.2] - 2026-10-19

### 更新摘要 / Summary
- 更新弹窗和「关于」页现在直接告诉你这次改了什么，不再只有一句「修复 2 项」或一整段技术日志。
- Windows 桌面版不会再出现「点了启动却起不来」：端口探测多了一条兜底，不再单靠系统命令。
- 启动失败时不再只有一句「未就绪」：端口被占用、旧引擎残留、令牌没写出来会分开说明，日志也不会再因为进程被杀而整片丢失。
- The update card and About page now tell you what actually changed, instead of a bare count or a wall of technical text.
- Windows desktop no longer fails to start: port detection has a fallback when the system command reports nothing.
- A failed start now says why — port taken, stuck engine, or missing token — and engine logs survive a force-kill.

### 修复
- Windows 启动：端口探测不再只依赖系统命令，命令被拦截或超时返空时改用连接探测兜底。此前该命令一旦失灵，就绪判定永远认为端口未监听，点启动会等满 60 秒后报失败，常驻守护还会反复重启正常工作的代理。
- 引擎日志：壳层强杀引擎时，`engine-stdout.log` 的块缓冲来不及 flush，内存里的诊断行随进程一起消失（引擎存活期间该文件恒为空）。现由壳层注入 `PYTHONUNBUFFERED`，并把 `[panel]` / `[engine]` / `[proxy]` 诊断行落盘到数据目录 `engine.log`（2MB 轮转）；`SHIELD` 事件行携带原文预览，仍然只进内存。
- 引擎启动：守护线程的假死判定（6 轮 × 2s ≈ 12s）比就绪预算（20s）更早，会把**正在初始化**的引擎强杀重拉，慢机上表现为「永远起不来 / 反复重启」；现加与就绪预算同值的启动宽限。就绪超时也不再只报一句「未就绪」：区分端口被第三方进程 / 本产品残留引擎占用、系统查不到占用 PID、令牌未写出，并把启动失败现场补写进 `crash-dumps`。

### 优化
- 版本说明：更新弹窗与「关于」页只展示「更新摘要」，不再把整章 CHANGELOG（含 `###` 标记与双语技术条目）原样渲染给用户；桌面端 `latest.json` 的 notes 也从「修复 N 项」改为摘要正文。
- 版本说明：新增 `scripts/check-changelog.py` 门禁（已进 `scripts/verify-all.py` 的 version 组与 `ci.yml`），强制每个版本章节开头有中英双语「更新摘要」，并拦截反引号、源码文件名、`文件:行号`、4xx/5xx 状态码与硬技术术语。历史版本（0.10.1 之前）不回溯。

### Fixed
- Windows start: port detection no longer relies solely on the system command; when it is blocked or returns nothing, a connection probe takes over. A failing command previously made the readiness check see no listeners forever — start waited the full 60 s and reported failure, and the resident watchdog kept restarting a healthy proxy.
- Engine log: a force-killed engine never got to flush its block-buffered stdout, so `engine-stdout.log` stayed empty for the engine's whole lifetime and every diagnostic line died with the process. The shell now injects `PYTHONUNBUFFERED` and persists `[panel]` / `[engine]` / `[proxy]` lines to `engine.log` in the data directory (2 MB rotation); `SHIELD` event lines carry plaintext previews and stay in memory only.
- Engine start: the watchdog's hang detection (6 rounds × 2 s ≈ 12 s) fired before the 20 s readiness budget and killed engines that were still initialising, which on slow machines looked like "never starts / restarts forever"; a start grace period now matches the readiness budget. A readiness timeout also reports *why* (port held by a third-party process, a stuck engine of ours, an unidentifiable listener, or a token that was never written) and dumps the failure scene into `crash-dumps`.

### Improvements
- Update notes: the update card and About page now render only the user-facing summary instead of the whole CHANGELOG section (raw `###` markers and bilingual technical entries); the desktop `latest.json` notes carry the summary body instead of an "N fixed" count.
- Update notes: new `scripts/check-changelog.py` gate (added to `scripts/verify-all.py`'s version group and `ci.yml`) requires a bilingual summary section at the top of every version section and rejects backticks, source filenames, `file:line` refs, 4xx/5xx status codes and hard jargon. Versions before 0.10.1 are exempt.

## [0.11.1] - 2026-10-16

### 更新摘要 / Summary
- 面板上的「还原失败」不再把不属于你的占位符也算进去，那个数字现在可信了。
- 代码里的变量名、方法名不再被误当成人名打码，模型看到的代码和你写的一样。
- The dashboard's "restore failures" no longer counts placeholders this machine never issued, so the number is trustworthy.
- Code identifiers such as variable and method names are no longer masked as people's names, so the model sees your code unchanged.

### 修复
- 引擎：还原失败不再把「本机从未签发过」的占位符算进去（客户端历史携带的外部 token / 对话里的文档示例 / 模型自造），新增「外部占位符」独立计数，面板与详情页分开显示。
- 引擎：语义识别不再把代码标识符（`JSON.parse`、`FSPAGE_9105` 这类）判成人名/机构名掩码，模型看到的代码不再被改写（真机当日 NAME 命中里六成是变量名/方法名）。

### Fixed
- Engine: restore failures no longer include placeholder-shaped strings this instance never issued (foreign tokens from client history / doc examples / model-invented); a separate "foreign tokens" counter is shown apart from restore failures on the dashboard and in the detail dialog.
- Engine: NER no longer masks code identifiers (`JSON.parse`, `FSPAGE_9105`, …) as person/organization names, so the code a model sees is no longer rewritten (six in ten of the day's NAME hits were variable or method names).

## [0.11.0] - 2026-10-14

### 更新摘要 / Summary
- 日志页现在一眼能看出每条请求是成功还是失败，一次请求只占一行。
- 列表更清爽：状态列直接告诉你是你这边断了、上游没回音，还是网络没连上。
- 设置页复制失败会如实提示，版本号也不会再显示成两个 v。
- Logs now show at a glance whether each request succeeded or failed, and one request is one row.
- The list is tidier: the status column tells you whether the client, the upstream or the network is at fault.
- A failed copy now says so, and the version number no longer shows a doubled "v".

### 新增
- 面板日志：新增「结论」列（成功 / 有告警 / 失败 / 已取消 / 进行中 / 未完成 / 未处理 / 安全告警），一眼能看出请求成败；事件类型降为小图标。
- 面板日志：取消与错误事件按会话折进对应的脱敏行，一次请求只占一行，不再只看到半条链路。

### 优化
- 面板日志：列表由 9 列收到 8 列（入口并入上游列）；状态列显示 HTTP 码或失败归因（客户端断开 / 上游静默 / 域名解析失败），不再显示截断的英文状态码。
- 面板日志：耗时列区分端到端与仅脱敏耗时；类型筛选改为「按结论」优先，底层原语收进高级分组；图例改为结论颜色说明。
- 面板日志：显式选择筛选条件时不再被「隐藏噪声」吞掉（此前选「用户取消」只会得到空列表）。

### Added
- Panel logs: new Outcome column (success / warnings / failed / canceled / in progress / incomplete / not processed / security alert) so request success is visible at a glance; the event type is now a small icon.
- Panel logs: cancel and error events are folded into their masking row per session, so one request is one row instead of half a chain.

### Improvements
- Panel logs: 9 columns reduced to 8 (ingress merged into the upstream column); the status column now shows the HTTP code or the failure attribution (client disconnected / upstream silent / DNS failure) instead of a truncated English status.
- Panel logs: the duration column distinguishes end-to-end from masking-only time; the type filter is now outcome-first with raw primitives tucked into an advanced group; the legend explains outcome colours.
- Panel logs: an explicit filter selection is no longer swallowed by "hide noise" (previously picking "user canceled" returned an empty list).

### 修复
- 前端：复制回退失败时不再谎报「已复制」，设置页会正确提示复制失败。
- 前端：更新提示的版本号不再重复 `v` 前缀（Web / Docker 端 GitHub tag 自带 `v`，与模板叠加后实测显示成 `vv0.11.0`）。
- 引擎：还原详情区分「模型回显但未还原」与「模型未回显」，不再把后者渲染成「未还原」告警；未还原计数不再被日期串等正常文本误触发；签名/密文思考块的契约豁免在还原侧也计数可见。

### Fixed
- Frontend: a failed clipboard fallback no longer reports "copied"; the settings page now shows a copy-failed toast.
- Frontend: the update prompt no longer doubles the `v` prefix on the version (on Web/Docker the GitHub tag already carries `v`, which stacked with the template and rendered `vv0.11.0`).
- Engine: restore details now distinguish "echoed but not restored" from "not echoed"; unresolved counting no longer fires on ordinary text such as date strings; restore-side contract skips of signed/encrypted thinking blocks are counted and visible.

## [0.10.1] - 2026-10-13

### 更新摘要 / Summary
- 上游偶尔不按规范收尾时，流式回复不再丢掉还原记录，也不会被误记成「你取消了请求」。
- 换过上游地址后，连接会自动跟着换到新地址，不再把配好的地址拒掉。
- When an upstream ends a stream sloppily, the restore record is no longer lost and the request is not mislabelled as a cancel.
- After you change an upstream address, connections follow it instead of being rejected.

### 修复
- 引擎：上游发完 `[DONE]` 后未按规范收尾响应体时，流式请求不再丢失还原记录，正常结束也不会被误记为「客户端取消」。
- 引擎：上游 target 变更后，接管连接池按新目标白名单自动换代，不再对配置内的合法目标返回 403。

### Fixed
- Engine: when an upstream omits the closing chunk after `[DONE]`, streaming requests no longer lose their restore record or get misreported as a client cancel.
- Engine: after an upstream target change, the takeover pool now rebuilds against the new target allowlist instead of rejecting configured targets with 403.

## [0.10.0] - 2026-10-11

### 新增
- 统计：支持各大模型 Token 缓存采集与日摘要聚合，费用估算按厂商口径支持缓存折扣。

### Added
- Stats: support token cache extraction and daily aggregation, with vendor-specific discount support in cost estimation.

### 优化
- 引擎：接管连接池空闲保留由 30 秒提到 120 秒，建连超时放宽至 20 秒并细化 502/504 错误归因，减少冷握手超时与假报错。
- 脱敏：默认凭据前缀安全扩充常见供应商识别（仅对未自行配置过的用户生效，已自定义保存过的请手动添加）。

### Improvements
- Engine: takeover pool keepalive budget extended to 120s, connect timeout relaxed to 20s with refined 502/504 attribution to reduce false connect failures.
- Masking: expanded default credential prefixes for common providers (applies only when not customized; manual addition needed for existing custom configs).

## [0.9.0] - 2026-10-10

### 修复
- 日志：上游首包后长时间静默、被 mitmproxy 空闲看门狗（默认 600 秒）掐断的请求，此前写成「客户端断开」，把排查方向带向客户端；现改判为 `upstream_idle`（责任方上游）并给出连续静默秒数。`docs/SETTINGS.md` 同步说清三条互不相同的静默时间线。
- 引擎：接管旁路只转发配置里声明过的上游目标，其余目标回 403 并断开——本机环回端口不再能被同机任意进程当通用中继用。
- 引擎：修复开启接管后的三处静默失效：出口代理配置使旁路进程启动即抛异常、解压后的响应仍带着 `Content-Encoding`、打包清单漏掉该模块导致生产包里根本没有它。
- 面板：布尔开关统一改用严格判据，手改 config.json 写成 `"false"`、`[]`、`{}` 的值不再被当成「开启」。
- 面板：`takeover` 在当前模式下永远不会生效时，保存会给出可见提示；客户端编辑页也只在反向代理模式显示这个开关。

### Fixed
- Logs: a request whose upstream fell silent after the first byte and was killed by mitmproxy's inactivity watchdog (600s by default) used to be written as a client disconnect, pointing triage at the wrong side; it is now attributed as `upstream_idle` (owner: upstream) with the idle seconds. `docs/SETTINGS.md` spells out the three distinct silence timelines.
- Engine: the takeover relay now forwards only upstream targets declared in the config and answers 403 to anything else, so the loopback port can no longer be used as an open relay by any local process.
- Engine: fixed three silent failures that appeared once takeover was enabled — an egress proxy config made the relay crash on startup, decompressed responses still carried `Content-Encoding`, and the module was missing from the packaging manifest so released builds did not contain it at all.
- Panel: boolean switches now share one strict predicate, so values hand-edited into config.json as `"false"`, `[]` or `{}` are no longer read as "enabled".
- Panel: saving `takeover` in a capture mode where it can never take effect now shows a warning, and the client editor only renders the switch in reverse proxy mode.

### 新增
- 引擎：新增可选开关 `upstreams[].takeover`（默认关闭）。开启后该上游的连接由引擎进程级连接池跨客户端复用，把「每请求一次 TCP+TLS 握手」换成「按连接复用」；`takeover=false` 时转发路径与原来完全一致。
- 引擎：接管路径沿用原来的安全边界——TLS 校验不放宽、32 MiB 请求体上限仍守（超限 413）、客户端凭据头原样透传，且只转发配置里声明过的上游目标。
- 面板：客户端编辑页新增「接管上游连接」开关；此前 `takeover` 只能手改 config.json，且面板任何一次保存都会把它静默抹掉。
- 引擎：运行指标（metrics）暴露 `c1_sidecar` 状态字段（enabled/port/stats/pool），便于面板观测连接池效果。
- 引擎：新增响应流空闲闸 `MASKIT_SSE_IDLE_S`（默认 120 秒，`0` 或 `MASKIT_SSE_IDLE_KILL=0` 退回纯观测）：首包之后连续静默到点即取消这条客户端连接并归因 `upstream_idle`，不再替客户端握着一头已死的连接等到 mitmproxy 默认的 600 秒。判据是相邻数据块的间隔而非总时长，跑满 646 秒的长生成不受影响。

### Added
- Engine: optional `upstreams[].takeover` (off by default) — the upstream's connections are reused across clients by a process-level pool, replacing one TCP+TLS handshake per request with per-connection reuse; with `takeover=false` the forwarding path is exactly as before.
- Engine: the takeover path keeps the same security boundaries — TLS verification is not relaxed, the 32 MiB body limit still applies (413 over limit), client credential headers pass through untouched, and only upstream targets declared in the config are forwarded.
- Panel: the client editor gains a "take over upstream connection" switch; previously `takeover` could only be set by editing config.json by hand, and every panel save silently wiped it.
- Engine: metrics now expose a `c1_sidecar` status field (enabled/port/stats/pool) for pool-effect observability.
- Engine: new response-stream idle gate `MASKIT_SSE_IDLE_S` (120s by default; `0` or `MASKIT_SSE_IDLE_KILL=0` keeps it observation-only) — after the first byte, a stream that produces no bytes for that long gets its client connection cancelled and attributed as `upstream_idle`, instead of Maskit holding a dead connection open for the client until mitmproxy's 600s watchdog fires. The measure is the gap between chunks, not total duration, so a 646s generation is unaffected.

## [0.8.1] - 2026-10-09

### 修复
- 引擎：卡住的上游建连 / TLS 握手改为有预算（默认 20 秒，`MASKIT_CONNECT_STALL_S`），超预算时取消正在建立这一跳的任务并立即回 502，客户端不再空等约 127 秒的内核重传；事件归因为 `handshake_timeout`（上游、可重试）。这只治「死等多久」，链路丢包本身仍需系统层处理。

### Fixed
- Engine: a stalled upstream connect / TLS handshake is now budgeted (20s by default, `MASKIT_CONNECT_STALL_S`); over budget the task establishing that hop is cancelled and the client gets a clean 502 instead of waiting out the ~127s kernel retransmit ladder, attributed as `handshake_timeout` (upstream, retryable). This bounds the dead wait and makes it retryable — the packet loss itself is a link-layer problem.

### 新增
- 面板：顶栏新增常驻「帮助」入口（页面导览、快速上手、常见问题、教程跳转）与三步首次引导；引导仅在尚未配置任何客户端时自动弹出，老用户升级不会被打断。
- 文档：新增 `docs/SETTINGS.md`，按页面与开关逐项解释配置口径。

### Added
- Panel: the top bar gains a permanent Help entry (page guide, quick start, FAQ, tutorial links) and a three-step first-run guide that auto-opens only while no client is configured, so upgrades never interrupt existing users.
- Docs: added `docs/SETTINGS.md`, explaining each page and switch.

### 优化
- 日志：「隐藏噪声」默认开启（实测取消记录与脱敏记录约 1:1，列表一半被取消行占据），并记住开关选择——刷新或重开客户端后仍生效；开关说明改为列出实际隐藏的五类事件（透传/跳过/绕过/取消/DNS 错误）。
- 版本号：面板连不上时侧栏与「关于」卡回退显示客户端版本并标注来源（此前 502 这类故障截图上根本没有版本号，报障无从判断），面板启动日志首行也带上版本。
- 设置：上游连接策略的「连接复用 / 空闲期限 / 建连预算 / TLS 预算」四项补上悬停说明，明确它们是建连与握手预算，不是模型请求或 SSE 流的时长。

### Changed
- Logs: hide noise events by default (cancelled rows were ~1:1 with mask rows) and remember the toggle across sessions; the tooltip now names the five hidden event types.
- Version: when the panel is unreachable, the sidebar and About card fall back to the client version with an explicit source note (such failure screenshots previously carried no version at all); the panel startup log line now prints it too.
- Settings: the four upstream connection-policy fields now explain on hover that they budget connection setup and the TLS handshake, not model requests or SSE streams.

## [0.8.0] - 2026-10-05

### 修复
- Docker：容器改以 uid 1001（仍非 root）运行，NAS 挂载宿主目录（属主多在 1000 段）不再报 sqlite 打不开；前端构建镜像升 Node 24（PR #33 by @chung1912）。
- Linux：托盘支持左键直接唤醒主窗口，右键保留菜单，避免每次打开窗口都要多选一次。
- 日志：已完成交付后的客户端关连接不再记成「取消」（CANCEL），并给取消事件补齐归因字段（已下发字节/回调次数、脱敏耗时、上游与模型），列表不再被无信息量的取消行刷屏、真中断也不再与收尾断开长得一样。
- 引擎：思考强度排查提示只在上游**参数类错误**（400/422）时给出，Cloudflare 524 / 502 这类上游超时不再被误报成「reasoning_effort 取值不被支持」。
- 仓库安全：演示样例与「填样例」文本里的号码/邮箱/凭据改为运行时拼接，源码里不再出现真实形态的值（历史事故：工具调用里的占位符字面量被本机网关还原成真实值后落盘）；新增守卫测试。
- 引擎：已完成的请求收到客户端断开时，证据里的阶段不再被改回「响应流进行中」——已完成这一事实不再被抹掉。
- 引擎：签名思考块（Anthropic `thinking`/`redacted_thinking`）整块只读，不再被改写而破坏上游签名校验导致会话永久 400；豁免数量随事件上报（`signed_blocks_skipped`）。
- 引擎：响应侧不再还原思考轨迹（SSE 增量 / 快照 / 整包回退同口径），客户端存回的历史占位符与签名保持逐字节一致；其它无签名约束的推理通道照常还原。
- 发版：更新元数据补齐 `linux-<arch>-deb` 条目并对 `.deb` 单独签名，deb 安装的 Linux 客户端不再报 `invalid updater binary format`。
- 引擎：语义识别的 CPU 预算改按**实际 CPU 开销**结算（旧口径按墙钟计费，同样的预算实测实吃近两倍 CPU），并关掉 ONNX 线程池在每次推理后约 1 秒的空转——2 核机器上「CPU 被吃满」的两个真实来源。
- 引擎：长会话不再因语义识别预算被最老的历史吃光而漏检**最新一条**（新增「最新消息优先」预取）。
- 引擎：容器里的线程与并发**全部**改用实际可用核数（cgroup 配额 ∩ 亲和性）——脱敏池与辅助池此前仍按宿主核数开，`--cpus=2` 的容器在 16 核宿主上会疊 8 个线程；同时修正语义识别预算默认容量的换算（旧换算在多核机器上把允许量翻了一倍）。
- 打包：引擎产物补齐 `inspection.py` / `protocol_contracts.py` 明文模块——它们此前只在 PYZ 里、产物里没有文件，而发版流水线的「包内容断言」正要求它们存在（发版会直接红）；同时补上一条守门测试，把「workflow 断言的包内容」与「spec 的构建输入」钉在一起。
- 容器：Docker 镜像补拷 `agent-bundle/`，容器部署下「下载占位符 Skill 包」不再恒 500（本地与安装包都正常，只有容器里没有可发的包）。
- 日志：导出补齐**统一口径结论**（处置结论 / 完整度 / 原因码 / 签名块豁免数）与审计结论。这批字段是用字典展开发射的，既有的字段登记守卫看不见它们，于是能入库、详情页看得见、**导出里一个都没有** —— 拿导出找人复盘就只能看到现象（命中 0 条），看不到结论（直通未脱敏 / 检测不完整）。

### 新增
- 接入：新增首条真实请求标记验证与显式弱关联，配置或运行状态变化后旧证据失效；诊断包可先预览，再下载或保存同一份内容。
- Onboarding: verify a real request with a marker or explicit weak correlation, invalidate stale evidence, and preview the exact diagnostics snapshot before downloading or saving.
- 面板：日志页支持按**时间区间回看**（「只看某时间点之前的记录」），与「加载更早」共用历史通道，回到实时一键恢复。
- 面板：限时排障按钮显示**剩余倒计时**，不再只区分「排障中」这个状态。
- 面板：新增独立的**「清空内存映射」**动作（设置 → 高级），与「清空日志」「清空审计」「清空数字统计」互不影响；要清掉本地内存里那套「占位符 ↔ 原文」对照，以前只能重启代理，现在可以单独触发。
- 面板：接入页新增**本地试验台**——不填密钥、不出网，就地看这段文本会被脱敏成什么、能不能原样还原，命中明细含标签/原值长度/出现次数与「唯一实体数 vs 出现次数」的区别。
- 面板：接入页新增**占位符 Skill 包下载**与安装命令复制（包内容与 Release 资产同源），让编程助手原样使用占位符。
- 引擎：协议不可改写状态改由契约表驱动（`engine/protocol_contracts.py`），补齐 Responses / Gemini / LiteLLM / OpenRouter / Anthropic 检索结果五个同类载体，避免用户自定义词把签名与密文打烂而导致上游 400；工具参数里的同名键照常扫描。
- 引擎：事件与扩展桥接统一上报「处置结论 + 检测完整度 + 原因码」，列表与详情可区分已脱敏 / 扫描未命中 / 直通未脱敏 / 已阻断 / 检测不完整，不再一律显示「0 命中」。
- 引擎：新增「语义检测必须完整」开关（`ner_require_complete`，默认关）；开启后本轮语义识别没跑完即在出网前 503 阻断，不冒充「已扫干净」。
- 面板：日志页新增**写入粒度**切换（最小记录 / 本地详细）与 15 分钟限时排障；最小模式在**写入侧**就不落对话正文与原文（数据库、引擎 stdout、内存日志、诊断包与导出同口径），词榜只保留类别分布。
- 面板：日志页可**往回翻历史**（反向游标），历史模式下暂停实时刷新并可随时回到实时；导出严格对齐当前筛选，并明确告知导出条数与匹配总数（截断不再静默）。
- 面板：新增独立的「清空数字统计」动作，与「清空日志」「清空审计记录」彼此独立，清日志不再需要担心趋势图跟着归零。
- 配置：单条请求体上限可配置（`config.max_request_body_mb`，默认 32MiB、范围 1~256MiB），面板与引擎两进程同源；带大附件的合法请求不再只能放弃（会同步抬高内存与单条跳敏耗时的预算）。
- 引擎：新增叶子结果缓存——多轮长会话每轮重发整段历史时，未变化的正文不再重复扫描（实测续跑 14ms → 1ms。键是进程密钥摘要，值为脱敏后文本与占位符清单，**被脱敏的值不在其中**，且逐条核对该占位符指向的仍是当初那个原文）。
- 引擎：语义识别缓存容量可配（`MASKIT_NER_CACHE_MAX` / `MASKIT_NER_CACHE_CHARS`，默认 4096→32768 条），并在启动阶段预热模型，不再把加载耗时压在第一个用户请求上。
- 日志：失败事件新增结构化归因字段（责任方：引擎 / 上游 / 客户端 / DNS / 出口代理，以及异常类型），导出与诊断包同步带上。
- 面板：设置页显示语义识别的实际生效值（可用核数 / 并发 / ONNX 线程 / 每秒预算），排查「CPU 跑满」不必再去翻日志。
- 面板：开启「语义检测必须完整」时提示长会话风险（历史越长越容易超预算而被阻断）。

### 优化
- 引擎：`before_ts` 时间游标与 `before_seq` 同源筛选，非法时间参数按「不限时间」处理而不是报错。
- 性能基线：`scripts/bench_mask.py` 补齐 NER 冷/热缓存、长上下文与 1/4/8 并发三组可重跑测量，并修掉三处会给出误导数字的样本设计（并发扫描未固定总量、长文本用重复模板、分段窗口跨档命中缓存）。
- 引擎：响应侧「不还原」的块类型与请求侧同源（同一张契约表导出），签名型推理块（OpenRouter `reasoning_details`）在整包与 SSE 两条还原路径上口径一致。
- 引擎：体积闸 413 错误体补 `hint`/`blocking` 与统一口径（代理与扩展两条链路同口径），超限不再无法归因；同时修正 `_MAX_REQUEST_BODY` 上“脱敏跑在 event loop 上”的过时注释。
- 日志：保留策略改为由面板后台任务驱动，不再只在用户打开日志页时才触发清理（磁盘增长与有没有人看页面无关）。
- 引擎：语义识别结果缓存改为**进程密钥摘要**作键、只存位置与类别，命中时从当前文本即时切出——缓存不再延长原文在内存里的停留窗口（冷热命中行为不变，换模型/检测版本也不会错误复用）。
- 性能基线：`bench_mask.py` 新增「多轮长会话」组，并修掉两处会被缓存命中的样本（固定文本、复用会话 id 会把「缓存命中」测成「脱敏性能」）。

---

### Fixed
- Docker: the container now runs as uid 1001 (still non-root), so NAS bind-mounts owned by 1000-range users no longer fail with "unable to open database file"; frontend build stage upgraded to Node 24 (PR #33 by @chung1912).
- Linux: left-clicking the tray now opens the main window directly, while right-clicking keeps the menu.
- Logs: a client closing the connection after the response was fully delivered is no longer recorded as a cancellation (CANCEL), and cancel events now carry attribution fields (delivered bytes / stream callback count, masking duration, upstream and model) — genuine aborts no longer look identical to post-completion closes.
- Engine: the thinking-level hint is now attached only to parameter-type upstream errors (400/422); gateway timeouts such as Cloudflare 524 / 502 are no longer misreported as an unsupported `reasoning_effort` value.
- Repo hygiene: sample and "fill sample" texts now build phone/email/key values at runtime, so the source no longer contains real-shaped values (past incident: a placeholder literal written through a tool call was restored to its real value on disk by the local gateway); guarded by a new test.
- Engine: when a completed request sees the client disconnect, the recorded transport phase is no longer rewritten to "stream in progress" — the completion fact is preserved.
- Engine: signed thinking blocks (Anthropic `thinking`/`redacted_thinking`) are now treated as read-only, so masking no longer invalidates the upstream signature and permanently breaks the conversation with HTTP 400; the exempted block count is reported as `signed_blocks_skipped`.
- Engine: reasoning traces are no longer restored on the response side (SSE deltas, snapshots and whole-body fallback now agree), keeping the client-side history byte-identical to what the signature covers; reasoning channels without a signature keep being restored.
- Release: the update manifest now ships signed `linux-<arch>-deb` entries, so Linux clients installed from `.deb` no longer fail with `invalid updater binary format`.
- Engine: the semantic-recognition CPU budget is now settled by **actual CPU cost** (the old accounting charged wall-clock time, which let the same budget consume twice the CPU), and the ONNX thread pool no longer spins for about a second after every inference — the two real sources behind “CPU pegged” on 2-core machines.
- Engine: long conversations no longer skip the **newest** message because the oldest history ate the semantic-recognition budget (new newest-first prefetch).
- Engine: threads and concurrency now **all** derive from the actually available cores (cgroup quota ∩ affinity) — the masking and aux pools still sized from the host core count, so a `--cpus=2` container on a 16-core host stacked 8 threads; also fixed the NER budget's default capacity conversion (the old one doubled the allowance on many-core machines).
- Packaging: the engine artifact now ships the `inspection.py` / `protocol_contracts.py` plaintext modules — they used to live only in the PYZ with no file in the artifact, while the release pipeline's package-content assertion requires them (the release would have failed outright); a new guard test ties the workflow's asserted contents to the spec's build inputs.
- Docker: the image now copies `agent-bundle/`, so “download the placeholder skill package” no longer returns 500 in container deployments (source and packaged installs were fine; only containers had no bundle to serve).
- Logs: exports now include the **unified verdict** (decision / completeness / reason codes / signed-block exemptions) and the audit verdict. Those fields are emitted through a dict spread, so the existing field-registration guard could not see them: they were stored and visible in the detail dialog but **completely absent from exports** — an exported log showed only the symptom (0 hits), never the conclusion (passthrough unmasked / detection incomplete).

### Added
- Panel: logs can be filtered by **time range** ("only records before this moment"), sharing the same history path as "load older", with one click back to live.
- Panel: the time-limited trace button now shows a **remaining countdown** instead of just an "active" state.
- Panel: a separate **"clear memory mappings"** action (Settings → Advanced), independent of clearing logs, audit records or numeric stats; dropping the in-memory placeholder ↔ original mapping no longer requires restarting the proxy.
- Panel: the clients page gained a **local lab** — no API key, nothing sent upstream: see what a text gets masked into, whether it restores back, and per-hit details (label, original length, occurrences, and the difference between unique entities and occurrences).
- Panel: the clients page can now **download the placeholder skill package** and copy the install command (same artifact as the Release asset), so coding assistants use placeholders verbatim.
- Engine: non-rewritable protocol state is now driven by a contract table (`engine/protocol_contracts.py`), covering five more carriers (Responses, Gemini, LiteLLM, OpenRouter and Anthropic search results) so a user-added word can no longer corrupt signatures or encrypted blobs into upstream 400s; same-named keys inside tool arguments keep being scanned.
- Engine: events and the browser bridge now report a unified `decision` / `completeness` / `reason_codes`, so the list and the detail dialog can tell masked / scanned-clean / passthrough / blocked / incomplete apart instead of showing “0 hits” for all of them.
- Engine: new “require complete semantic detection” switch (`ner_require_complete`, off by default). When on, a round whose semantic detection did not finish is blocked with 503 before leaving the machine instead of pretending it was scanned.
- Panel: the logs page gained a **write-detail switch** (minimal / detailed) plus a 15-minute time-boxed trace; minimal mode stores no conversation body or plaintext **at the write side** (database, engine stdout, in-memory log, diagnostics bundle and export share one projection), and the word leaderboard keeps label distribution only.
- Panel: the logs page can now **page back into history** (reverse cursor); history mode pauses live refresh and can return to live anytime, and export now matches the current filters exactly and reports exported vs matched totals (truncation is no longer silent).
- Panel: a separate **clear numeric stats** action, independent from clearing logs and clearing audit records — clearing logs no longer risks wiping the trend charts.
- Config: the single-request body limit is now configurable (`config.max_request_body_mb`, default 32 MiB, range 1–256 MiB), consistent across the panel and the engine, so legitimate requests with large attachments are no longer dead ends (it raises the memory and per-request masking-time budgets accordingly).
- Engine: a new per-leaf result cache — when a client resends the whole history every turn, unchanged text is no longer re-scanned (measured: 14 ms → 1 ms on continuation turns). The key is a process-key digest; the value is the masked text plus the placeholder list, and **no masked value is stored**; every entry also re-verifies that its placeholder still points at the original it was created for.
- Engine: the semantic-recognition cache capacity is configurable (`MASKIT_NER_CACHE_MAX` / `MASKIT_NER_CACHE_CHARS`, default 4096 → 32768 entries) and the model is now warmed up at startup instead of during the first user request.
- Logs: failure events now carry structured attribution fields (owner: engine / upstream / client / DNS / egress proxy, plus the exception type), included in exports and the diagnostics bundle.
- Panel: the settings page now shows the effective semantic-recognition values (available cores / concurrency / ONNX threads / per-second budget), so “why is my CPU pegged” no longer requires digging through logs.
- Panel: enabling “require complete semantic detection” now warns about the long-conversation risk (the longer the history, the more likely it exceeds the budget and gets blocked).

### Changed
- Engine: the `before_ts` time cursor shares the same filters as `before_seq`; a malformed time value now means "no time limit" instead of an error.
- Benchmarks: `scripts/bench_mask.py` gains reproducible NER cold/warm, long-context and 1/4/8-concurrency groups, and fixes three sample designs that produced misleading numbers (concurrency sweep without a fixed total, repetitive long documents, and cross-tier segment cache hits).
- Benchmarks: `bench_mask.py` gains a **multi-turn long-conversation** group and fixes two samples that were served from cache (fixed text and a reused session id turned “cache hit” into “masking performance”).
- Engine: the response-side "do not restore" block types now come from the same contract table as the request side, so signed reasoning blocks (OpenRouter `reasoning_details`) behave identically on the whole-body and SSE restore paths.
- Engine: the 413 size-gate response now carries `hint`/`blocking` and the unified report (same shape on the proxy and extension paths), so oversized requests are attributable; also fixed the stale `_MAX_REQUEST_BODY` comment claiming masking still runs on the event loop.
- Logs: retention is now driven by a background task in the panel instead of only triggering when the logs page happens to be open (disk growth does not depend on anyone watching it).
- Engine: the semantic-recognition result cache is now keyed by a **process-key digest** and stores only positions and categories, rebuilding the text from the current input on a hit — the cache no longer extends how long plaintext stays in memory (hit/miss behaviour is unchanged, and a model or detection-version change can never reuse stale results).

## [0.7.0] - 2026-10-02

### 修复
- 引擎：NER 请求预算过期不再续期，取消与等待不再额外开启推理窗口。
- 引擎：修复真实流取消、垃圾回收重入与压缩响应配额，避免迟到回复、假 503 和响应漏审计。
- 构建：隔离发布构建并验收真实 frozen 引擎，保留本机运行数据，拒绝不完整模型包。
- 构建：`--release-only` 暂存根改到磁盘固定路径（拒绝默认落在 tmpfs 吃内存），发布前逐个断言产物内确实含引擎与 NER 模型，并把 `zstandard` 显式写进 requirements。
- 面板：未知连接策略不再使整份配置回退；桌面控制面请求不再经过环境代理。
- 面板：统一 HTTP/2 缺省为关闭，保留用户明确选择，避免模板与运行配置口径不一致。
- 引擎：自定义词表里的 `re:` 词不再能拖垮整张词表（一个词编译失败曾让自定义词与内置词组一起静默失效）。
- 引擎：无汉字的识别窗口不再送入语义模型，稀疏中文正文的识别耗时降约 74%（实测）。
- 面板：日志列表标注 5xx 来源（上游返回 / 网关拦截 / 代理未运行），上游 503 不再被误读成网关故障。

### 优化
- 引擎：语义识别分段粒度由 20000 字收紧到 4000 字，长会话第二轮重推开销降约 3 倍（实测 2308ms → 778ms）。
- 引擎：事件库在保留策略执行后按需回收死空间（实测 237.5MB → 159MB）。

### 新增
- 诊断：记录真实连接选择与 TLS 阶段，增加本地心跳及 NER 等待指标，避免将无响应一律归因于上游。
- 自检：新增 S35（敏感词表未生效）与 S36（事件库死空间未回收）。
- 面板：`/api/status` 外发词表生效口径（配置词数 / 引擎生效词数 / 问题清单）。

---

### Fixed
- Engine: expired NER request budgets no longer renew, and cancellation or waiting cannot grant extra inference windows.
- Engine: fixed native stream cancellation, GC reentrancy and compressed-response admission to prevent late replies, spurious 503s and skipped audits.
- Build: isolate release builds and verify the actual frozen engine, preserving local runtime data and rejecting incomplete model bundles.
- Build: `--release-only` now stages on a fixed on-disk path (refusing a tmpfs default that ate RAM), every artifact is asserted to actually contain the engine and NER model before release, and `zstandard` is declared explicitly in requirements.
- Panel: unknown connection policies no longer reset the entire configuration; desktop control-plane requests bypass environment proxies.
- Panel: default HTTP/2 consistently to off while preserving explicit choices, avoiding drift between templates and runtime configuration.
- Engine: one broken `re:` word can no longer take down the whole word table (a single bad pattern silently disabled custom and built-in groups together).
- Engine: recognition windows without CJK characters are no longer sent to the semantic model — ~74% less inference time on sparsely-Chinese content (measured).
- Panel: the log list now labels the origin of 5xx (upstream / gateway block / proxy stopped); an upstream 503 is no longer misread as a gateway failure.

### Changed
- Engine: semantic-recognition segment size tightened from 20000 to 4000 chars — ~3x cheaper re-push on the second turn of a long session (measured 2308ms -> 778ms).
- Engine: the event DB reclaims dead space after the retention pass (measured 237.5MB -> 159MB).

### Added
- Diagnostics: record actual connection selection and TLS phases, with local heartbeat and NER wait metrics instead of assuming every missing response is an upstream failure.
- Self-check: new S35 (sensitive words not taking effect) and S36 (event DB dead space).
- Panel: `/api/status` now exposes word-table effect counts (configured / engine-active / issues).

---

## [0.6.2] - 2026-09-29

### 新增
- 桌面端：支持 Linux amd64 与 arm64 架构桌面安装包（`.deb` 与 `.AppImage` 格式）。
- 脚本：新增 Linux 本地一键打包（`build.sh`）与热更新部署（`scripts/local-dev-deploy.sh`）脚本。

### 优化
- 发布：更新器元数据生成脚本支持识别 Linux 双架构独立签名与更新直链。
- 测试：修复门禁脚本与冒烟测试在虚拟环境为符号链接时的工具定位。

---

### Added
- Desktop: added Linux desktop package support for amd64 and arm64 architectures (`.deb` and `.AppImage` formats).
- Scripts: added Linux one-click build (`build.sh`) and local hot-update deployment (`scripts/local-dev-deploy.sh`) scripts.

### Changed
- Release: updater metadata generation script now distinguishes independent signatures and update URLs for both Linux architectures.
- Tests: fixed tool and binary discovery in verification and smoke tests under symlinked virtual environments.

---

## [0.6.1] - 2026-09-28

### 修复
- 引擎：语义识别的单请求预算上限由固定 60 秒改为可配置（默认 **10 秒**）—— 冷缓存一轮就能吃满 60 秒，把请求推过客户端 180 秒超时窗口（实测脱敏 58.5s + 上游首包 91.7s ≈ 150s）。
  ⚠️ **行为变更**：升级后大会话（≳100KB）的语义识别会更容易降级 —— 手机号/邮箱/身份证/密钥等**规则类脱敏不受任何影响**，只有专用模型才能识别的自由文本中文人名/机构/详细地址会漏。需要旧口径请在设置页调大「单请求识别预算」，或设环境变量 `MASKIT_NER_REQ_BUDGET_S`。
- 引擎：连接异常事件（`resp=0`）补上 `mask=` 与 `upstream_wait=`，一眼区分「卡在脱敏」还是「卡在上游」。
- 引擎：超长文本不再「整条不做语义识别」，改为按窗口分段识别 —— 长会话里的大段正文不再整段漏码。
- 面板：日志 tail 通道加长度上限；内存溢出补可归因日志（此前 OOM 只有堆栈、没有端点）。

### 新增
- 设置页：可配置语义识别单请求预算上限（环境变量 `MASKIT_NER_REQ_BUDGET_S` 可硬盘覆盖）。
- 引擎：语义识别缓存命中率与超长文本分段计数随 `/api/engine/metrics` 外发，冷热差异不再靠人肉翻事件库。

---

### Bug Fixes
- Engine: the per-request NER budget cap is now configurable (default **10s**, was a fixed 60s) — a cold cache could burn the full 60s and push the request past the client's 180s timeout (measured: 58.5s masking + 91.7s upstream ≈ 150s).
  ⚠️ **Behaviour change**: after upgrading, semantic recognition degrades sooner on large sessions (≳100KB). Rule-based masking (phones, emails, ID numbers, secrets) is **unaffected** — only free-text Chinese names, organisations and addresses are affected. To restore the old behaviour, raise “Per-request NER budget” in Settings or set `MASKIT_NER_REQ_BUDGET_S`.
- Engine: connection-error events (`resp=0`) now carry `mask=` and `upstream_wait=`, so "stuck in masking" and "stuck upstream" are distinguishable at a glance.
- Engine: over-long text is no longer skipped entirely by semantic recognition; it is now segmented, so big bodies in long sessions are no longer left unmasked.
- Panel: the log tail channel now has a length cap, and out-of-memory errors log an attributable endpoint (previously a bare traceback).

### Added
- Settings: the per-request NER budget cap is configurable (env `MASKIT_NER_REQ_BUDGET_S` overrides it).
- Engine: NER cache hit/miss counters and long-text segmentation counts are exported via `/api/engine/metrics`.

---

## [0.6.0] - 2026-09-28

### 修复
- 引擎：修复大模型生成代码时改写凭据标签（如将连接串 CONNSTR 改写为 PASSWORD/SECRET）导致无法还原的问题，引入凭据标签同义互通反查。
- 引擎：修掉"长会话拖慢整个代理"的队头阻塞——审计扫描窗口由 512KB 收到 128KB 并加时间预算，脱敏线程池按核数自适应（1~4），响应侧的**还原/审计/扫描整体移出事件循环**（流式收尾一并下池）。
- 引擎：脱敏队列改为按字节预算与条数上限准入（超限回 503 + `Retry-After`，带抖动），并在 worker 异常路径上也归还名额；首次在内存上给并发设了天花板。
- 引擎：新增端到端上限（默认 120s，`MASKIT_ENGINE_DEADLINE_S`），超时回结构化 503 而不是无限等待；等待超时不会中断已在跑的 worker。
- 引擎：语义识别加进程级并发信号量与每秒推理预算，过载时**降级但不断链**并记录原因（`global_throttled`）；修掉初始化竞态（并发首调可能建出两个 ONNX 会话）。
- 引擎：浏览器扩展链路解除全局串行 —— 脱敏/文件脱敏/流式还原这些重活移出 `_EXT_LOCK`（多标签页并发时不再互相堵），并把「必须持锁」与「必须不持锁」两侧都写成静态守卫。
- 修复：`audit.scan_max` / `parse_max` / `time_budget_ms` 手改 config.json 后被配置归一化抹掉（自检提示让用户改这三个键，却会被自检自己抹掉）；新增：响应侧等待脱敏线程池超过 2s 时留痕（`aux_wait_ms` 进事件、导出与审计弹窗），并把审计耗时/扫描字节/是否截断真正显示在审计详情弹窗里（此前只在后端落库，前端渲染的是永远取不到值的死分支）。
- 引擎：修掉流式收尾下池引入的两处线程归属问题（延后 `_drop` 可能抹掉同一会话的新实例、审计熔断在 aux 线程回写 `flow.response`），并给审计运行时计数器加锁；审计缓存键补上 `ct` 与响应头摘要（同 body 不同头不再回放旧结论）。
- 引擎：请求体不再被解析两遍；响应侧新增可读的「为什么整包」原因与每条请求的脱敏排队时长，事件详情直接可见。
- 引擎：流式收尾（审计 + 响应扫描）下池，并去掉四处 O(body) 白烧；审计只解码"会被用到的文本"（超 2MB 的响应不再为 128KB 扫描窗口把整份 body 解码成字符串），**响应哈希仍是全量 sha256**（证据语义不变）；同轮修掉"进程名取错 CSV 列导致每次端口判定都白跑一次 8s 超时 PowerShell"的老问题，端口快照改为一次 `tasklist` + 一次 CIM 批量归类（含 5s 缓存）。
- 修复：四处 P0 —— 非流式请求用量恒为 0（拿流式字段做判据）、整包路径 `_drop` 漏传 `expect` 会抹掉同会话新实例、S32 读错键名导致「事件库写失败」永不触发、S03 把自身端口误判成被占用。
- 修复：自检的跨线程共享状态补锁（aux 统计、canary 注册表、`peak_wait_ms`），修掉 `_AUX_PENDING` 双减、S11 零样本误报与 OK_NOTES 与已触发结论自相矛盾；测试不再依赖执行顺序。
- 修复：审计探测窗口不再被模块级常量冻结（改 `audit.scan_max` 立即生效）、等待类指标不再因挂在错误的 gate 下永不显示、`peak_wait_ms` 峰值不再被并发覆盖、事件库队列字节默认值校正为 `max(32MB, workers × 8MB)`。
- 引擎：语义识别预算不足时改为**有界等待**（`MASKIT_NER_WAIT_MS`，默认 2s）：等到即推理，等不到仍降级；新增 `budget_waited` 计数区分「补上了」与「真降级」（随 `/api/engine/metrics` 外发；界面与自检结论暂不展示）。

### 新增
- 设置页：一键自检的结论文案跟随界面语言（中/英），英文界面下不再输出中文结论（含诊断包内嵌的同一份结论）。
- 引擎：503 增加来源归因（上游 / 本机熔断 / 兜底层），事件详情与自检都能一眼区分"是上游拒的还是本机拦的"。
- 设置页：新增**一键自检**（设置 → 健康检查与恢复），把端口、队列、语义识别降级、审计截断、磁盘与容器 CPU 限流翻译成「问题 + 证据 + 建议动作」，只读本机数据、不联网；诊断包同步升级为 schema 2 并内嵌该结论。
- 引擎：新增 `/api/engine/metrics`（走 `/api/` 三重校验）暴露脱敏队列、审计耗时与语义识别治理器状态，供面板与自检共用。

### 文档
- 文档：`README` 增「多并发调优与 503 排查」章节（503 四种来源的分辨方法、容器 CPU 配额与 NER 的关系），`SECURITY.md` 登记本轮新增的环境变量并补上"审计扫描预算"这一能力边界。
- 引擎：启动时对「语义识别已开启但模型缺失」显式告警，并在 README 说明 NER 模型不随源码仓库分发。

---

### Bug Fixes
- Engine: fixed placeholder restoration failure when LLMs rewrite credential labels (e.g. CONNSTR to PASSWORD/SECRET) by introducing synonym credential label reverse-lookup.
- Engine: fixed head-of-line blocking behind long conversations — the audit scan window is now 128KB (was 512KB) with a time budget, the masking pool adapts to the core count (1–4), and response-side restore/audit/scan moved off the event loop (**the streaming finish path included**).
- Engine: the masking queue now admits by byte budget and in-flight count (over-limit answers 503 + a jittered `Retry-After`) and returns the quota even when a worker raises; concurrency finally has an explicit ceiling.
- Engine: added an end-to-end deadline (120 s by default, `MASKIT_ENGINE_DEADLINE_S`) that answers a structured 503 instead of waiting forever; hitting it does not kill the in-flight worker.
- Engine: NER now has a process-wide inference semaphore and a per-second budget, degrading (with a recorded reason, `global_throttled`) instead of breaking the chain; fixed an init race where concurrent first calls could build two ONNX sessions.
- Engine: removed global serialization on the browser-extension path — masking, document masking and stream restore moved out of `_EXT_LOCK` (concurrent tabs no longer queue behind each other), with static guards for both "must lock" and "must not lock".
- Fixed: `audit.scan_max` / `parse_max` / `time_budget_ms` were silently erased from config.json by config normalization (the self-check told users to edit them, then wiped them itself). Added: response-side wait on the masking pool is now traced when it exceeds 2s (`aux_wait_ms` in events, exports and the event dialog), and audit cost/scan-bytes/truncation are now actually rendered in the audit detail dialog (previously DB-only, with the frontend rendering a branch that could never resolve).
- Engine: fixed two thread-ownership issues introduced by offloading the stream finish (a deferred `_drop` could wipe a re-created session, and the audit block wrote `flow.response` on an aux thread), locked the audit runtime counters, and added `ct` + response-header digest to the audit cache key (identical bodies with different headers no longer replay a stale verdict).
- Engine: request bodies are no longer parsed twice; responses now carry a readable "why whole-body" reason and each request reports its mask-queue wait, both visible in the event detail.
- Engine: the streaming finish path (audit + response scan) is now offloaded, and three needless O(body) passes were removed. The audit now decodes only the text it actually uses (responses over 2 MB no longer get a full-body decode just to feed a 128 KB scan window) while the response hash stays a full sha256 (evidence semantics unchanged). The same pass fixed a long-standing bug where the process name was read from the wrong CSV column (so every port ownership check fell through to an 8 s-timeout PowerShell call); port snapshots now use one `tasklist` plus one batched CIM query with a 5 s cache.
- Fixed four P0 defects: non-streaming requests always reported zero usage (a stream-only field was used as the predicate), the whole-body path dropped the `expect` argument and could wipe a re-created session, S32 read the wrong key so "event DB writes failing" never fired, and S03 mistook Maskit's own port for a foreign one.
- Locked the self-check's cross-thread state (aux stats, canary registry, peak_wait_ms) and fixed the double decrement of `_AUX_PENDING`, S11's zero-sample false positive and OK_NOTES contradicting fired findings; tests no longer depend on execution order.
- The audit probe window is no longer frozen by a module-level constant (editing audit.scan_max takes effect immediately), wait metrics are no longer hidden behind the wrong gate, peak_wait_ms can no longer lose updates under concurrency, and the event-queue byte default is corrected to max(32MB, workers x 8MB).
- Engine: NER now waits inside a bounded window (MASKIT_NER_WAIT_MS, 2 s default) when the budget is exhausted — it infers if the budget returns, degrades otherwise; the new budget_waited counter separates "recovered" from real degradation and is exported via /api/engine/metrics only (the UI and the self-check conclusion do not show it yet).

### Added
- Settings: the one-click self-check conclusion now follows the UI language (Chinese/English); an English UI no longer shows Chinese conclusions, including the copy embedded in the diagnostics bundle.
- Engine: 503s are now attributed (upstream / local fail-closed / fallback), so the event detail and the self-check tell upstream rejections apart from local blocking at a glance.
- Settings: added **One-click self-check** (Settings → Health Check & Recovery) turning ports, queueing, NER degradation, audit truncation, disk and container CPU throttling into "problem + evidence + suggested action". It reads local data only and never goes online; the diagnostics bundle is now schema 2 and embeds the conclusion.
- Engine: added `/api/engine/metrics` (behind the `/api/` triple guard) exposing mask-queue, audit-timing and NER-governor state for both the panel and the self-check.

### Docs
- Docs: `README` gained a "concurrency tuning & 503 triage" section (how to tell the four 503 sources apart, why container CPU quotas matter for NER); `SECURITY.md` registers the new environment variables and documents the audit scan budget as an explicit capability boundary.
- Engine: warns loudly at startup when semantic recognition is enabled but the model is missing, and the README now states that the NER model is not distributed with the source repo.

## [0.5.0] - 2026-09-24

### 新增 / Added
- 审计：凭据示例不再被报成「响应投毒」（代码块/低熵形态降为仅记录），新增三档审计预设与审计阻断开关、主动探针临时启用、以及「高风险操作时间线」视图（仅该视图放宽门槛，默认视图不受影响）。
  *Audit: credential examples are no longer reported as response poisoning (code blocks / low-entropy shapes are downgraded to record-only), plus three audit presets with a blocking switch, temporary probe enablement, and a Risky-action timeline view that relaxes the severity floor only inside that view.*
- 审计：新增「危险命令拦截」（审计页 → 主动安全探针）——检测模型下发的删根、擦盘、删库、fork 炸弹等命令并落库到高风险操作时间线，默认只记录不改写，可切换改写或阻断，支持自定义规则与白名单。
  *Audit: added dangerous-command interception (Audit page → Active security probe tab) — detects model-issued commands such as root deletion, disk wiping, DROP DATABASE and fork bombs into the risky-action timeline. Record-only by default, switchable to rewrite or block, with custom rules and an allow list.*

### 修复 / Bug Fixes
- 引擎：修复长会话脱敏阻塞整个代理、在途请求被上游掐断后返回 502 的问题——脱敏重活移出 mitmproxy 事件循环，并给语义识别加单请求总预算、扩充结果缓存。
  *Engine: fixed long conversations blocking the whole proxy and surfacing 502s when in-flight upstream connections were dropped — masking now runs off the mitmproxy event loop, with a per-request NER budget and a larger result cache.*
- 引擎：共享全局态（占位符复用表、自定义词映射、配置热重载）改为互斥 + 原子发布，修掉多线程下的后缀撞车与半填充词表；PEM 私钥规则由 O(n²) 降为线性（1.49MB 病态输入 880ms → 25ms）。
  *Engine: shared state (placeholder reuse tables, custom-word mappings, hot reload) is now mutex-protected and published atomically, fixing cross-thread suffix collisions and partially published word lists; the PEM private-key rule is now linear instead of O(n²) (1.49 MB pathological input: 880 ms → 25 ms).*
- 引擎：占位符复用表改为按窗口批量回收，表满时签发 300 个新占位符由 144ms 降到 1.6ms；TTL 与容量语义不变。
  *Engine: reuse-table pruning is now batched per time window — 300 new placeholders against a full table dropped from 144 ms to 1.6 ms, with TTL and capacity semantics unchanged.*
- 引擎：自定义词映射重建改为「锁外派生 + 锁内换表」（锁序 _SYNC_LOCK → _STATE_LOCK），配置保存时不再让在途脱敏干等。
  *Engine: custom-word mapping rebuild now derives outside the state lock and only swaps tables under it (lock order _SYNC_LOCK → _STATE_LOCK), so live masking no longer waits on a config save.*
- 引擎：语义识别（NER）限流口径修正 —— 单请求总预算由固定 2s 改为按体积伸缩（10s 打底、每 MB +120s、封顶 60s），单条长度上限 2000→20000 字；本轮发生降级时 MASK 事件带 ner_truncated 与原因，不再静默。旧口径可用 `tests/measure_ner_coverage.py --budget 2.0` 复现（200 条/43KB 实测 74~101/200 个人名明文出网，截断点随机器负载浮动，所以不给单一数字），修复后 0。
  *Engine: corrected NER throttling — the per-request budget is now size-aware (10 s base, +120 s/MB, capped at 60 s) instead of a fixed 2 s, and the per-text limit went from 2 000 to 20 000 chars; a degraded round is now flagged in the MASK event via ner_truncated and its reasons. Reproduce the old behaviour with `tests/measure_ner_coverage.py --budget 2.0` (74–101 of 200 names leaked in a 43 KB conversation; the cut point floats with machine load, hence a range), 0 after.*
- 引擎：语义识别的时间闸门按**实测**成本重新标定（单位成本 93µs/字节）。单次调用上限 2s→10s：旧值跑不完一条上限长度文本，导致超长无实体文本每轮重付冷推理且永不进缓存（实测 20000 字 2123/2013/2049ms → 修复后 4806ms 一次、之后 1ms）。请求级每 MB 系数 20s→120s：旧值比实测成本小约 8 倍，中等体积请求会在半途静默停手。
  *Engine: re-calibrated the NER time gates against measured cost (93 µs/byte). Per-call limit 2 s → 10 s: the old value could not finish a max-length text, so long entity-free text re-paid cold inference every round and never entered the cache (measured 2 123/2 013/2 049 ms at 20 000 chars → 4 806 ms once, then 1 ms). Per-MB request budget 20 s → 120 s: the old value was ~8× below measured cost, so mid-sized requests silently stopped halfway.*
- 引擎：跳过原因统一记账（按请求 + 进程级）并加锁；单次超时/推理失败改在发生处记账（`deadline`/`infer_failed`），不再用一个笼统键把异常误报成超时。
  *Engine: skip reasons are now accounted uniformly (per request and process-wide) behind a lock; call timeout and inference failure are recorded where they happen (`deadline` / `infer_failed`) instead of one blanket key that mislabelled exceptions as timeouts.*
- 前端：设置页与事件详情弹窗共用同一份跳过原因标签；设置页改为遍历引擎上报的键（未登记的回退原始键名），不再因为漏加一行就把整条降级从界面上消失。
  *Frontend: the settings page and the event detail dialog now share one set of skip-reason labels; the settings page iterates the keys the engine actually reports (unknown ones fall back to the raw key), so a missing line can no longer hide a whole degradation reason from the UI.*
- 引擎：单次语义识别调用上限 2s→6s —— 旧值低于「跑完一条上限长度文本」的成本，于是超长且无实体的文本每轮都重付冷推理且永不进缓存（实测 20000 字 4806ms/轮 → 修复后 1ms）。
  *Engine: raised the per-call NER time limit from 2 s to 6 s — the old value was below the cost of finishing a max-length text, so long entity-free text re-paid cold inference every round and never entered the cache (measured 4 806 ms per round at 20 000 chars → 1 ms after).*
- 引擎：浏览器扩展链路（`/api/ext/mask`、`/api/ext/mask-file`）补上语义识别总预算与降级上报——响应带 `ner_skipped`，事件带降级标记；降级但零命中时也记一条，不再静默。
  *Engine: the browser-extension endpoints (`/api/ext/mask`, `/api/ext/mask-file`) now open a total NER budget and report degradation — the response carries `ner_skipped` and the event is flagged; a degraded round with zero hits is still recorded instead of staying silent.*
- 前端：事件详情弹窗新增「本轮语义识别降级」提示（原因 × 条数，中英双语）；MASK 与 RESTORE 两条事件都带该信息，详情回源 RESTORE 时同样可见。
  *Frontend: the event detail dialog now shows a “semantic recognition degraded this round” notice (reason × count, bilingual); the flag is carried on both MASK and RESTORE events, so detail lookups that resolve to RESTORE show it too.*
- 本地部署脚本：修复「替换安装文件时命中句柄占用即中止、且中止后不拉起客户端」的问题——改为等进程退出 + 删除/覆盖重试 + 引擎目录先落暂存再换名就位，并保证失败时也拉起客户端并回滚备份。
  *Local deploy script: fixed a mid-swap abort on locked files that left the client stopped — it now waits for processes to exit, retries delete/copy, stages the engine dir before swapping it in, and always restarts the client with a backup rollback on failure.*
- 发版流程：修复预发布版本号（`X.Y.Z-beta.N`）被过严正则误判为「版本分叉」而中止打包的问题，并让版本校验失败时回滚全部版本文件。
  *Release: fixed prerelease versions (`X.Y.Z-beta.N`) being wrongly reported as a version mismatch due to over-strict regexes, and version-check failures now restore all version files.*
- 发版流程：预发布判定改为「tag 含 `-` 即预发布」（不再只认 `-beta`/`-alpha`/`-rc`）。原先 `vX.Y.Z-dev` 这类 tag 会被当成正式版发布，进而产出 `latest.json` 并把 `ghcr.io/...:latest` 指向非正式构建。
  *Release: pre-release detection now treats any tag containing `-` as a pre-release (instead of only `-beta`/`-alpha`/`-rc`). Previously a tag like `vX.Y.Z-dev` was published as a stable release, producing `latest.json` and repointing `ghcr.io/...:latest` at an unreleased build.*

### 优化 / Changed
- 文档：修正对外能力表述——扩展站点支持改为「ChatGPT / Claude / DeepSeek 三站已实测」，附件脱敏补充「未适配站点文件本体不脱敏并弹窗提示」，规则库写明「21 类中默认开启 7 类」，NER 标注默认关闭，并说明「引擎不可用时明文直通＝不脱敏」。
  *Docs: corrected capability claims — extension site support now states the three verified sites, attachment masking notes unmasked files on unsupported sites with a popup warning, the rule library states that 7 of 21 rules are on by default, NER is marked off by default, and "engine down = unmasked passthrough" is documented.*

## [0.4.0] - 2026-09-21

### 新增 / Added
- 浏览器扩展：新增 XMLHttpRequest（XHR）请求与单文件/Blob 直传拦截，覆盖现代 Web AI 文件上传与对象存储直传场景。
  *Browser extension: added XMLHttpRequest and single-file/Blob upload interception, protecting modern web-AI file uploads and object storage direct uploads.*
- 浏览器扩展：设置页新增老版 Office 文档（.doc / .xls）自动转码脱敏开关，并补注文档格式支持清单。
  *Browser extension: added auto-convert & mask switch for legacy Office documents (.doc / .xls) with supported formats list in settings.*
- 拦截日志：类型筛选新增「浏览器扩展」大类并精简收敛底层原语，列表强化显示浏览器扩展与文档脱敏徽标。
  *Logs: added Browser Extension category in type filter, consolidated low-level primitives, and added badges for extension and doc masking.*

### 修复 / Bug Fixes
- 浏览器扩展：修复 DeepSeek 网页版 XHR 流式回复中占位符未还原的问题（XHR 响应还原目前**仅覆盖 DeepSeek**；附件上传场景尚未适配）。
  *Browser extension: fixed unrestored placeholders in XHR-streamed replies on DeepSeek web (XHR response restoration currently covers DeepSeek only; attachment uploads are not yet supported).*
- 浏览器扩展：修复脱敏桥超时响应未还原与广泛模式读取失败导致的静默放行问题。
  *Browser extension: fixed unrestored responses after bridge timeouts and silent bypasses when wide-mode failed to load.*
- 浏览器扩展：修复正文特征词导致会话复用失效，以及 URLSearchParams 表单与同步 XHR 漏脱敏问题。
  *Browser extension: fixed session-reuse breakage caused by typing-probe false positives, plus unmasked URLSearchParams and sync XHR requests.*
- 浏览器扩展：修复服务工作线程冷启动后「引擎不可用即阻断」配置丢失，以及部分异常路径静默放行的问题。
  *Browser extension: fixed lost "block on engine down" setting after service-worker restart and silent bypasses on exception paths.*
- 浏览器扩展：完善 Claude / DeepSeek 等网页端单数 `/completion` 路径匹配，补全签发表校验诊断日志。
  *Browser extension: improved path matching for singular `/completion` endpoints and added diagnostic logs for signature validation.*
- 引擎：修复 Office 文档重压缩体积无法与原始字节对齐时静默返回原文的问题，确保始终脱敏出网。
  *Engine: fixed original document leakage when OOXML recompression length misaligned, ensuring masked bytes are always sent.*
- 引擎：修复大写 Content-Type 响应未还原与超大 JSON 解析阻塞问题，收敛漏脱敏上报去重缓存。
  *Engine: fixed unrestored uppercase Content-Type responses, event loop stalls on huge JSONs, and bounded extension deduplication tables.*
- 发版流程：修复浅克隆下扩展变更自动检测失效的问题。
  *Release: fixed extension change detection failing under shallow git clones.*

## [0.3.2] - 2026-09-20

### 修复 / Bug Fixes
- 浏览器扩展：修复桌面端设置页误将内部协议 `http://tauri.localhost` 显示为服务地址的问题，自动回显 `http://127.0.0.1:5801` 并增加一键复制按钮。
  *Browser extension: fix desktop settings page incorrectly showing internal `http://tauri.localhost` as engine URL; now displays `http://127.0.0.1:5801` with a one-click copy button.*

### 优化 / Changed
- 界面文案产品化：全面去除开发者内部黑话，将“旋转令牌”通俗化优化为“重置令牌”，重构服务异常阻断与高级设置的引导说明。
  *UI text refinement: replaced internal jargon with clear descriptions, renamed "Rotate Token" to "Reset Token", and polished explanations across settings.*

## [0.3.1] - 2026-09-19

### 新增 / Added
- 全端全功能一体包（Windows、macOS、Docker）：CI 发布流水线自动化拉取本地 NER 模型并完整打包入包，开箱即用，免去手动下载配置。
  *All-in-One packages across all platforms (Windows, macOS, Docker): the CI release pipeline automatically fetches the local NER model and bundles it out-of-the-box, eliminating manual downloads.*

### 优化 / Changed
- Docker 构建加速与解耦：前端静态构建改用宿主原生架构执行（`--platform=$BUILDPLATFORM`），消除 QEMU 模拟 Node.js 导致的构建死锁；桌面端发版与 Docker 解耦。
  *Docker build acceleration & decoupling: frontend static build now runs on host native platform (`--platform=$BUILDPLATFORM`), removing QEMU emulation deadlocks; desktop release decoupled from Docker.*

## [0.3.0] - 2026-09-19

### 新增 / Added
- 内置本地 AI 实体识别（NER，配置项 `ner_enabled`，默认关）：本地 ONNX 模型识别人名 / 机构 / 地址，补齐确定性规则覆盖不到的自由文本；设置页可开关，模型或依赖缺失时界面与健康检查直接说明原因。实测「规则 + NER」联动下，样例集敏感值的明文残留从 74% 降到 11%。
  **全功能一体包**：Windows 官方安装包已完整内置本地语义识别模型（All-in-One 全功能一体包，开箱即用，无需额外下载或配置），设置页开启即可直接使用。
  *New built-in local AI entity recognition (NER, config key `ner_enabled`, off by default): a local ONNX model detects person / organisation / address names that deterministic rules cannot cover; toggle in settings, and the reason is spelled out in the UI and health check when the model or its dependencies are missing. On the sample set, combining rules with NER cuts the plaintext left in requests from 74% to 11%.*
  *All-in-One package: The official Windows installer bundles the local semantic recognition model out-of-the-box (All-in-One package, no extra downloads or configuration required), simply enable in settings to use.*
- 安全审计新增提示词注入检测：伪造协议级系统轮次、索要系统提示词、凭据外发指令、base64/转义编码绕过；泛化的「忽略以上指令」句式只在同现客观载荷时上报，避免把模型讲解误判成投毒。
  *New prompt-injection detection in the security audit: faked protocol-level system turns, system-prompt extraction requests, credential-exfil instructions, and base64/escape-encoded payloads; ordinary "ignore previous instructions" wording is reported only when an objective payload co-occurs, so explanations are not mistaken for poisoning.*
- 扩展设置页新增「推荐站点」：18 个国内外常见 AI 站点一键授权添加（含 Gemini / Grok / Perplexity / Copilot / Mistral / Poe、DeepSeek / 豆包 / 通义千问 / Qwen / Kimi / 元宝 / 智谱 / 文心一言 / 讯飞星火 / 小米 MiMo），路径未实测的站点统一打「未实测」标记。
  *New "Recommended sites" list in the extension options page: 18 common AI sites added with a single grant (Gemini, Grok, Perplexity, Copilot, Mistral, Poe, DeepSeek, Doubao, Tongyi Qianwen, Qwen, Kimi, Yuanbao, ChatGLM, ERNIE Bot, iFlytek Spark, Xiaomi MiMo). Sites whose request paths are unverified are marked as such.*
- 浏览器扩展桥接（`extension/`，Chrome/Edge MV3）：把网页版 AI（ChatGPT / Claude）发出的请求接入本地引擎打码、回包流式还原。100% 本地运算，零外传。
  *Browser extension bridge (`extension/`, Chrome/Edge MV3): routes web-AI (ChatGPT / Claude) requests through the local engine for masking and restores responses as they stream. 100% local, zero egress.*
- 引擎新增 `/api/ext/ping|mask|restore|rotate-token` 四个端点与 `ext_bridge_enabled` / `ext_token` / `ext_block_when_engine_down` / `ext_record_events` 四个配置项。
  *New engine endpoints `/api/ext/{ping,mask,restore,rotate-token}` and config keys `ext_bridge_enabled` / `ext_token` / `ext_block_when_engine_down` / `ext_record_events`.*
- 事件与统计新增「入口」维度（代理链路 / 浏览器扩展）：事件页可筛选，词榜与首页词明细按入口分组同屏，分享战绩卡改为仅统计代理链路并在卡面标注口径。
  *New "ingress" dimension (proxy link vs browser extension) in events and stats: filterable in the log page, word rankings grouped side by side, and the share card now covers only the proxy link with its scope stated on the card.*
- 设置页新增「浏览器扩展」区块（链路开关、访问令牌、旋转确认），高级设置新增「记录浏览器扩展流量」开关（默认开）。
  *New "Browser extension" settings section (toggle, token, rotation confirmation) and a "Record browser-extension traffic" switch under advanced settings (on by default).*
- 内网 IPv6 规则（`IPV6_PRIVATE`，默认关）：fe80:: 链路本地与 fc00::/7 ULA，语义校验排除公网/文档段与 MAC 地址。
  *Private IPv6 rule (`IPV6_PRIVATE`, default off): fe80:: link-local and fc00::/7 ULA, with semantic validation excluding public/doc ranges and MAC addresses.*
- USCC 校验位验证（GB 32100-2015 MOD31）：开启规则后误伤率压至 1/31。
  *USCC check-digit validation (GB 32100-2015 MOD31): false-positive rate down to 1/31 when the rule is enabled.*
- README 部署章节补单端口模式（5802 路径前缀路由）说明。
  *README deployment docs: single-port mode (5802 path-prefix routing) section.*
- 仪表盘新增「出口代理已启用但无客户端勾选」状态横幅与「MASKIT_PANEL_TOKEN 被忽略」提醒（stderr 双写 + 面板可见）。
  *Dashboard banners for "egress enabled but unused" and "MASKIT_PANEL_TOKEN rejected" (now also double-written to stderr).*
- 浏览器扩展静态门禁（`scripts/check-extension.mjs`）并入全量门禁（13 → 14 项）：校验扩展 i18n 双语键集、脚本加载顺序、manifest 与静态站点清单一致性、驼峰 `runAt`、本机外请求等红线；新增 JS 引用的 DOM id 必须存在于对应 HTML（拦住「按钮点了没反应」那一类）。
  *New browser-extension static gate (`scripts/check-extension.mjs`) added to the full gate set (13 → 14 items): checks i18n key parity, script load order, manifest/site-list consistency, camelCase `runAt`, and off-machine request red lines; now also asserts every DOM id referenced by JS exists in the matching HTML (catches the "buttons do nothing" class).*
- 自定义敏感词改用确定性占位符 + 常驻映射：同一敏感词跨会话、跨重启都拿到同一后缀，长任务与 Agent 工具调用不再因 TTL 过期或引擎重启而还原不回来。
  *Custom sensitive words now use deterministic placeholders with a resident mapping: the same word gets the same suffix across sessions and restarts, so long tasks and agent tool calls no longer become unrestorable after TTL expiry or an engine restart.*
- 浏览器扩展新增独立发布包 `Maskit_<版本>_extension.zip`，随 Release 一起分发：扩展不在桌面安装包里，不用源码的用户此前无处可下，现在下载解压即可在 `chrome://extensions` 加载。
  *The browser extension now ships as its own release asset, `Maskit_<version>_extension.zip`: it is not inside the desktop installer, so web-app users without the source tree had nowhere to get it — now they download, unzip and load it from `chrome://extensions`.*

### 修复 / Bug Fixes
- 引擎：消除 Python 3.13 下子进程 `bufsize=1` 二进制模式运行告警，发版脚本增加一体包模型完整性自检与前置门禁。
  *Engine: eliminate Python 3.13 RuntimeWarning on subprocess `bufsize=1` in binary mode; add all-in-one bundle preflight gates to release scripts.*
- 脱敏：NER 在经规则替换后的文本上识别实体会导致上下文被截断、实体残片明文泄漏（如「西城区」被打码后，其后的「网点营业厅」失去前序上下文漏打码）；现改为在干净原文上抽取实体，经 OffsetMap 坐标单调映射回伤疤文本，并在映射失败时安全降级跳过 NER、绝不混用原文与伤疤坐标系，同起点实体按长区间贪心优先。
  *Masking: running NER on text already mutated by deterministic rules truncated entity context and leaked entity fragments in plaintext (e.g. masking "Xicheng District" caused following "branch office" to lose its context and go unmasked); entities are now extracted from the clean original and translated back via a monotonic OffsetMap, with graceful degradation skipping NER on mapping errors without cross-coordinate mixing, and greedy longest-span selection for identical starts.*
- 脱敏：数值型敏感值、敏感值当 JSON 键名、重复键三条路径既不命中也不抛异常，于是「零改写」分支把客户端原始字节原样放行——明文出网，而 fail-closed 只兜异常、兜不住「静默判定为无需改写」。三条现全部覆盖；协议字段、工具名与 JSON Schema 骨架按白名单保持原样。
  *Masking: three paths — numeric sensitive values, sensitive values used as JSON key names, and duplicate keys — neither matched nor raised, so the zero-rewrite branch passed the client's original bytes upstream verbatim: plaintext egress, and fail-closed only covers exceptions, not a silent "no rewrite needed". All three are covered now; protocol fields, tool names and JSON Schema skeletons stay intact via a whitelist.*
- 脱敏：顶层键名扫描只在扩展链路生效，同一个请求体走代理链路与走扩展链路会得到不同结果；两条链路现共用同一判据。
  *Masking: top-level key-name scanning only applied on the extension link, so the same request body produced different results through the proxy link; both links now share one predicate.*
- 扩展：扩展总开关关闭（`enabled=false`）后内容脚本照常送原文打码、页面照常被改写，而 popup 显示「已停用」；文本与文档两条链路现已认账。
  *Extension: with the master switch off (`enabled=false`) the content script kept sending plaintext for masking and pages kept being rewritten while the popup said "disabled"; both the text and document links now honour it.*
- 扩展：令牌可被发往任意外域——地址框旁的「测试连接」按钮不校验主机就存盘，而真正持有令牌的 SW 也不自校验；现校验下沉到 SW 并只允许 127.0.0.1 / localhost。
  *Extension: the token could be sent to an arbitrary host — the "test connection" button next to the address field saved without any host check, and the service worker that actually holds the token did not validate either; the check now lives in the service worker and only 127.0.0.1 / localhost are allowed.*
- 扩展：≤80 字符的写请求整体跳过打码（与 multipart 分支不一致），属静默未脱敏；下限降到 8。
  *Extension: write requests of ≤80 characters skipped masking entirely (inconsistent with the multipart branch) — a silent unmasked path; the floor is now 8.*
- 扩展：24–25MB 的 Office 附件必然硬失败——整份文件 base64 后超过引擎 32MB 闸门，413 被当作阻断 → 页面直接网络错误；上限对齐到 23MB，超限改为原样透传并明确提示未脱敏。
  *Extension: Office attachments of 24–25 MB always failed hard — base64 inflation pushed the body past the engine's 32 MB gate, the 413 counted as blocking, and the page saw a network error; the limit is aligned to 23 MB, and oversize files now pass through with an explicit "not masked" notice.*
- 扩展：`/api/ext/restore` 没有体积闸门、`ext_frames` 没有条目上限，启用站点上的任意脚本都能用它撑大引擎内存；两者均已补齐。
  *Extension: `/api/ext/restore` had no size gate and `ext_frames` no entry cap, so any script on an enabled site could grow engine memory; both are now bounded.*
- 扩展：扩展链路落库的事件对象里，`dialog` / `req_preview` / `resp_preview` 直接写原文切片，凭据因此进了本地事件库（`items[]` 本身是合规的，只看它就发现不了）；写侧与 `/api/logs` 读侧现都做凭据清洗，普通 PII 原文照常保留供详情弹窗对照。
  *Extension: the event object written by the extension link put raw text slices into `dialog` / `req_preview` / `resp_preview`, so credentials reached the local event store (`items[]` itself was compliant, which is why checking only that missed it); both the write side and the `/api/logs` read side now scrub credentials, while ordinary PII plaintext is still kept for the detail dialog's before/after view.*
- 审计：PEM 私钥正则在「只有 BEGIN 没有 END」的文本上二次回溯，12KB 响应体就要约 2.8 秒，且审计扫描吃全量响应体——上游回一个畸形 4xx 就能把本地代理的事件循环 CPU 打满；现改为线性匹配，并把扫描输入截断（结构化解析仍读全量，否则换芯检测会静默失效）。
  *Audit: the PEM private-key regex backtracked quadratically on text containing BEGIN without END — about 2.8 s for a 12 KB body — and the audit scanned the full response body, so one malformed 4xx from upstream could saturate the local proxy's event loop; matching is now linear and the scan input is truncated (structured parsing still reads everything, otherwise model-swap detection would silently break).*
- 审计：换芯检测被「响应文本块非空」门控，而判定只看模型字段——tool_use-only、reasoning-only、拒答空答这些编程助手最主流的响应形态上检测完全失效，恶意中转回一个空 content 即可绕过；现已与文本内容解耦。
  *Audit: model-swap detection was gated on "response has a non-empty text chunk" although the verdict only uses the model field, so it was entirely dead on the response shapes coding assistants mostly produce — tool_use-only, reasoning-only, empty refusals — and a malicious relay could bypass it by returning an empty content; detection is now decoupled from text content.*
- 审计：审计中心在后端读失败（引擎未运行 / 5xx / 令牌失效）时渲染成绿色「未发现任何篡改或泄漏行为」，把「没读到」显示成「没问题」；现区分两者并给出失败原因与重试，同时说明筛选只作用于最近 500 条。
  *Audit: when the backend read failed (engine down, 5xx, invalid token) the audit centre rendered the green "no tampering or leakage detected" state, showing "nothing read" as "nothing wrong"; the two are now distinguished, with the failure reason and a retry, plus a note that filters only cover the latest 500 events.*
- 审计：清空审计留痕没有二次确认，误点即丢失唯一的篡改/泄漏证据链；已加确认弹窗。
  *Audit: clearing the audit trail had no confirmation, so a stray click destroyed the only tampering/leakage evidence chain; a confirmation dialog was added.*
- 审计：讲解 ChatML / Llama 特殊 token 的回复被误判为提示词注入（成对标记齐全即报 MEDIUM）；现跳过代码块并要求标记行首锚定，真注入照常检出。
  *Audit: answers explaining ChatML / Llama special tokens were flagged as prompt injection (two markers in a row meant MEDIUM); code blocks are now skipped and a marker must be line-anchored, while real injections are still detected.*
- 审计：SSE 解析要求 `data:` 后必须带空格，而规范里空格可选——发无空格形态的上游会让换芯与流异常两项审计静默失效（还原路径不受影响，所以表面完全正常）；已按规范解析。
  *Audit: SSE parsing required a space after `data:` although the spec makes it optional, so upstreams emitting the no-space form silently disabled model-swap and stream-anomaly auditing (the restore path was unaffected, so nothing looked wrong); parsing now follows the spec.*
- NER：预算耗尽或推理异常时的**部分**实体结果被写入缓存，此后该文本一直返回残缺结果；同时空结果不写负缓存导致无实体的长文本每次重复推理。现只缓存完整结果，空结果也进负缓存。
  *NER: partial entity results from an exhausted budget or an inference error were written to the cache, so that text kept returning incomplete results; empty results were also not negatively cached, so entity-free long text was re-inferred on every request. Only complete results are cached now, and empty results are negatively cached too.*
- NER：地名识别把「北京」「中国」这类裸行政区当成地址脱敏，造成过度脱敏与词榜噪声；现跳过裸行政区（含区/省/自治区后缀），带门牌或机构名的地址照常识别。
  *NER: bare administrative names such as "Beijing" or "China" were masked as addresses, over-masking and polluting the word rankings; bare regions (including district/province/autonomous-region suffixes) are now skipped, while addresses carrying a street number or a place name are still detected.*
- NER：实体标签为空时索引越界抛异常；重叠实体的裁剪按起点整条丢弃，在被后缀扩充推过起点时会把尾部区间漏成明文。两处均已修。
  *NER: an empty entity label caused an index error, and overlap trimming dropped whole entities by start offset, leaking the tail span as plaintext when a suffix expansion pushed past the next start. Both fixed.*
- 打包：`.dockerignore` 没有排除 99MB 的 NER 模型目录，而容器根本不装 `onnxruntime` / `tokenizers`，带进去只是白占镜像层；同时误把根目录冒烟语料的排除项覆盖成了模型子目录。已修正。
  *Build: `.dockerignore` did not exclude the 99 MB NER model directory even though the container ships neither `onnxruntime` nor `tokenizers`, wasting an image layer; it had also overwritten the smoke-data exclusion with a model subdirectory. Both corrected.*
- 文档：NER 的「明文残留 74%→11%」未标注前提（模型与 `onnxruntime` 不在官方安装包与 Docker 镜像里），已补注。
  *Docs: the NER "plaintext left 74% → 11%" figure lacked its prerequisite (the model and `onnxruntime` ship in neither the official installer nor the Docker image); noted now.*
- 浏览器扩展：在面板重新打开桥接开关（或用户改对令牌）后，扩展侧退避仍把接下来的请求按直通发出去——最长 5s 明文出网且页面无任何提示；现首次进入退避的下一次调用立刻探测，探测再失败仍保持 5s 间隔（防洪不变），并把两条已与实现漂移的扩展 e2e 断言改成真契约。
  *Browser extension: after the bridge switch was turned back on in the panel (or the token fixed), the extension's backoff still passed the following requests straight through — up to 5 s of plaintext egress with no signal on the page; the next call after first entering the backoff now probes immediately, repeated failures keep the 5 s spacing (flood protection unchanged), and two extension e2e assertions that had drifted from the implementation were rewritten to the real contract.*
- 脱敏：整词匹配（`sensitive_word_whole`）对中文词等于「永不脱敏」——汉字之间没有词边界，把汉字放进两侧边界字符类后，开了整词的中文词 100% 漏打码且毫无提示；现按词形分档（中文词退化为子串匹配，宁可多打码不可漏打码），并把一条恒为真的整词断言改成真断言。
  *Masking: whole-word mode (`sensitive_word_whole`) silently disabled masking for Chinese words, since CJK text has no word boundaries and including CJK in the boundary class left them unmasked with no warning; boundaries are now picked per word shape (CJK falls back to substring matching, over-masking rather than leaking) and a vacuously-true whole-word assertion was replaced with real ones.*
- 脱敏：新增自定义敏感词不与全局占位符后缀查重，撞上活跃后缀（同标签即完整占位符相同）时会静默改写该占位符指向，换会话后把另一实体的原文还原到它身上；现并入全局后缀索引避让并加回归用例。
  *Masking: a newly added custom word did not check the global placeholder suffix index, so a collision with a live suffix (same label meant the identical placeholder) silently repointed that placeholder and restored another entity's plaintext at its position in later sessions; new words now avoid every live suffix, with a regression test.*
- 配置：`default_config()` 漏声明 `ner_enabled` / `sensitive_word_whole` / `wizard_done` / `meta`，config.json 损坏走降级分支时这几个键经增量接口保存会被判「未知配置项」400；已补齐并加键位对齐回归。
  *Config: `default_config()` left `ner_enabled` / `sensitive_word_whole` / `wizard_done` / `meta` undeclared, so on the degraded path (corrupt config.json) patching them answered 400 "unknown config key"; all are declared now, with a key-parity regression added.*
- 脱敏：开启 NER 时，实体若与已有占位符相交，整段（含其中的明文）会被原样放行——多轮对话历史带回占位符即触发，属漏脱敏。现按区间替换并在占位符边界切开，两侧明文分别打码；同时去掉「每个实体做一次全文正则替换」带来的二次耗时。
  *Masking: with NER on, an entity overlapping an existing placeholder was dropped whole and its plaintext went upstream — any multi-turn history carrying placeholders triggered it. Entities are now applied by span and split at placeholder boundaries so both sides get masked; the per-entity full-text replacement (69 s on a 100k-character body) is gone.*
- 脱敏：NER 的失败路径此前完全静默（模型缺失、依赖未装、推理异常、超长跳过、预算耗尽），表现为「开了没效果」。现每类原因留一条日志，并在 `/api/status` 与 `/api/health` 暴露可用性；超长文本与时间预算加硬上限，不再可能把代理冻住。
  *Masking: NER failure paths were completely silent (missing model, missing dependencies, inference errors, over-length skips, exhausted budget), looking like "enabled but no effect". Each cause now logs once and availability is exposed via `/api/status` and `/api/health`; long text and time budgets are now hard-capped so the proxy can no longer be frozen.*
- 审计：`/api/audit/events` 的读侧降噪过滤被一并作用在**检测**读路径上，被隐藏的信号在风险矩阵里永远看不到，而矩阵照样显示绿色。探针结果聚合现已显式绕开该过滤。
  *Audit: the read-side noise filter on `/api/audit/events` also applied to the detection read path, so hidden signals could never surface in the risk matrix while it still rendered green. Probe aggregation now bypasses that filter explicitly.*
- 统计：首页与统计页的「告警」不含审计高危信号，换芯、投毒、凭据外发只能靠主动翻审计页才能发现。现按同一口径并入（含按小时与按天曲线）。
  *Stats: the "alerts" figure on the dashboard and stats page excluded audit high-severity findings, so model swaps, poisoning and credential exfiltration were only discoverable by opening the audit page. They are now folded into the same figure, hourly and daily curves included.*
- 打包：`build.ps1` 的运行时产物清理会连 NER 模型自带的 `config.json` 一起删掉（该目录不入库，删了不可恢复）；PyInstaller spec 又无条件收录该目录（干净检出上直接构建失败），且 excludes 排掉了 NER 必需的 numpy / tokenizers。三处已修，并新增打包前模型完整性自检。
  *Build: `build.ps1`'s runtime-artifact cleanup also deleted the NER model's own `config.json` (the directory is not in git, so this was unrecoverable); the PyInstaller spec then included that directory unconditionally (failing clean-checkout builds) while `excludes` dropped the numpy / tokenizers the NER engine needs. All three are fixed, with a pre-pack model integrity check added.*
- 测试：NER 用例硬断言模型在位，门禁结果取决于本机是否恰好有那个 98MB 目录（本地绿、CI 红）。模型相关用例改为 skip 守卫，并补上不依赖模型的回归：实体与占位符相交不得漏明文、失败必须留痕、长度与预算护栏。
  *Tests: NER cases hard-asserted the model was present, so the gate depended on whether the machine happened to have that 98 MB directory (green locally, red in CI). Model-dependent cases now skip, and model-free regressions were added: entities overlapping placeholders must not leak plaintext, failures must be logged, and the length/budget guardrails must hold.*
- 安全审计：模型换芯检测在所有 OpenAI 兼容流式响应上完全失效（响应 model 只在 Claude 的 message_start 里提取），现已覆盖流式 chunk；同时新增同家族「偷偷换档」检测（gpt-4o → gpt-4o-mini 记中危）。
  *Security audit: identity-swap detection was dead on every OpenAI-compatible streaming response (the response model was read only from Claude's message_start); it now covers stream chunks, and same-family tier downgrades (gpt-4o → gpt-4o-mini) are reported as medium.*
- 安全审计：同一次换芯会落库两条完全相同的发现（主检测块被复制成两份）。
  *Security audit: a single identity swap was recorded twice (the main detection block had been duplicated).*
- 浏览器扩展：同一个 SSE 事件块里混有两种 data 行时，未命中豆包信封的行既不还原也不再交给标准管线，占位符原样留在页面上。
  *Browser extension: when one SSE event block carried two data lines, lines that missed the Doubao envelope were neither restored nor handed to the standard pipeline, leaving raw placeholders on the page.*
- 脱敏还原：收尾补发在无模板可克隆时裸拼文本，SSE/NDJSON 客户端按规范整行忽略导致丢字；整包 NDJSON 回退路径还漏了收尾补发。
  *Restore: the tail flush appended bare text when no template was available, which SSE/NDJSON clients discard as an unparsable line; the bulk NDJSON fallback path also skipped the tail flush entirely.*
- 脱敏还原：响应嵌套超过 24 层时占位符既不还原也不计数，排障时分不清「没还原」和「本来就没有占位符」。
  *Restore: placeholders in responses nested deeper than 24 levels were neither restored nor counted, making "not restored" indistinguishable from "nothing to restore".*
- 浏览器扩展：文件脱敏失败（引擎超时/掩码失败/解包失败）时 popup 仍报「已脱敏 N 个文件」，把最危险的失败模式包装成成功。
  *Browser extension: when file masking failed (engine timeout, mask failure, unpack failure) the popup still reported "N files masked", disguising the most dangerous failure mode as success.*
- 浏览器扩展：模型逐 token 输出时占位符会被 SSE 事件边界切开，页面上留下裸 `{{...}}` 而不是还原成原文。现改由引擎按事件与字段粒度还原（与代理链路同一份实现），并顺带消除正文与工具参数共用一个还原缓冲导致的串字。
  *Browser extension: placeholders split across SSE event boundaries while the model streamed token by token, leaving raw `{{...}}` on the page instead of the original text. Restoration now runs per event and per field in the engine (the same implementation the proxy link uses), which also removes the text corruption caused by sharing one restore buffer between message text and tool arguments.*
- 浏览器扩展：引擎状态不会随实际情况更新——引擎关掉后 popup 仍绿标（状态停在上一次的值），改对令牌后红标也不消失（启动时空令牌必然吃一次 403，状态被钉死）。现已按 ping 结果显式更新状态。
  *Browser extension: engine status never followed reality — the popup stayed green after the engine was stopped (status frozen at its previous value) and stayed red after the token was fixed (a cold start always takes one 403 with an empty token, pinning the status). Status is now updated explicitly from the ping result.*
- 浏览器扩展：拦截默认采用精准对话模式（已知对话接口），杜绝非对话业务数据污染，并保留广泛模式开关供按需启用。
  *Browser extension: interception now defaults to precise mode (known chat endpoints) to avoid contaminating non-chat data, with an optional wide mode switch retained.*
- 浏览器扩展：附件（multipart）此前整包跳过，文本字段里的敏感信息裸着发出。现按字段处理——文本字段打码、文件原样透传、boundary 重新生成；检测到图片/文件时弹窗明说「附件内容不脱敏」。
  *Browser extension: multipart attachments were skipped wholesale, leaking whatever sensitive text sat in their text fields. Now handled field by field — text fields masked, files passed through byte-for-byte, boundary regenerated — and the popup states plainly that attachment contents are not masked.*
- 浏览器扩展：检测不到本地引擎时不再静默不生效，弹窗显示「未检测到本地程序」并给出下载地址（地址由 manifest 的 homepage_url 推导，扩展代码内无外域字面 URL）；令牌错误时不显示该引导，避免把人带去重装。
  *Browser extension: no longer fails silently when the local engine is missing — the popup says so and offers a download link (derived from the manifest's `homepage_url`, so no off-machine URL literal lives in extension code). The hint is suppressed on token errors so users are not sent to reinstall.*
- 浏览器扩展：删掉的站点仍在打码。ChatGPT / Claude 是 manifest 静态注册的脚本，无法用 API 注销，用户删除后脚本照样注入、照样送 body，界面却显示「已删除」；现在以配置为准在打码入口兜底，不启用就不打码。同时去掉设置页「内置 / 已添加」标签，所有站点一律可新增可删除。
  *Browser extension: deleted sites were still being masked. ChatGPT / Claude are statically declared in the manifest and cannot be unregistered via API, so their scripts kept injecting and forwarding bodies while the UI said "deleted". Masking now honours the config at the entry point, and the options page no longer labels any site "built-in" — every site can be added and removed alike.*
- 浏览器扩展：推荐站点里两个域名是错的、四个海外站点的对话接口漏过路径白名单，加起来 6 个站「添加了却完全不脱敏」（页面毫无异常）。域名按实测落点纠正（文心一言 yiyan.baidu.com → wenxin.baidu.com，小米 MiMo xiaomimimo.com → mimo.xiaomi.com），白名单补 Gemini / Grok / Perplexity / Poe 的 RPC 形态路径；未登录探测确认「命中上述路径形态的请求必被打码」，这 16 个站的真实对话路径仍未验证，界面维持「未实测」标记。
  *Browser extension: two recommended domains were wrong and four overseas sites' chat endpoints slipped past the path allowlist — 6 sites were "added but never masked", with no visible symptom. Domains corrected to where the sites actually land (ERNIE Bot `yiyan.baidu.com` → `wenxin.baidu.com`, Xiaomi MiMo `xiaomimimo.com` → `mimo.xiaomi.com`) and RPC-style paths added for Gemini / Grok / Perplexity / Poe. A logged-out probe confirms requests matching those path shapes are always masked; the real chat endpoints of those 16 sites remain unverified, so the UI keeps the "unverified" mark.*
- 浏览器扩展：多个时机同时重注册动态脚本（安装 / 启动 / 设置页刷新）会互相踩，Chrome 报重复脚本 ID 后该站点静默不注入。已加并发锁，同一时刻只跑一次重注册。
  *Browser extension: concurrent re-registrations (install / startup / options resync) raced each other and Chrome rejected some with a duplicate script ID, silently dropping injection for those sites. Now serialised with an in-flight lock.*
- 扩展设置页与后台的通信整体失灵（「测试连接」必失败、会话占用恒空白、添加站点拿不到重注册确认）：后台用 `!sender.tab` 判断"是不是扩展自己的页面"，而以标签页打开的设置页 `sender.tab` 是有值的，导致管理消息全部超时。已改为按 `sender.url` 的 scheme 判定，并加静态门禁拦住同类写法。
  *Extension options page could not talk to its background worker at all ("Test connection" always failed, session usage stayed blank, added sites reported no confirmation) because the background judged "extension's own page" by `!sender.tab`, while an options page opened as a tab does have `sender.tab`. Now judged by the `sender.url` scheme, with a static gate to block the same mistake.*
- 扩展添加站点：后台没回应时不再报「已保存」成功，改为黄标提示需重新加载（写进存储 ≠ 脚本真的注入了）。
  *Adding a site no longer reports success when the background does not respond; it warns that a reload is needed (persisted ≠ actually injected).*
- 扩展弹窗的「设置 / 刷新」按钮点了没反应：`popup.html` 漏写 `id="recentTitle"`，渲染时抛异常把初始化掐断在绑定按钮之前；已补齐 id，并把事件绑定提到取数之前，渲染失败不再连坐按钮。
  *Extension popup's Settings/Refresh buttons did nothing: `popup.html` was missing `id="recentTitle"`, so a render-time error aborted initialisation before the click handlers were bound. The id is restored and binding now happens before data loading, so a render failure can no longer take the buttons down.*
- 透传兜底层：https 出口代理按 TLS 编排 CONNECT（原明文直连必握手失败）；上游空闲超时 900s→300s，mid-stream 失败不再叠加错误状态行；同名多值请求头合并转发不再丢值；恢复透传 accept-encoding（仅还原映射非空时降级为 gzip/deflate 并流式解压后再还原，br/zstd 在该情形下被拒；映射为空则原样透传）。
  *Passthrough: https egress proxies now do TLS-then-CONNECT (was plaintext and always failed); upstream idle timeout 900s→300s with no status-line corruption on mid-stream failures; duplicate request headers joined instead of dropped; Accept-Encoding passed through again (degraded to gzip/deflate with stream decompression only while a restore map is active — br/zstd are dropped in that case — and passed through untouched otherwise).*
- 扩展桥接：令牌失效或面板关开关时不再每个流式分片都重试（原先一条回答就把引擎 800 行运行日志冲干净），改为退避 + 每 5 秒低速探测，改对令牌后自动秒级恢复；popup 红标文案区分「token 失效」与「引擎未运行」。
  *Extension bridge: no longer retries on every streaming chunk when the token is invalid or the panel switch is off (a single answer used to wipe the engine's 800-line runtime log). Now backed off with a 5s low-rate probe that self-heals seconds after the token is fixed; the popup red status distinguishes "token invalid" from "engine not running".*
- 诊断包泄漏明文敏感词：词榜的词面在「统计记录明文」开启时是明文，原先原样进包（诊断包是发给开发者的），现只脱敏词面、保留类别与计数。
  *Diagnostics bundle leaked plaintext sensitive words: word faces are plaintext when "record plaintext words" is on, and were shipped as-is in a bundle meant to be sent to developers. Now only the word face is scrubbed; labels and counts are kept.*
- 重复的浏览器扩展设置页「在本机面板旋转令牌」按钮永远失败（该端点需要面板令牌，扩展只有扩展令牌），改为打开面板设置页。
  *The browser-extension options page's "rotate token in the panel" button could never succeed (that endpoint requires the panel token while the extension only holds the extension token) — it now opens the panel settings page instead.*
  - 三处测试结果不确定（两处读本机真实事件库、一处并发用例靠线程调度赌胜负），跑过真实代理或负载一变就随机红；已分别改为显式隔离与确定性握手复现。
    *Three non-deterministic tests (two read the real local event store, one raced on thread scheduling) failed randomly once a real proxy run existed or load changed; now explicitly isolated, with the race reproduced deterministically via an explicit handshake.*
- /v1 通配卡片不再同时展示两个相同的 Base URL 复制项。
  */v1 wildcard cards no longer show two identical Base URL copy entries.*
- 自定义敏感词：禁用后不再永久豁免回收（此前要改两次配置才生效，且禁用词的明文会一直留在内存里可还原），其映射也不再挤占普通条目的复用额度。
  *Custom words: disabling one now takes effect in the same reload instead of the next, its plaintext no longer stays restorable in memory, and its mappings no longer eat into the reuse budget of ordinary entries.*
- 还原容错：模型把占位符写成 `{{ TOKEN_x }}`、`\{\{...\}\}` 或只剩单花括号时，原先会留下 `{{ ` / `\{\` 残渣（值出来了但命令仍是坏的，容易被误判成还原成功），现在整体吃掉、零残渣。
  *Restore tolerance: when the model wrote a placeholder as `{{ TOKEN_x }}`, `\{\{...\}\}` or with a single brace, residue like `{{ ` and `\{\` used to survive (the value came back but the command stayed broken, easily mistaken for success); the whole form is now consumed with no residue.*
- 内网 IPv6 规则（默认关）漏检：`gateway:fd00::5` 这类紧跟冒号的写法整段匹配不到，`Fe80::1` 这类混合大小写会被特征预检整条跳过且不留痕，两处均已修正。
  *Private-IPv6 rule (off by default): addresses right after a colon (`gateway:fd00::5`) matched nothing, and mixed-case forms like `Fe80::1` were skipped by the marker pre-check with no trace; both fixed.*
- 透传兜底层：上游谎报 `Content-Encoding: gzip`（正文其实是明文）时，客户端原先拿到「200 + 静默截断的 body」，现在改为原样整段透传。
  *Passthrough: when an upstream lied about `Content-Encoding: gzip` (body actually plaintext), clients used to get a 200 with a silently truncated body; the bytes now pass through untouched.*
- 门禁污染本机数据：透传用例会把假 PASS 事件写进开发者本机的真实事件库（跑一次门禁就多几条），已在用例内隔离。
  *Gate runs polluted local data: passthrough tests wrote fake PASS events into the developer's real event store on every run; now isolated in the test.*

### 优化 / Changed
- 配置：删除从未被任何代码消费的 `NER_AI` 规则开关（点了没用的假开关），`config.example.json` 补上 `ner_enabled`（模板缺项时手工改配置的用户看不到这项能力）。
  *Config: removed the `NER_AI` rule switch, which no code ever consumed (a toggle that did nothing), and added `ner_enabled` to `config.example.json` (template omissions hid the feature from users who hand-edit config).*
- 全局 UI 视觉重构：新增深浅自适应「天境流光」旗舰默认壁纸与通透毛玻璃参数，侧边栏、顶栏、弹窗遮罩与浮层实现全景联动，消除厚重视觉割裂。
  *Global UI visual overhaul: added an adaptive "Ambient Flow" flagship default wallpaper and frosted-glass preset, unifying sidebar, header, dialog overlay, and popovers with consistent translucency.*
- 扩展内部重复的常量与函数（站点清单、路径未适配清单、域名校验与 match pattern）收敛为单一来源 `extension/shared.js`，消除三份实现互相漂移的隐患。
  *Duplicated constants and helpers inside the extension (site list, unsupported-paths list, domain validation and match pattern) are consolidated into a single `extension/shared.js`, removing the risk of three implementations drifting apart.*
- 扩展端点不再放行 `Origin: null`（无来源上下文没有合法调用方）；事件「入口」维度的取值改为白名单归一化（非法值回落 `proxy`，不再产生筛不出来的隐形分组）。
  *Extension endpoints no longer allow `Origin: null` (no-source contexts have no legitimate caller); the events "ingress" dimension is now allowlist-normalized (unknown values fall back to `proxy` instead of forming an invisible, unfilterable bucket).*
- 运行日志尾部通道补上 `ingress` 与 `client_app` 字段（原先该视图看不到入口、也看不到是谁发的）。
  *Tail-channel log records now carry `ingress` and `client_app` (previously the tail view showed neither the ingress nor the caller).*
- 「出口代理已启用但没人勾选」不再在每次保存配置时弹 toast（改为仪表盘常驻状态横幅）。
  *"Egress enabled but unused" no longer toasts on every config save (persistent dashboard banner instead).*

## [0.2.12] - 2026-09-15

### 新增 / Added
- 公网 IPv4 内置规则（`IP_PUBLIC`，默认关）：边界断言防版本号/文件名误伤，语义校验排除私网/环回/组播/CGNAT/RFC 段，白名单豁免知名公共 DNS，版本号形态（全个位数、Java 构建号 `1.8.0.202`）放行；已知漏检面见规则说明。
  *Public IPv4 rule (`IP_PUBLIC`, default off): boundary assertions against version-number/file-name false positives, semantic validation excluding private/loopback/multicast/CGNAT/RFC ranges, well-known DNS whitelisted, version shapes (all-single-digit, Java build numbers) exempted.*
- 透传模式占位符尽力还原：停止代理或关闭过滤后，从事件库（48h、非凭据）还原模型回复中的占位符，计数并入 PASS 事件。
  *Best-effort placeholder restoration in passthrough mode from the event store (48h, non-credential); counts attached to PASS events.*
- 客户端配置重构：默认「通用聚合」模板（`/v1` 通配）、端点推荐池；移除预设注入请求头（占位值会顶掉客户端真 key）。
  *Client config revamp: default general-aggregate template (`/v1` wildcard), endpoint suggestions; preset header chips removed.*
- 界面：侧边栏折叠记忆、数据密集页放宽版心、仪表盘百分比封顶展示。
  *UI: sidebar collapse memory, wider data-dense pages, capped percentage display.*

### 修复 / Bug Fixes
- TOKEN 漏检全大写 `BEARER` 头；explicit 模式改域名不生效（现自动重启代理）；占位符预热超容量淘汰方向反转与孤儿泄漏；清空日志后跨进程事件复活与日志页游标停更；升级迁移不再覆盖显式 `stop_mode`。
  *Fixed: uppercase `BEARER` misses; explicit-mode domain changes not taking effect (now auto-restarts); warmup eviction order and orphan leaks; cross-process event resurrection and stale log cursor after clearing; migration no longer overrides explicit `stop_mode`.*
- 透传兜底层硬化：socket 读超时、HEAD/OPTIONS 支持、畸形 chunked 请求 400、413/503 前排空请求体、自启异常挂兜底。
  *Passthrough hardening: socket read timeout, HEAD/OPTIONS support, 400 on malformed chunked bodies, request-body draining before error responses, autostart exception fallback.*
- 前端：侧边栏 tooltip 文案互换、`/v1` 通配 Base URL 缺 `/v1`、日志清空后页码不归位。
  *Frontend: swapped sidebar tooltips, missing `/v1` in wildcard Base URL, stale page number after log clear.*

### 优化 / Changed
- App 退出不再挂明文直连兜底（退出即断连）；手动停止仍按 stop_mode 语义。
  *App exit no longer starts the plaintext fallback; manual stops keep stop_mode semantics.*
- 关闭过滤开关后保留流式效果；FAIL_CLOSED 非白名单非 JSON 阻断尊重过滤开关。
  *Streaming preserved when filtering is off; the FAIL_CLOSED block honors the filter switch.*
- 价格缓存原子写，并真正实现定期刷新（原「7 天自动刷新」未实现）。
  *Atomic price-cache writes plus a real periodic refresh loop.*
- 引擎自愈收紧：重启 CAS 互斥防双引擎；孤儿清理加进程身份校验，绝不误杀无关进程。
  *Tighter self-healing: CAS restart mutex; identity-checked orphan cleanup that never kills foreign processes.*

## [0.2.11] - 2026-09-14

### 修复 / Bug Fixes
- 修复**仪表盘统计卡片大数字溢出边框**：百万级以上数字按中英体系自适应进位（中文万/亿、英文 M/B），完整千分位通过悬浮提示展示；分享卡主数字按位数动态缩小字号；模型排行 Token 用量改紧凑进位；前缀保真度卡展示改为「上下文缓存友好度」文案并新增逐项悬浮说明，平均首个差异字节改用 KB/MB 自适应单位。同步把面板自动打开的地址带上 `#token=`，免去每次手动输入访问令牌。
  *Fixed dashboard stat cards overflowing their borders with large numbers: values beyond the compact threshold now scale adaptively per unit system (CJK 万/亿, Latin M/B) with the full thousands-separated figure available as a hover tooltip; the share card scales its headline font down by digit count; model rankings use compact token formatting; the prefix-fidelity card is retitled "Context Cache Health" with per-metric hover explanations, and the average first-diff byte now renders in adaptive KB/MB units. The auto-opened panel URL also carries `#token=` so the access token no longer has to be typed by hand.*

## [0.2.10] - 2026-09-13

### 新增 / Added
- 新增**控制台词条一键穿透日志与全链路详情看板**：首页「今日脱敏词明细」与「今日还原明细」支持直接点击任一词条，自动携带参数跳转至「拦截审计日志」并开启全局搜索；日志列表直观展示每条记录命中的敏感词标签（如 `PHONE`、`CONNSTR` 等）；日志详情弹窗新增出站脱敏（用户请求）与入站还原（模型响应）链路节点全景看板，对照卡片强化原文与占位符直观对比，彻底解决“不知道脱敏了什么、还原了什么”的困惑。
  *Added one-click word-to-log navigation and full-link audit detail dialog: Top masked and restored items on the Dashboard can now be clicked directly to navigate to the Interception Logs page with pre-filled search filters; log table rows prominently display matched sensitive tags (`PHONE`, `CONNSTR`, etc.); the log detail modal now features a visual pipeline stage banner (Outbound Masking vs. Inbound Restoring) with side-by-side comparison cards, making it immediately clear what was intercepted and what was restored.*
- 新增**请求前缀诊断字段**（均不含原文）：MASK 事件新增 `body_rewritten`（本次是否回写了请求体）、`first_diff_byte`（回写后与客户端原始字节的首个差异位置；二分查找实现，超过 1 MB 记 -1，不参与任何脱敏决策）、`suffix_reused`（命中的占位符是否沿用了复用表里的旧 token）。此前用户报「接入后上游缓存命中率归零」时，无法区分是网关改了字节还是上游自己 miss，只能靠猜。有了这三项，一次日志就能定位；它们同时也是判断「要不要做字节级精确替换」的唯一实测依据 —— 实测一条带空格 + `\u` 转义的请求，首个差异位落在 byte 9（`{"model": ` 的空格），而真正的敏感值在 byte 74，中间 65 字节的前缀被凭空改动。
  *Added request-prefix diagnostics (no plaintext involved) to MASK events: `body_rewritten` (whether the body was written back at all), `first_diff_byte` (the first position that differs from the client's original bytes, found by binary search, reported as -1 above 1 MB, and never used in any masking decision) and `suffix_reused` (whether the matched placeholder reused an existing token from the reuse table). Previously, when someone reported "upstream cache hit rate dropped to zero after installing", there was no way to tell whether the gateway had changed the bytes or upstream had simply missed — only guesswork. These three fields answer it from a single log line, and they are also the only measured basis for deciding whether byte-level exact replacement is worth building: on a measured request with spaces and `\u` escapes, the first differing byte was byte 9 (the space in `{"model": `) while the actual sensitive value sat at byte 74, meaning 65 bytes of prefix had been altered for no reason.*
- 新增 `scripts/purge-daily-words.py`：按标签定向清理事件库 `daily_words` 词级明细的运维工具，用于一次性清掉历史规则误报累积的 `<CONNSTR>` 垃圾词条（面板的「清空日志」会删掉**全部日期**的词明细，且会把 `events` 一起清掉，太钝）。**默认只演练（只读）**，`--yes` 才写库；写库前检查 `shield.pid` 确认引擎未在运行（`--force` 可跳过，不推荐），并把库整份备份为 `<库名>.bak-purge-<时间戳>`。刻意**不碰** `daily_stats` / `daily_status` / `daily_tokens`（遵循「清日志不清统计」口径）与 `events`（清明细请用面板），脚本会把由此产生的「词明细合计 ≠ 脱敏总数」差额明确打出来。支持 `--day all` 清理全部保留期、`--db` 指定库文件。
  *Added `scripts/purge-daily-words.py`, an operations tool that removes `daily_words` entries for a given label — used to clear the `<CONNSTR>` junk accumulated by earlier false positives in one go (the panel's "clear logs" wipes the word detail for **every** date and takes `events` with it, which is far too blunt). It **defaults to a read-only dry run**; only `--yes` writes. Before writing it checks `shield.pid` to confirm the engine is not running (`--force` overrides, not recommended) and backs the whole store up to `<db>.bak-purge-<timestamp>`. It deliberately leaves `daily_stats` / `daily_status` / `daily_tokens` alone (honouring "clearing logs does not clear statistics") as well as `events` (use the panel to clear details), and prints the resulting gap between the word-detail total and the masked-event total so the difference is not mistaken for a no-op. `--day all` covers the whole retention window and `--db` points at a specific store.*
- 新增**仪表盘「前缀保真度」卡**：把上一条新增的三个前缀诊断字段接成可视化统计 —— 零改写透传率（请求体一个字节都没被改动的比例，主指标）、占位符复用率、平均首个差异字节。第一列按「样本数 / 总数」标注，第二、三列分母是**改写次数**（`suffix_reused` 与 `first_diff_byte` 都只在回写分支才有意义——零改写透传的请求没签发占位符、也没有差异位），既避免把「只有一个样本的均值」读成全量结论，也避免把「100 次请求 10 次命中、8 次复用」稀释成 8%；数据随「今日 / 近7天 / 近30天」切换，没有任何样本时显示「暂无数据」而不是一排 0，并进一步区分「本区间压根没请求」与「有请求但都早于该项统计上线」——后者正是升级当天的形态，不能显示成「脱敏没生效」。数据由事件库新增的日摘要表 `daily_prefix` 增量维护，只收带诊断字段的 MASK 事件，随「统计永久保存」策略保留、不随保留期裁剪。
  *Added a "Prefix Fidelity" dashboard card that visualises the three request-prefix diagnostics from the entry above: the byte-identical pass-through rate (the share of request bodies forwarded without a single byte changed, shown as the headline figure), the placeholder reuse rate and the average first-diff byte. The first column is annotated "samples / total"; the second and third use **rewrites** as their denominator, because both placeholder reuse and the first-diff byte are only meaningful when the body was actually rewritten (a byte-identical request issues no placeholder and has no diff position) — this keeps an average over a single sample from being read as a whole-range conclusion, and stops "10 hits and 8 reuses across 100 requests" from being diluted to 8%. The figures follow the Today / 7-day / 30-day selector, and with no samples the card reads "no data" rather than a row of zeros, further distinguishing "no requests in range" from "requests exist but predate this metric" — the latter is exactly what an upgrade day looks like and must not read as "masking is not working". The numbers come from a new `daily_prefix` daily summary table maintained incrementally by the event writer (masked events carrying the diagnostics only) and kept under the "statistics are retained forever" policy, never trimmed by the retention window.*

### 修复 / Bug Fixes
- 修复 **CONNSTR 规则把工具文档当成真实凭据脱敏**：AI 编码助手每轮都会把内置网络工具的参数说明（`proxy: http://user:pass@host:port or socks5://host:port`）注入提示词，旧规则只要看到 `://…:密码@` 就签发占位符，单日累计 800+ 次、长期霸占面板「今日脱敏词明细」第一名，把真实泄漏挤到后面。新增 `_connstr_ok` 形态校验，只豁免「一眼是文档/代码模板」的连接串——非数字端口且用户名或密码是占位形态、密码整体是锚定模板（`{password}` / `$PORT` / `%PWD%`）、占位主机且密码是占位词、经典 `user:pass` 对——真实内网/生产连接串照常脱敏与流式还原。
  *Fixed the `CONNSTR` rule masking tool documentation as if it were a real credential. Coding agents inject their built-in network tool docs (`proxy: http://user:pass@host:port or socks5://host:port`) into every prompt, and the old rule issued a placeholder for any `://…:password@` it saw — 800+ hits a day, permanently topping the panel's daily masked-word list and pushing real leaks down. A new `_connstr_ok` shape check exempts only strings that are unmistakably documentation templates: a non-numeric port combined with a placeholder-shaped user or password; an anchored template password (`{password}` / `$PORT` / `%PWD%`); a dummy host combined with a placeholder password; or the classic `user:pass` pair. Real intranet and production connection strings are still masked and restored as before.*
- 修复**豁免规则放走真实口令的五种形态**（同批复审）：① 模板判据从「密码含 `$ % { [ <` 字符类」改为锚定整体形态，否则 `mysql://root:p%40ssw0rd@…` 全明文上行；② 占位主机必须与占位密码同时成立，否则 `admin:S3cret99@host:5432` 被放行；③ IPv6 字面量整体解析 `[::1]:5432`，否则端口被读成 `::1` 而误豁免；④ 豁免必须让下游规则避让——CONNSTR 让路后 EMAIL 会把「口令尾@host」当邮箱吃掉，输出 `postgres://app:Xk9${{EMAIL_x}}:5432/prod`，看着有占位符、实际口令前半截明文；⑤ EMAIL 规则本地部分以下划线开头（`_svc@corp.com`）此前整段不匹配。
  *Fixed five ways the exemption could let a real password through (same review pass): (1) the template test is now anchored to the whole value instead of a `$ % { [ <` character class, which used to exempt `mysql://root:p%40ssw0rd@…` in full plaintext; (2) a dummy host now requires a placeholder password too, so `admin:S3cret99@host:5432` is no longer passed through; (3) IPv6 literals are parsed as a whole (`[::1]:5432`), since splitting on the first colon read the port as `::1` and wrongly exempted it; (4) an exemption must now shield its span from later rules — with `CONNSTR` stepping aside, `EMAIL` swallowed the password tail plus host and emitted `postgres://app:Xk9${{EMAIL_x}}:5432/prod`, which looks masked while the first half of the password travels in plaintext; (5) `EMAIL` no longer skips local parts starting with an underscore (`_svc@corp.com`).*
- 修复**豁免判据把占位主机当成「密码是假的」的佐证，导致真实口令明文上行**（提交前复审）：规则 1 的条件是「非数字端口 **且** 用户名/密码/主机至少一项是占位形态」，而主机像模板与端口像模板是**同一类信号** —— 拿它去证「密码是假的」属于循环论证。于是任何「非数字端口 + 占位主机名」的连接串被整体豁免，密码原样出网：实测 `postgres://admin:S3cret99@{host|hostname|myhost|server|myserver|example.com|test.com|sample.com|your-host|yourdomain.com|db.example|db.invalid}:port/db` **12/12 全部漏检**（改动前 `://user:pass@` 一律脱敏，属本批新引入的漏检面，非存量）。现收紧为佐证只能是**用户名或密码**是占位词；主机只在第 3 档与占位密码**同时**成立时才作数。回归验证：12 个占位主机名漏检 0、7 个文档模板误伤 0、8 条真实口令（含 `Xk9$mQ2p`、`p%40ssw0rd`、`[::1]:5432`）漏检 0；代价是「非占位用户名 + 非占位密码 + 模板端口」这类混合串由豁免转为脱敏（fail-closed 方向）。
  *Fixed the exemption test treating a placeholder host as evidence that the password is fake, which let real passwords travel in plaintext (pre-commit review). Rule 1 read "non-numeric port **and** at least one of user/password/host is placeholder-shaped" — but a template-shaped host is the *same class of signal* as a template-shaped port, so using it to prove "the password is fake" is circular. Any connection string with a non-numeric port plus a placeholder hostname was therefore exempted wholesale with the password in the clear: measured on `postgres://admin:S3cret99@{host|hostname|myhost|server|myserver|example.com|test.com|sample.com|your-host|yourdomain.com|db.example|db.invalid}:port/db`, all 12 leaked (before this batch `://user:pass@` was always masked, so this gap was newly introduced, not pre-existing). The evidence is now restricted to a placeholder-shaped **user or password**; a host only counts in rule 3 where it must hold together with a placeholder password. Regression results: 0 of 12 placeholder hosts leak, 0 of 7 documentation templates are harmed, 0 of 8 real passwords (including `Xk9$mQ2p`, `p%40ssw0rd`, `[::1]:5432`) are missed; the cost is that mixed strings with a real-looking user, a real-looking password and a template port move from exempt to masked — the fail-closed direction.*
- 修复**统计页凭据预览被二次打码成畸形串**：凭据类落库的已经是安全预览（`<CONNSTR 4 位>`、`<PEM 私钥 1024 字节>`、`sk-…3456`），前端再打一遍会显示成 `<CO******* 位>`。现按调用方传入的凭据标志直接展示；判据不再看字符串形状，避免非凭据敏感词（如自定义的 `<内部系统>`）在「显示明文」关闭时被原样展示。
  *Fixed credential previews being masked a second time in the stats UI into malformed strings: credentials are already stored as safe previews (`<CONNSTR 4 位>`, `<PEM 私钥 1024 字节>`, `sk-…3456`), and re-masking them produced `<CO******* 位>`. The preview is now shown as-is based on the credential flag passed by the caller; the check no longer keys off string shape, so a non-credential sensitive word such as a custom `<内部系统>` is not displayed verbatim while "show plaintext" is off.*
- 修复**请求体被无差别重序列化，导致上游 Prompt Cache 整段失效**：`request()` 原先无条件用 `json.dumps(body, ensure_ascii=False)` 回写请求体。`json.dumps` 的默认分隔符是 `(", ", ": ")`，会在每个逗号与冒号后补一个空格；`ensure_ascii=False` 又会把客户端的 `\u5f20\u4e09` 展开成「张三」。于是**哪怕一个敏感词都没命中**，上游收到的字节也与客户端发出的不同（实测紧凑体 113 字节被改写成 123 字节）——而按前缀命中的 Prompt Cache 只要前缀一变就整段 miss，多轮长会话每轮都重新计费。现由 `_mask_hit` 记录「本次是否真的替换过」：一个敏感词都没命中就**一个字都不动** `flow.request.content`；确实需要回写时改用紧凑分隔符 `(",", ":")`，并按客户端已表现出的转义策略选择 `ensure_ascii`，尽量让前缀字节保持一致。
  *Fixed request bodies being re-serialised unconditionally, which invalidated the upstream prompt cache entirely. `request()` used to write the body back with an unconditional `json.dumps(body, ensure_ascii=False)`. `json.dumps` defaults to the `(", ", ": ")` separators, inserting a space after every comma and colon, while `ensure_ascii=False` expanded the client's `\u5f20\u4e09` into literal characters. So even when not a single sensitive word matched, the upstream received different bytes from the client (a 113-byte compact body measured at 123 bytes after rewriting) — and a prefix-based prompt cache misses completely once the prefix changes, re-billing every turn of a long conversation. `_mask_hit` now records whether anything was actually replaced: with no match, `flow.request.content` is left completely untouched; when a rewrite is genuinely required it uses the compact `(",", ":")` separators and follows the escaping mode the client has already demonstrated, keeping as much of the prefix byte-identical as possible.*
- 修复 **Anthropic `cache_control` 被自定义词表误伤、缓存指令静默失效**：`cache_control` 一直被列在 `_MASK_ALWAYS_SKIP` 里，但该集合只在递归的**字符串分支**生效，而 `cache_control` 恒为对象 `{"type": "ephemeral"}` —— 判定被整个绕过，`"ephemeral"` 照常送进脱敏管线。默认词表不命中这个英文词，所以线上一直无感；一旦自定义词表里出现同形词，指令会被写成 `{"type": "{{TERM_xxxxxx}}"}`，上游判其非法。现按语义拆成 `_MASK_SKIP_SCALAR_KEYS`（仅字符串叶子）与 `_MASK_SKIP_SUBTREE_KEYS`（整棵子树跳过），只把结构固定、无业务载荷的 `cache_control` 放进后者。`response_format` / `format` 虽是同类 dict 值键但**故意不收** —— OpenAI 的 `json_schema` 与 Ollama 的 `format` 都可以是一整份 JSON Schema，其 `enum` 可能承载真实业务取值，整棵跳过等于新增一条漏检路径而收益为零；该决定由一条反向锁用例守住。
  *Fixed Anthropic `cache_control` being mangled by custom word lists, which silently invalidated cache directives. `cache_control` had always been listed in `_MASK_ALWAYS_SKIP`, but that set is only consulted in the recursion's string branch while `cache_control` is always an object (`{"type": "ephemeral"}`) — so the check was bypassed entirely and `"ephemeral"` went straight through the masking pipeline. The default word list never matches that English word, which is why it went unnoticed; as soon as a custom list contains a similarly shaped word the directive is rewritten to `{"type": "{{TERM_xxxxxx}}"}` and rejected upstream. The set is now split by semantics into `_MASK_SKIP_SCALAR_KEYS` (string leaves only) and `_MASK_SKIP_SUBTREE_KEYS` (whole subtrees skipped), with only the structurally fixed, payload-free `cache_control` in the latter. `response_format` and `format` are dict-valued keys of the same kind but are deliberately excluded: OpenAI's `json_schema` and Ollama's `format` can each be an entire JSON Schema whose `enum` may carry real business values, so skipping them wholesale would open a new detection gap for zero benefit. A reverse-lock test guards that decision.*
- 修复**命中敏感词时前缀被整段改写、上游缓存照样 miss**：新增字节级精确替换 —— 只把被脱敏的那个字符串字面量就地换掉，客户端 body 的排版（冒号后空格、缩进、数字写法、`\u` 转义风格）原样保留。此前命中后要整棵 `json.dumps` 重序列化，排版被一并抹掉，与客户端原始字节的首个差异位从「真正的敏感值」前移到 body 开头附近，上游按前缀做的 Prompt Cache 从差异位起整段 miss。实测五种客户端排版（紧凑 / 带空格 / 缩进 / 原字符 / `\u` 转义），首个差异位现在**全部正好落在被脱敏的值上**，此前分别是 byte 1~9。正确性由 `json.loads(结果) == 脱敏后的树` 等价校验兜底：一旦多替换了一处（命中键名、命中有意跳过的字段、把历史占位符切碎）就整条退回重序列化 —— 而退回的是**同一棵已脱敏的树**，因此这条路径在任何情况下都不会放行原文。超过 8 MB 的请求体不做替换、直接走原路径（首版定 1 MB 时判断「省下的前缀对齐收益抵不过 CPU 开销」，实测不成立，见下方优化条目）。另有一条**独立的退回线**：单次请求里被脱敏的唯一原文超过上限时同样退回重序列化（每个原文按两种合法 JSON 写法各建一条匹配分支，因此 64 个原文 ≈ 128 个分支）。发版复审时在 8 MB body 上复测了档位 —— splice 生效与退路 `json.dumps` 耗时**同价**（32 分支 21ms / 128 分支 23ms / 256 分支 27ms vs 22ms），退回并不省时间、只是白白丢掉前缀保真，于是把上限从 64 提到 **128**（覆盖单请求 64 个不同敏感值，日常长会话不再踩线），并补用例锁住「80 分支必须仍走 splice」；同时验证了 splice 生效/退回两条路径的还原结果完全一致 —— 上限只影响写回方式，不影响脱敏与还原（还原只看占位符→rev 映射）。`MASKIT_BYTE_SPLICE=0` 可一键关闭整条替换路径。
  *Fixed the request prefix being rewritten wholesale whenever a sensitive word was hit — which still made upstream miss. A new byte-level replacement swaps only the affected string literal in place, leaving the client's body layout (spaces after colons, indentation, number formatting, `\u` escaping style) untouched. Previously a hit triggered a whole-tree `json.dumps` re-serialisation that erased the layout and moved the first differing byte from the actual sensitive value up to near the start of the body; a prefix-based upstream prompt cache misses completely from that point on. Measured across five client layouts (compact, spaced, indented, literal characters, `\u` escapes), the first differing byte now lands exactly on the masked value in every case; it used to be byte 1-9. Correctness is guaranteed by an equivalence check (`json.loads(result) == masked tree`): if the replacement touched one position too many — a key name, a deliberately skipped field, an existing placeholder — the whole request falls back to re-serialisation, and since that fallback re-serialises the very same masked tree, this path can never let plaintext through. Bodies over 8 MB skip the replacement entirely (the first release capped this at 1 MB on the assumption that the prefix alignment saved was not worth the CPU; measurement disproved that — see the improvements entry below). There is a **second, independent fallback line**: a request whose masked text contains more distinct originals than the cap also falls back to re-serialisation, because each original contributes two alternation branches (literal and `\uXXXX` forms), so 64 originals mean roughly 128 branches. During the pre-release review the limits were re-benchmarked on an 8 MB body — splice costs the same as the `json.dumps` fallback (21ms at 32 branches, 23ms at 128, 27ms at 256, versus 22ms for dumps), so falling back saved no time and simply threw away prefix fidelity; the cap therefore went from 64 up to **128** (covering 64 distinct sensitive values per request, so everyday long conversations no longer trip it), with a new test locking "80 branches must still splice". Restore was verified identical on both the spliced and the fallback paths — the cap only affects how the body is written back, never masking or restoring (restore reads only the placeholder→rev map). `MASKIT_BYTE_SPLICE=0` turns the whole replacement path off.*

- 修复**「EMAIL 避让」误放过紧跟豁免连接串的真实邮箱**（提交前复审，2026-09-13）：连接串被判为文档模板而豁免后，本应只让 EMAIL 避开**与豁免区间重叠**的「口令尾@host」命中，实现却判成了「紧接在被豁免连接串之后」——而真正要防的口令尾起点在 `@` **之前**（前一个字符是 `:`，前置短路直接放行，等于这道判断从没挡住过它）。副作用是：连接串的主机名本身是邮箱时（`redis://default:{password}@zhang.san@example.com:6379`），那个**真实邮箱被整段跳过、明文上行**。现改为按区间判「重叠」而非「紧接其后」，并补上双向用例——此前把该函数整体改成 `return False`，660 个用例依然全过，说明它**一条用例都没有**。
  *Fixed the "EMAIL avoidance" check letting a real email through when it followed an exempted connection string (pre-commit review, 2026-09-13). Once a connection string is judged a documentation template and exempted, only EMAIL matches that **overlap** the exempted span (the "password-tail@host" shape) should be skipped; the implementation instead tested "immediately follows the exempted connection string" — yet the password tail it was meant to protect starts *before* the `@` (the preceding character is `:`), so the early-out returned false and the check never actually guarded anything. The side effect: when the connection string's hostname is itself an email (`redis://default:{password}@zhang.san@example.com:6379`), that **real email was skipped entirely and sent in plaintext**. The check now tests interval overlap instead of adjacency, with tests locking both directions — replacing the function body with a plain `return False` used to leave all 660 tests green, meaning it had **no test coverage at all**.*

### 优化 / Improved
- 优化**字节级替换的体积上限从 1 MB 放宽到 8 MB**（长会话是前缀缓存收益最大的场景，却恰好被 1 MB 挡在门外）：首版定 1 MB 的理由是「省下的前缀对齐收益抵不过 CPU 开销」，实测不成立 —— 完整路径（替换 + 调用方的 `json.loads` 等价校验）对退路 `json.dumps` 的耗时比，1 MB 为 1.34x、8 MB 为 1.17x，最坏只多 4 ms。诊断字段 `first_diff_byte` 的 1 MB 上限**刻意不跟着放宽**：它是每次回写都要算的纯诊断值，耗时随差异位置后移暴涨（1 MB 最末 14.5 ms、8 MB 达 173 ms），跟着放宽会把热路径拖慢一个数量级。两个上限互不联动由一条用例锁住。
  *Raised the byte-level replacement size cap from 1 MB to 8 MB — long conversations are where the prefix cache pays off most, and 1 MB excluded exactly those. The original 1 MB was justified as "the prefix alignment saved is not worth the CPU", which measurement disproved: over the full path (the replacement plus the caller's `json.loads` equivalence check) the cost relative to the `json.dumps` fallback is 1.34x at 1 MB and 1.17x at 8 MB, at most 4 ms worse. The 1 MB cap on the `first_diff_byte` diagnostic is deliberately **not** relaxed with it: that value is pure diagnostics recomputed on every write-back, and its cost grows sharply as the diff position moves later (14.5 ms at 1 MB versus 173 ms at 8 MB), so relaxing it would slow the hot path by an order of magnitude. A test locks the two caps so they cannot be silently coupled later.*

## [0.2.9] - 2026-09-12

### 新增 / Added
- 新增**控制面增量配置端点** `POST /api/config/patch`：以 `set` / `merge` / `map_del` / `list_add` / `list_remove` / `list_upsert` / `list_del` 七种操作做「只改指定路径」的写入。此前设置页每次保存都要提交整份 `config.json` 快照，两个标签页或「设置页 + 审计页」并发保存时，后到的陈旧快照会把先到的改动整片覆盖（容器型字段只能整份提交）。前端全部容器型调用点已改为增量下发。
  *Added an incremental control-plane config endpoint (`POST /api/config/patch`) with seven operations (`set` / `merge` / `map_del` / `list_add` / `list_remove` / `list_upsert` / `list_del`) that touch only the named path. Previously every save from the settings UI posted a whole `config.json` snapshot, so two concurrent saves (two tabs, or the settings and audit pages) let a stale snapshot silently wipe the other's edits — container-typed fields could only be written as a whole. All container-typed call sites in the frontend now send incremental patches.*
- 新增 **NDJSON 流式还原**（Ollama `/api/chat`、`/api/generate` 等换行分隔 JSON）：整包与逐行增量都能还原，半截占位符按行扣留、跨 TCP 块拼接，收尾补发。此前这类响应完全不被识别，占位符原样留在模型回复里。
  *Added NDJSON streaming restoration (Ollama `/api/chat`, `/api/generate` and other newline-delimited JSON). Both whole-body and line-by-line deltas are restored, half-placeholders are held back per line and stitched across TCP chunks, with a final flush. Previously these responses were not recognised at all and placeholders stayed in the model output verbatim.*
- 新增 `scripts/verify-all.py`：本地与 CI **共用的唯一门禁清单**（13 项，按 `python` / `frontend` / `rust` / `version` 分组）。`build.ps1` 改为直接调用它，`scripts/check-workflows.py` 增加与 `ci.yml` 的**双向漂移比对**，任一侧漏加/多加都会在 PR 阶段报错。此前门禁散在两处，本地「过了 `build.ps1` 却被 CI 拦下」时 tag 已经推走了。
  *Added `scripts/verify-all.py`, the single gate manifest shared by local runs and CI (13 checks grouped as `python` / `frontend` / `rust` / `version`). `build.ps1` now calls it directly, and `scripts/check-workflows.py` cross-checks it against `ci.yml` in both directions so a missing or extra gate fails during the PR. The gate list used to live in two places, which meant a local run could pass `build.ps1` and still be blocked by CI — after the tag had already been pushed.*
- 新增 `rust-macos` CI job（`macos-latest` 编译 + 单测）。`lib.rs` 里有二十多处 `#[cfg(target_os = "macos")]` 分支，此前只有 Windows 会编译，macOS 分支的编译错误要等打 tag 走发版工作流才暴露。
  *Added a `rust-macos` CI job (compile + unit tests on `macos-latest`). `lib.rs` carries 20+ `#[cfg(target_os = "macos")]` branches that only Windows used to compile, so macOS-only compile errors surfaced only when a tag triggered the release workflow.*
- 新增 **.env 导入跳过原因全面中英双语国际化**：解析器在输出中文原因文本的同时输出 `reasonKey` 与 `reasonArgs`，前端 `EnvImportDialog` 根据当前语言自动呈现地道翻译，彻底消除英文界面下跳过原因硬编码中文的问题，并通过 `scripts/check-env-import.mjs` 全量边界回归保障。
  *Added full bilingual internationalisation for .env import skip reasons: the parser now outputs `reasonKey` and `reasonArgs` alongside the fallback reason text, and `EnvImportDialog` automatically renders native translations based on current language, eliminating hardcoded Chinese skip reasons in the English UI with full test coverage in `scripts/check-env-import.mjs`.*

### 修复 / Bug Fixes
- 修复**引擎崩溃后自愈能力永久静默失效**：watchdog 的限频分支只 `continue`，而那一刻 child 引用已被清空，下一轮既看不到「进程退出」也看不到「假死」，于是「1 分钟后重试」变成永不重试，唯一恢复途径是用户手动点「重启引擎」。现改为把待重试时刻排进队列，倒计时结束即重拉，错误文案里的秒数是真实倒计时。
  *Fixed silent, permanent loss of crash self-healing. The watchdog's rate-limit branch only did `continue`, but by then the child handle had already been cleared, so the next iteration saw neither "process exited" nor "hung" — turning "retry in one minute" into "never retry", with the only recovery being a manual "restart engine". The retry time is now queued and honoured, and the countdown in the error message is real.*
- 修复**凭据原文经模型复述后落库**：会话里已识别的凭据若被模型原样复述回来，还原阶段会把它重新写进事件库明细。现对还原后的文本再做一次凭据清洗（长度阈值 + 已知凭据集合），凭据类明细恒只存打码 preview 与 sha256 摘要。
  *Fixed credential plaintext landing in the event store when the model echoes it back. A credential already masked in the session, if repeated verbatim by the model, was written back into the log detail during restoration. Restored text is now scrubbed again (length threshold plus known-credential set), so credential details only ever store a redacted preview and a sha256 digest.*
- 修复**凭据标签集在 5 处各写一份**、新增或改名时漏改某处会导致凭据分类失效：收敛为单一定义源 `engine/credential_labels.py` 与 `frontend/src/lib/credential-labels.ts`，并加跨端一致性用例。同步修正 `event_store` 的凭据判定口径。
  *Fixed the credential label set being duplicated in five places, where adding or renaming one would silently break credential classification. It now has a single source of truth (`engine/credential_labels.py` and `frontend/src/lib/credential-labels.ts`) guarded by cross-language consistency tests, and the `event_store` credential predicate was aligned.*
- 修复**统计历史的小时分桶恒等于事件时间戳**：SQLite 的 `/` 对整数做浮点除法，`(ts/3600)*3600` 并不取整，于是 `GROUP BY` 退化成每个事件一个桶。现改为 `CAST(ts / 3600 AS INTEGER) * 3600`（两处），并补小时路径用例（此前该分支零引用，所以漏网）。
  *Fixed hourly bucketing in the stats history being a no-op. SQLite's `/` performs floating-point division on integers, so `(ts/3600)*3600` did not truncate and `GROUP BY` degenerated to one bucket per event. Now uses `CAST(ts / 3600 AS INTEGER) * 3600` in both places, with tests for the hourly path (previously unreferenced, which is how it slipped through).*
- 修复 **SSE 负载不是 JSON 对象时的异常路径**，并修复 `CONNSTR` 正则 `[a-z][a-z0-9+.-]*://` 在长标识符文本上的超线性回溯：量词封顶 `{0,63}`（32KB 语料 1345ms → 7.4ms）。同时修好了对抗语料本身的假阴性——原语料只有 2 个词起始位置，形不成「N 起点 × O(N) 回溯」的乘积，倍率恒为 2.00，从不告警。
  *Fixed the exception path for non-object SSE payloads, and the super-linear backtracking of the `CONNSTR` pattern `[a-z][a-z0-9+.-]*://` on long identifier text by capping the quantifier to `{0,63}` (32KB input: 1345ms → 7.4ms). The adversarial corpus itself had a false negative — it contained only two word-start positions, so it could not produce the "N starts × O(N) backtracking" product and always reported a 2.00× ratio, never warning.*
- 修复**事件库损坏后面板永久 500**：`DatabaseError`（真损坏）现在把坏文件挪成 `event-store.sqlite3.corrupt-<时间戳>` 并重建空库（**绝不删除**原文件）；`OperationalError`（锁竞争、路径不可写）保持原样抛出，不碰用户文件。同时读路径不再每次查询都跑十几条 `CREATE TABLE/INDEX IF NOT EXISTS`（按路径记忆，换路径才重建），并修掉 `_connect()` 在 PRAGMA 失败时泄漏连接的问题。
  *Fixed the panel returning 500 forever after event-store corruption. A `DatabaseError` (genuine corruption) now moves the file aside as `event-store.sqlite3.corrupt-<timestamp>` and recreates an empty store — the original is never deleted — while an `OperationalError` (lock contention, unwritable path) still propagates without touching user files. Read paths no longer re-run a dozen `CREATE TABLE/INDEX IF NOT EXISTS` per query (the schema is now remembered per path and rebuilt only when the path changes), and `_connect()` no longer leaks a connection when a PRAGMA fails.*
- 修复**日志列表按类型过滤时的全量排序**：补 `(type, id)` 复合索引。查询形态是 `WHERE id > ? AND type = ? ORDER BY id LIMIT n`（按 id 游标增量取某一类型），只有 `(type, ts)` 时会退化成「扫完整个类型段 → 临时排序树」；100 万行实测首屏 292ms → 6ms、增量 40ms → 5ms。`(type, ts)` 保留给按时间范围的聚合查询。
  *Fixed full sorting when filtering the log list by type by adding a `(type, id)` composite index. The query shape is `WHERE id > ? AND type = ? ORDER BY id LIMIT n` (cursor-by-id, single type), which degraded to "scan the whole type range then build a temp sort tree" with only `(type, ts)` present; measured on 1M rows, first load went 292ms → 6ms and incremental polling 40ms → 5ms. `(type, ts)` is kept for time-range aggregations.*
- 修复**桌面壳「假就绪」**：就绪判定从「5801 TCP 可连」改为请求免令牌的 `/healthz`。端口被无关进程占用、或 Flask 已 listen 但工作线程死锁时，TCP 握手照样成功，于是壳把状态置为就绪、托盘显示「引擎已就绪」，而前端所有请求超时。watchdog 的假死判定同样改用 `/healthz`（Flask 死锁时端口照常握手，只探 TCP 永远看不到假死）。
  *Fixed false-ready states in the desktop shell: readiness now probes the token-free `/healthz` instead of just opening a TCP connection to 5801. When the port is held by an unrelated process, or Flask is listening but its worker threads are deadlocked, the TCP handshake still succeeds — so the shell marked itself ready and the tray said "engine ready" while every request timed out. The watchdog's hang detection uses `/healthz` too, since a deadlocked Flask still completes TCP handshakes.*
- 修复**手动重启引擎阻塞界面**：`restart_engine` 改为后台线程执行并立即返回（此前同步执行，含最长 3s 等待收尾 + 20s 就绪轮询，IPC 线程被占满，前端 await 期间表现为「点了没反应」）。同时用 Drop 兜底复位 `restart_in_flight`——该标志位若因 panic 留在 `true`，watchdog 会永久 `continue`，与上面那条自愈失效是同一失效模式。
  *Fixed the manual engine restart blocking the UI: `restart_engine` now runs on a background thread and returns immediately (it used to run synchronously, including up to 3s of graceful-shutdown waiting plus a 20s readiness poll, occupying the IPC thread so the UI looked frozen). A Drop guard now resets `restart_in_flight`, because leaving it `true` after a panic would make the watchdog `continue` forever — the same failure mode as the self-healing bug above.*
- 修复**壳层与引擎的面板端口环境变量不一致**：壳只认 `SHIELD_ENGINE_PORT`，引擎只认 `LLM_SHIELD_PANEL_PORT`，用户按任一侧改端口后壳仍探 5801，永远判不出「已就绪」。壳现在两个名字都认（优先引擎侧那个）。
  *Fixed the panel-port environment variable mismatch between shell and engine: the shell only honoured `SHIELD_ENGINE_PORT` while the engine only honoured `LLM_SHIELD_PANEL_PORT`, so changing the port on either side left the shell probing 5801 and never reporting ready. The shell now accepts both, preferring the engine's.*
- 修复**引擎日志无限增长**：壳在追加前做 5 MiB 轮转（保留一份 `.1`）。引擎的 stdout/stderr 是 append 打开的，桌面端常驻数周可涨到几百 MB。同时关闭 werkzeug 逐请求访问日志（面板每 2.5s 轮询一次，默认关；`MASKIT_ACCESS_LOG=1` 可开），被拒绝的控制面请求改为一条结构化日志，只记方法/路径/原因/来源，不记令牌（连长度都不记）。
  *Fixed unbounded engine log growth: the shell now rotates at 5 MiB before appending (keeping one `.1`). The engine's stdout/stderr is opened for append and could reach hundreds of MB over weeks of desktop uptime. Werkzeug's per-request access log is now off by default (the panel polls every 2.5s; set `MASKIT_ACCESS_LOG=1` to re-enable), and rejected control-plane requests produce one structured line recording method/path/reason/origin only — never the token, not even its length.*
- 修复**发版脚本的静默失败**：`release.ps1` 的原生命令（`git pull` / `add` / `commit` / `push` / `tag`）此前不检查退出码，PowerShell 的 `$ErrorActionPreference` 也管不到外部进程，失败会继续往下走并打印「发布完成」。现每步校验退出码、tag 已存在必须中止、无改动时明确提示 tag 未推送并给出手动命令、detached HEAD 直接拦截。
  *Fixed silent failures in the release script: its native commands (`git pull` / `add` / `commit` / `push` / `tag`) did not check exit codes, and PowerShell's `$ErrorActionPreference` does not cover external processes, so a failure would continue and still print "release complete". Every step now verifies its exit code, an existing tag aborts, a no-change run states plainly that the tag was not pushed and prints the manual command, and a detached HEAD is rejected up front.*
- 修复**未签名时发版工作流静默降级**：缺少更新签名密钥时保留 Release 草稿并输出 `::warning::`，不再生成一个「装不上更新」的正式版。
  *Fixed the release workflow silently degrading when unsigned: with no update-signing key it now keeps the Release as a draft and emits a `::warning::` instead of publishing a release whose builds cannot auto-update.*
- 修复 `tests/soak_health.py` **读错数据目录**：产品更名为 Data Maskit 后数据目录已变成 `%APPDATA%\Maskit`，脚本仍按 `%APPDATA%\LLMShield` 读取，事件库计数恒为 `-1`、令牌永远读不到，整份巡检结果失真却不报错。现按引擎同一口径解析（优先 `LLM_SHIELD_DATA_DIR`），端口也认引擎侧变量。
  *Fixed `tests/soak_health.py` reading the wrong data directory: after the rename to Data Maskit the data root became `%APPDATA%\Maskit`, but the script still read `%APPDATA%\LLMShield`, so the event count was always `-1`, the token was never found, and the whole soak report was quietly meaningless. It now resolves the directory the same way the engine does (preferring `LLM_SHIELD_DATA_DIR`) and honours the engine's port variable.*
- 修复**重启引擎后日志插件在正式版不生效**：`tauri-plugin-log` 此前只在 debug 构建注册，正式版里壳层所有 `log::warn!` / `log::error!`（自启自愈失败、更新后重启失败、系统代理地址解析失败）全部丢失，用户遇到问题没有任何可查线索。现正式版也注册，并把文件上限从插件默认的 40KB 提到 2MiB、保留两份。
  *Fixed the log plugin being inactive in release builds: `tauri-plugin-log` was only registered under debug, so every shell-side `log::warn!` / `log::error!` (autostart self-heal failure, post-update restart failure, system-proxy resolution failure) was lost in production, leaving users with nothing to inspect. It is now registered in release as well, with the file limit raised from the plugin's 40KB default to 2MiB and two files kept.*
- 修复**流式响应极端长行/无分隔符数据流导致内存无上限增长**：为 SSE / NDJSON 流式接管增加 `_SSE_BUF_MAX`（4MB）半事件缓冲上限，流式处理优先在最后换行符保留完整事件行以保护合法 JSON 不被截碎，超限时强制刷新重置；同时修复响应扫描超长时 CPU 阻塞事件循环风险（`_SCAN_BODY_MAX` 512KB 封顶截断 + 特征预检），以及反向代理返回 HTML 403 时前端误清 token 强制踢出用户的边界问题。
  *Fixed unbounded memory growth when handling extreme streaming lines or delimiter-free streams: added a 4MB buffer cap (`_SSE_BUF_MAX`) for SSE / NDJSON, preserving line boundaries where possible to avoid corrupting valid JSON and flushing on overflow; also capped whole-response scanning (`_SCAN_BODY_MAX` at 512KB + pattern precheck) to prevent event loop blocking, and fixed a frontend edge case where a reverse proxy HTML 403 erroneously cleared the auth token.*
- 修复**被拒绝的控制面请求缺少现场**：关闭 werkzeug 访问日志后，403 不再无迹可循（见上）。
  *Fixed rejected control-plane requests leaving no trace: with werkzeug's access log disabled, a 403 no longer passes without a record (see above).*

### 优化 / Changed
- 发版链路加固：`ci.yml` / `release.yml` / `test-macos-build.yml` 各 job 增加 `timeout-minutes`；`release.yml` 的 `docker` job 改为 `needs: [docker-smoke, desktop]`，避免桌面端失败却已把 `latest` 推到 `ghcr.io`；`.github/dependabot.yml` 注明 `open-pull-requests-limit: 0` 是自 0.2.1 起有意关闭常规版本更新 PR（经 git 历史确认），而非漏填。
  *Release pipeline hardening: every job in `ci.yml` / `release.yml` / `test-macos-build.yml` now sets `timeout-minutes`; `release.yml`'s `docker` job now `needs: [docker-smoke, desktop]` so a failed desktop build cannot leave `latest` already pushed to `ghcr.io`; and `.github/dependabot.yml` documents that `open-pull-requests-limit: 0` intentionally disables routine version-update PRs (confirmed via git history), rather than being an omission.*
- 文档与代码对齐：`AGENTS.md` §4、`CONTRIBUTING.md`、`docs/RELEASE_CHECKLIST.md` 统一指向 `scripts/verify-all.py` 作为门禁唯一清单（不再各自抄一份命令）；`docs/BRANCH_PROTECTION.md` 补上 `rust-macos` 必需项与用 `gh api` 核对的方法；`docs/PLATFORM_SUPPORT.md` 修正「官方桌面端仅支持 Windows」与 macOS DMG 已发布的矛盾表述及 Node 版本下限；`SECURITY.md` 新增环境变量清单（含 `MASKIT_ACCESS_LOG`）并说明 `LLM_SHIELD_*` 遗留前缀的处理口径。
  *Documentation aligned with the code: `AGENTS.md` §4, `CONTRIBUTING.md` and `docs/RELEASE_CHECKLIST.md` now all point at `scripts/verify-all.py` as the single gate manifest instead of each copying the command list; `docs/BRANCH_PROTECTION.md` adds the `rust-macos` required check and how to verify it via `gh api`; `docs/PLATFORM_SUPPORT.md` fixes the contradiction between "desktop builds are Windows-only" and the already-shipped macOS DMG, plus the Node version floor; and `SECURITY.md` gains an environment-variable table (including `MASKIT_ACCESS_LOG`) and states how the legacy `LLM_SHIELD_*` prefix is handled.*
- 清理死代码与过时注释：删除从未被调用的 `_placeholder()`（其 docstring 描述的「每会话随机占位符」与现行的滑动窗口复用设计相矛盾）；修正指向已不存在的 `app.py` / `panel.bat` 的注释，以及一条会指引用户运行不存在文件的权限报错文案；`{{LABEL_hex6}}` 等过时格式说明改为与当前后缀字符集一致。
  *Dead code and stale comments removed: deleted the never-called `_placeholder()` (whose docstring described per-session random placeholders, contradicting the sliding-window reuse design now in place); fixed comments referencing the long-gone `app.py` / `panel.bat` and an admin-permission error message that told users to run a file that no longer exists; and updated format notes such as `{{LABEL_hex6}}` to match the current suffix alphabet.*

## [0.2.8] - 2026-09-12

修复占位符「按后缀反查」兜底在预热后失效、反向代理非白名单路径明文上行安全漏洞，以及 Responses API 流式响应多 part 通道缓冲隔离。  
Release v0.2.8: Fix false-positive suffix index collision disabling placeholder fallback after warm-up, resolve cleartext forwarding on non-whitelisted reverse-proxy paths under fail-closed, and isolate multi-part Responses SSE buffers.

### 修复 / Bug Fixes
- 修复**占位符「按后缀反查」兜底在启动预热后大面积失效**的问题：后缀索引登记时用对象身份比较（`is not`）判断是否撞车，而预热从事件库 `json.loads` 出来的 token 与索引里已存的那个**值相等但对象不同**——同一个 token 被登记两次就会被误判成撞车，后缀被永久标记为不可用。复用表的设计目的就是跨请求复用同一占位符，因此事件库里同一 token 出现多条事件是常态，预热覆盖的事件越多、失效面越大；且该状态**无法自愈**，运行时的补登记也救不回来。表现为模型改写花括号、标签大小写或尾部残缺的占位符还原不出来，且没有任何日志，用户只能看到裸占位符。现改为值比较（`!=`）；真撞车（两个不同 token 抢同一后缀）的处理语义完全不变（感谢 @duncan0k 报告 #27）。
  *Fix: the suffix-index fallback for placeholder restoration was silently disabled after startup warm-up. The index used identity comparison (`is not`) to detect suffix collisions, but tokens rehydrated from the event store via `json.loads` are equal by value yet distinct objects — registering the same token twice was treated as a collision and the suffix was permanently marked unusable. Reusing one placeholder across requests is exactly what the reuse table is for, so multiple events per token are the norm and the blast radius grew with every warm-up; the state was also unrecoverable at runtime. Symptom: placeholders whose braces, label casing or trailing braces the model rewrote were never restored, with no log line at all. Now compares by value (`!=`); genuine collisions (two different tokens sharing a suffix) behave exactly as before (thanks to @duncan0k in #27).*
- 修复 **fail-closed 开启时非白名单路径的 JSON 请求仍明文上行**的问题：反向代理模式下，请求已经落在用户配置的上游路由上，但若路径不在该上游的白名单内、且请求体不含任何已知 LLM 特征键，此前会直接原样转发，**完全不检查 fail_closed**（默认开启）。未配置 `paths` 时白名单只有 7 条默认路径，`/v1/vector_stores`、`/v1/fine_tuning/jobs`、`/v2/...` 以及厂商新增端点上的 `{"text":"张三 13800138000"}` 都会明文直达上游。这与主管线「已配置路由 + fail-closed 一律脱敏」的口径冲突——放行判据 `_LLM_BODY_KEYS` 是白名单，永远追不上新协议；此前还存在「请求体解析失败反而比解析成功更安全」的倒挂。现改为 fail_closed 开启时统一交给主管线按未知形态脱敏，仅用户显式关闭 fail_closed 时才透传。⚠️ 行为变化：此后反向代理模式下 `/v1/files`、`/v1/fine_tuning/jobs` 等管理类 JSON 调用也会进入脱敏并建立会话（感谢 @duncan0k 报告 #28）。
  *Fix: JSON requests on non-whitelisted paths were forwarded in cleartext even with fail-closed enabled. In reverse-proxy mode, once a request matched a configured upstream, a path outside that upstream's whitelist with a body carrying none of the known LLM keys was passed through verbatim **without ever consulting fail-closed** (on by default). With no `paths` configured the whitelist is only the 7 default entries, so `/v1/vector_stores`, `/v1/fine_tuning/jobs`, `/v2/...` and any new vendor endpoint receiving `{"text":"张三 13800138000"}` went upstream in the clear. That contradicts the main pipeline's rule — "configured route + fail-closed ⇒ always mask" — and the allow-list `_LLM_BODY_KEYS` can never keep up with new protocols; it also produced the perverse result that a body failing to parse was safer than one that parsed fine. Now such requests are handed to the main pipeline and masked as unknown shape when fail-closed is on; passthrough only happens when the user explicitly turns fail-closed off. ⚠️ Behaviour change: management-style JSON calls such as `/v1/files` and `/v1/fine_tuning/jobs` are now masked and create a session in reverse-proxy mode (thanks to @duncan0k in #28).*
- 修复 **Responses 流式响应中同一 output item 的多个 content part 共用还原缓冲**的问题：通道键此前只用 `output_index`，而规范允许一个 message item 携带多个 `output_text` part，于是 part 0 的 `.done` 会清掉 part 1 的半截占位符缓冲，交错的增量也会把半截占位符串进另一个 part 的正文。现按 `content_index` 隔离通道；`content_index` 缺失或为 0 时通道键与改动前完全一致，官方端点（每条消息仅一个 part）的行为零变化。此问题主要影响自建/中转的多 part 实现（感谢 @duncan0k 报告 #29）。
  *Fix: multiple content parts of one Responses output item shared a single restoration buffer. The channel key used only `output_index`, but a message item may carry several `output_text` parts, so part 0's `.done` discarded part 1's buffered half-placeholder and interleaved deltas spliced a half-placeholder into the other part's text. Channels are now separated by `content_index`; when it is missing or 0 the key is byte-for-byte what it was before, so official endpoints (one part per message) behave exactly as before. This mainly affects self-hosted or relayed implementations that emit multiple parts (thanks to @duncan0k in #29).*
- 修复**发版脚本可能把 `[Unreleased]` 章节渲染成线上 Release body**的问题：`render-release-notes.py` 一直声明该章节不参与渲染，但实现里并没有这条规则，此前只是**碰巧**因为章节为空才报错。一旦按正常流程在发版前往 Unreleased 写入条目，这个防护就失效——若误传 `Unreleased` 作为版本号，未发布内容会被发到线上 Release 页。现显式拒绝该版本号。
  *Fix: the release-notes script could render the `[Unreleased]` section into a published GitHub Release body. `render-release-notes.py` always claimed that section is excluded, but nothing in the implementation enforced it — it only errored out **by accident** because the section happened to be empty. As soon as entries are written to Unreleased (the normal pre-release workflow) that guard disappears, and passing `Unreleased` as the version would publish unreleased notes. The version is now rejected explicitly.*

## [0.2.7] - 2026-09-11

命令行工具调用中的占位符还原加固、敏感词管理页「从 .env 导入」，以及 macOS (Apple Silicon) 原生 DMG 发布与在线更新。  
Release v0.2.7: Harden placeholder restoration in command-line tool calls, add ".env import" to the sensitive-word manager, and support native macOS (Apple Silicon) DMG release with OTA updates.

### 新增 / Features
- 敏感词管理页新增「📂 从 .env 导入」：粘贴或选择 `.env` 文件后自动解析（支持 `export` 前缀、单双引号、双引号转义、行内注释、BOM、CRLF、重复 key），按变量名与值形态**智能识别凭据**并推荐对应分类，可逐行勾选与调整目标分类后一键合入词库；解析时自动跳过空值、过短（< 3 字符，避免无边界子串匹配误伤代码）、超长（> 200 字符，后端会静默丢弃）与重复定义的行，并在预览区列明跳过原因。
  *Feature: Added "Import from .env" to the sensitive-word manager. Paste or pick a `.env` file and it is parsed automatically (`export` prefix, single/double quotes, double-quote escapes, inline comments, BOM, CRLF, duplicate keys). Rows are heuristically classified as credentials by variable name and value shape, with a recommended category you can review and change per row before merging into the word list in one click. Blank, too-short (< 3 chars, which would substring-match and corrupt surrounding code), too-long (> 200 chars, silently dropped by the backend) and duplicate rows are skipped with the reason shown in the preview.*
- **凭据类行的目标分类被收窄为 7 个凭据标签**（`API_KEY` / `TOKEN` / `SECRET` / `ACCESS_KEY` / `JWT` / `CONNSTR` / `PRIVATE_KEY`）：词库分类名会原样成为占位符标签，只有这 7 个标签才会让引擎对事件库**只写摘要与掩码、不写原文**；把密钥导入其它分类等于把明文写进本地 SQLite。
  *Credential rows can only target the 7 credential labels (`API_KEY` / `TOKEN` / `SECRET` / `ACCESS_KEY` / `JWT` / `CONNSTR` / `PRIVATE_KEY`). A category name becomes the placeholder label verbatim, and only these 7 labels make the engine store a digest and mask — never the plaintext — in the local event database. Importing a secret under any other category would write it to SQLite in cleartext.*
- 新增 `scripts/check-env-import.mjs`（27 项边界用例，含真实 `.env` 样例端到端），已接入 CI 门禁（`frontend` job，Node 22）。
  *Added `scripts/check-env-import.mjs` (27 edge cases including an end-to-end real-world `.env` sample), now wired into the CI gate (`frontend` job, Node 22).*
- 支持 macOS 原生 DMG 桌面安装包自动构建：GitHub Actions Release 工作流增加 `macos-latest` arm64 编译节点，正式 Release 自动附带 `Maskit_<版本>_aarch64.dmg`。
  *Support native macOS DMG bundle compilation: Added `macos-latest` arm64 runner to GitHub Release workflow, producing `Maskit_<version>_aarch64.dmg` automatically on release.*
- 统一跨平台自动更新元数据 `latest.json`，同时支持 Windows (`windows-x86_64`) 与 macOS (`darwin-aarch64`) 在线签名静默/增量升级。
  *Unified multi-platform `latest.json` updater manifest supporting both Windows (`windows-x86_64`) and macOS (`darwin-aarch64`) OTA signature-verified updates.*
- 新增 `scripts/check-workflows.py` 并接入 CI 门禁（`version` job）：校验 `.github/workflows` 下每个 workflow 的 YAML 可解析、job 与 step 结构完整，并把显式 `shell: bash` 的步骤抽出来跑 `bash -n`。此前 CI 不 lint workflow，YAML 或 `run` 块写坏只会在推送后（最坏是发版那一刻）才暴露。
  *Added `scripts/check-workflows.py` to the CI gate (`version` job): it checks that every workflow under `.github/workflows` parses as YAML with a well-formed job/step structure, and runs `bash -n` on steps that declare `shell: bash`. Previously CI did not lint workflows, so a broken YAML file or `run` block only surfaced after the push — at worst at release time.*

### 修复 / Bug Fixes
- 修复**日志保留天数设为 0（永久保留）失效**的问题：底层已支持 0 天不清理，但控制面多处使用 `value or 7` 短路判断，导致设为 0 时被强制回退为默认 7 天。现统一通过 `_normalize_retention` 归一化处理，前端设置输入框增加负数防呆限制并在中英文提示中明确「0 表示永久保留」（感谢 @Shy7777 提交 #22）。
  *Fix: Preserve unlimited log retention when retention days is set to 0. The backend storage already supported 0 as unlimited, but panel endpoints fell back to 7 days via truthiness checks (`value or 7`). Normalized retention parsing across endpoints, added input sanitation, and updated bilingual tooltips to reflect unlimited retention (thanks to @Shy7777 in #22).*
- 修复**流式响应中输入 Token 少记或丢失**的问题：Anthropic 协议将输入用量放在开头的 `message_start`，而 Responses 协议使用 `response.usage`；长流式响应（>64KB）会把开头挤出尾部缓冲区导致输入用量永久漏计，后续 chunk 还会把已有字段冲掉。现支持完整事件用量合并，透传模式引入 `SSEUsageAccumulator` 逐行累积 SSE 用量，低内存且不受截断影响（感谢 @Shy7777 提交 #23）。
  *Fix: Collect token usage reliably across streaming protocols. Anthropic puts input tokens in the initial `message_start` and Responses uses `response.usage`; long streams (>64KB) previously pushed early chunks past the tail buffer, losing prompt counts, while later chunks could overwrite existing fields. Now merges usage across snapshots and uses `SSEUsageAccumulator` in passthrough mode to track streaming lines with bounded memory (thanks to @Shy7777 in #23).*
- 修复**日志页切后台积压后恢复轮询跳漏记录**的问题：当积压超过 200 条时，旧逻辑使用 `ORDER BY id DESC LIMIT 200` 截断了最早的数据，客户端游标跳跃导致中间记录被永久跳过。现增量查询改用 `ORDER BY id ASC LIMIT ?`，配合 `has_more` 与 `next_since` 游标，前端支持最多 5 页连续追赶拉取（感谢 @Shy7777 提交 #24）。
  *Fix: Avoid skipping events during incremental log polling. When more than 200 events accumulated in the background, `ORDER BY id DESC LIMIT 200` truncated the oldest unread records, advancing the cursor past unseen rows. Incremental queries now paginate in ascending order (`ORDER BY id ASC`), returning `has_more` and `next_since` for up to 5 catch-up batches in the UI (thanks to @Shy7777 in #24).*
- 修复**多候选回答（`n > 1`）或稀疏 Choice 时流式还原错乱与断流**的问题：原逻辑按 chunk 内的数组位置区分通道，导致不同 `choice.index` 混用缓冲拼错半截占位符，且一个 choice 结束会暴力清空所有通道。现按真实 `choice.index` 隔离还原缓冲区，结束事件仅定向刷新对应通道，并补齐 Responses 终态快照清理（感谢 @Shy7777 提交 #25）。
  *Fix: Isolate SSE restoration by completion choice index. Chunks with sparse choices previously shared restoration channels based on array positions, concatenating partial placeholders across choices and prematurely flushing unrelated channels on completion. Restorations are now isolated by `choice.index`, only finishing channels are flushed, and completed Responses snapshots clear stale tails (thanks to @Shy7777 in #25).*
- 修复**设置页快速切换规则时的竞态覆盖回滚**：连续点击规则开关时，整表旧快照被依次入队发送，导致后一次保存把前一次修改覆盖（例如连续关 EMAIL 和 PHONE，EMAIL 又会被恢复开启）。现新增受控的 `/api/config/builtin_rules` 原子更新接口，仅在锁内合并提交的变更字段，并防呆禁用空规则操作（感谢 @Shy7777 提交 #26）。
  *Fix: Preserve independent rule changes during queued saves. Rapidly toggling built-in rules previously queued full snapshots based on stale state, causing the second save to overwrite the first (e.g. toggling off EMAIL and then PHONE would turn EMAIL back on). Added a dedicated `/api/config/builtin_rules` atomic endpoint to patch changed rules under the configuration lock (thanks to @Shy7777 in #26).*
- 修复模型把占位符写成**转义形态**（`\{\{IPPRIVATE_x\}\}`）时还原不彻底、留下 `\{\` 与 `\}\}` 残渣的问题：真值确实出来了，但命令仍然是坏的，用户会误判成「还原成功」，比彻底不还原更危险。现在整个转义块连同反斜杠一并替换，且流式响应的 chunk 边界落在反斜杠与花括号之间时也不再漏残渣。
  *Fix: Fully restore escaped placeholders (`\{\{X\}\}`) including their backslashes, instead of leaving `\{\` / `\}\}` residue that silently breaks the resulting command — previously the real value appeared while the command stayed broken, which is more dangerous than no restore at all.*
- 修复模型改写占位符**标签**（`IPPRIVATE` → `IP_PRIVATE`、或整段小写）导致完全还原不了的问题：按 6 位随机后缀反查即可救回（仅纯辅音后缀入索引，标签被整段换名时仍拒绝猜测，宁可失败可见）。同时修正这类还原在事件明细里被误标成「未还原」的问题。
  *Fix: Restore placeholders whose label the model rewrote (`IPPRIVATE` → `IP_PRIVATE`, or lowercased) via reverse-lookup on the 6-char random suffix. Only consonant suffixes are indexed, and renamed labels are still refused rather than guessed. Also corrects such restores being wrongly flagged as "not restored" in event details.*
- 修复**流式响应中途出错时丢弃已扣留文本**的问题：还原函数默认只清空一个缓冲槽，正文、思考、工具参数各自通道里被扣住的半截占位符会被静默丢弃，客户端看到的文本凭空少一截（实测：`结尾{{NAME_ab` 之后直接跳到下一块）。现在异常分支会把各通道滞留一并补发，且补发事件独立成行——与残片粘成 `data: {…}data: {…}` 时，严格按行解析的 SDK 会整条丢弃，等于白补。
  *Fix: Stop dropping withheld text when a streaming response fails mid-stream. The restore call only flushed a single buffer slot, so half-placeholders held per channel (content / reasoning / tool arguments) were silently discarded and the client saw a gap in the text. The error path now flushes every channel, and each flush event is emitted on its own line — glued onto a fragment as `data: {…}data: {…}` a strict line-based SDK would discard the whole event.*
- 修复「从 .env 导入」里**选了目标分类却忘了勾选该行**时的死角：确认按钮置灰、文案是「导入 0 项」，而页脚提示只覆盖「勾了但没选分类」这一种情况，用户完全无从判断为什么点不动（真机复现）。现在**选中目标分类即视为确认导入该行**，会自动把它勾上；用户仍可手动取消勾选。
  *Fix: Selecting a target category now auto-checks that row. Previously, choosing a category without ticking the checkbox left the confirm button disabled and reading "Import 0" with no explanation — the footer hint only covered the opposite case (ticked but no category), so users had no way to tell why they could not proceed. The checkbox can still be unticked manually.*

### 优化 / Improvements
- 增强 `generate-latest-json.py` 多平台签名解析，提前绑定版本标签防止未绑定变量异常。
  *Improve multi-platform signature parser in `generate-latest-json.py` to ensure robust manifest generation across platforms.*
- 独立 Windows 与 Unix 平台的 Python 依赖安装步骤，规避跨 Shell 语法差异。
  *Separate platform-specific Python installation steps in Release workflow to prevent shell syntax conflicts.*
- 修正 Release 说明文案与实际行为不符的问题：原文案称「本工作流不组装也不发布 `latest.json`」，而紧接着的步骤就会组装并上传该文件，属公开发布页上的用户可见错误信息；未签名包的 `UNSIGNED.txt` 标记与未签名场景的说明也一并改为只陈述该安装包自身缺少签名，不再对全局更新元数据下结论。
  *Fix: Corrected the release notes to match what the workflow actually does. The text claimed the workflow "does not assemble or publish latest.json updater metadata" while the very next steps do exactly that — a user-visible error on the public release page. The `UNSIGNED.txt` marker and the unsigned-build note now state only that the bundle itself carries no signature instead of making a claim about the global manifest.*
- 消除还原路径上两处**正则回溯**引起的超线性耗时：`_PARTIAL_RX` 与 `_ESCAPED_PLACEHOLDER_RX` 中的无上限反斜杠量词（`\\*` / `\\+`）在「连续反斜杠」文本上会退化成 O(N²)，32KB 输入实测 293ms（流式场景下会拖慢每个 chunk，表现为编辑器里逐字输出卡顿）。量词封顶为 `\\{0,3}` / `\\{1,3}` 后恢复线性（同输入 0.4ms），且对全部真实转义形态逐条等价。已对引擎热路径上的所有正则做回溯扫描，确认无其它超线性项。
  *Improve: Remove two super-linear regex backtracking hotspots in the restore path. Unbounded backslash quantifiers (`\\*` / `\\+`) in `_PARTIAL_RX` and `_ESCAPED_PLACEHOLDER_RX` degraded to O(N²) on runs of backslashes — 293 ms for a 32 KB input, which slowed every chunk in streaming mode and showed up as stuttering output. Capping them at `\\{0,3}` / `\\{1,3}` restores linear behaviour (0.4 ms for the same input) with identical results on every real escape form. All regexes on the engine hot path were scanned for backtracking; no other super-linear case remains.*

## [0.2.6] - 2026-09-11

注入请求头占位符覆盖客户端真实凭据（中转站 401）与 CI 单测死锁修复版本。  
Release v0.2.6: Fix CI unit test deadlock, credential header clobbering (401 errors), and enable macOS Apple Silicon DMG packaging.

### 修复 / Bug Fixes
- 修复「注入请求头」仍留占位符时**把客户端自带的真实凭据覆盖掉**、导致上游返回 401「无效的令牌」：现在整值为 `<...>` 的占位符一律跳过注入，客户端自带凭据照常透传。
  *Fix: Skip injecting header placeholders like `<YOUR_API_KEY>` to prevent overwriting client-sent credentials and causing upstream 401 Unauthorized errors.*
- 修复注入请求头值为空时同样会覆盖客户端凭据的问题：空值一并跳过注入并告警。
  *Fix: Skip empty or whitespace header values to avoid clearing client credentials.*
- **「注入请求头」中的凭据类请求头一律不再注入**：Maskit 只做透明转发，凭据归客户端所有，严禁在此字段注入 `Authorization`、`x-api-key` 等凭据头。
  *Security & Reliability: Disallow injecting credential headers (`Authorization`, `x-api-key`, etc.) via `extra_headers`; only protocol headers (such as `anthropic-beta`) are permitted.*
- 修复客户端类型预设**预填凭据头占位符**这一配置陷阱：`Authorization` / `x-api-key` 不再进预设。
  *UX Fix: Remove credential placeholders from client presets so users are never misled.*
- 修复 GitHub Actions Linux 虚拟机运行单测时的 `socketserver` 挂起死锁：`_stop_passthrough` 增加后台线程有界超时关闭保护。
  *CI Fix: Resolve unbounded hang in `socketserver.shutdown()` on headless runners with bounded timeout.*
- 开启 GitHub Actions 原生 macOS（Apple Silicon M系列）DMG 桌面安装包自动化构建。
  *Platform: Enable automated macOS arm64 DMG bundle compilation in GitHub Release workflow.*

### 优化 / Improvements
- 「注入请求头」收进设置弹窗的「高级选项」折叠区，默认收起；保存客户端时拦截占位符与凭据头并给出明确提示。
  *Move injected headers under an "Advanced Options" collapsible section; intercept placeholders and credential headers before saving.*

### 测试 / Tests
- 补充「注入请求头为占位符/空值时不得覆盖客户端自带凭据」与「凭据头一律不得注入」等 7 组单测；全量 535 项单测全部通过。
  *Add comprehensive unit test coverage for header injection guard rails; 535 tests passing.*

## [0.2.5] - 2026-09-11

代理启动超时、Secret 前缀短凭据与日志筛选修复版本。

### 修复
- 修复弱 CPU / 多 upstream 机器启动代理被误判失败（Issue #19）：就绪等待上限由固定 15s 放宽到 60s，并支持 `MASKIT_START_READY_TIMEOUT` 环境变量覆盖；启动失败分支不再对存活子进程调用会永久挂起的 `p.stdout.read()`，改用有界超时读取，保证 `proxy_starting` 一定复位；错误信息不再渲染成 `b'...'` 形式。
- 修复 Secret 前缀凭据的后缀长度阈值过严（19 位）导致自建平台、内网鉴权、测试环境的 8~16 位短 Key 全部漏判：阈值下调至 8 位，同时仍避开 `sk-demo`、`sk-test` 一类极短日常词。
- 修复 `total_tokens` 兜底把「总 token」误记为「输入 token」的偏差：仅在 prompt/completion 均为 0 时才使用 `total_tokens` 兜底。
- 移除 `transparent.py` 中与 `shield_defaults.py` 重复的 `_extract_usage` 实现，统一走 `shield_defaults.extract_usage`（补齐 `meta.tokens` 与 `total_tokens` 兼容）。
- 修复日志页「类型筛选」在海量日志下被 `LIMIT` 截断、筛不到较早事件的问题：类型过滤下推到数据库（新增 `event_type` 参数，命中 `idx_events_type_ts`），`/api/logs` 与 `/api/logs/export` 均支持 `type` 参数。
- 修复日志合并把同一 sid 的第三个及以后事件静默覆盖到已合并行的问题；非 MASK/RESTORE 类型（ERR/BLOCK/SCAN_WARN 等）即便带 sid 也独立成行展示。
- 修复敏感词排序词表「等长换词不生效」：缓存失效原本只比较词条数量，把 `{张三, 李四}` 换成 `{密, 王五}`（条数不变）时会继续沿用旧词表 —— 新词不脱敏、已删除的旧词继续脱敏，**漏脱敏与过脱敏同时发生**，且症状随调用顺序漂移极难排查。现改为按内容比较，任何写入词表的路径都自动正确。

### 优化
- 日志页「无数据」与「加载中」状态改按首次加载判定，后台轮询不再让空列表持续转圈。
- 敏感词新增按钮支持回车提交；输入框有内容时按钮变为「保存」，避免误触收起输入框。
- Secret 前缀卡片说明补全匹配规则：明确 `@` 可出现在前缀任意位置（不再表述为「以 @ 开头」）、前缀之后需跟随至少 8 位密文字符，并指引更短的固定 Key 改用「敏感词」列表（按字面精确匹配、无长度门槛）。
- 敏感词新增 1~2 字符的词时给出误伤告警：自定义词是无边界字面子串匹配，例如加入 `a1` 会把 `data1` 打码成 `dat{{TERM_x}}`，进而改坏发往上游的 prompt。
- 合并正则的缓存命中判断提前到构建匹配片段之前：`mask()` 热路径不再做词表排序与正则拼接（实测 2000 次调用仅首次构建），并修掉「跳过非法正则词」日志每次请求都重打一遍的刷屏（20 次调用由 20 条降为 1 条）。

### 测试
- 补充 8 位短 Key 与 `@` 前缀的脱敏/还原用例、Rerank 用量提取用例、`/api/logs?type=` 下推过滤用例、启动超时不阻塞用例。
- 补充「短于前缀阈值的固定 Key 经敏感词列表仍可完整脱敏/还原」用例，锁住设置页指引的这条兜底路径。
- 补充「等长换词必须立即生效」回归护栏：把缓存失效改回只比长度，该用例必挂（已实测验证）。
- 修复 `test_single_char_custom_word_requires_boundary` 的用例顺序依赖：改为直接覆盖惰性重建路径，不再依赖上一个用例残留的词表缓存。
- 修复 `tests/smoke_stream.py` 监听端口与探测端口不一致（硬编码 5899 vs `PROXY_PORT` 18992）导致流式冒烟测试无法通过的问题。

### 文档
- 社区论坛链接更新为 LINUX DO 项目专帖。

## [0.2.4] - 2026-09-11

代理启动稳定性、Secret 前缀配置与 Rerank 支持修复版本。

### 修复
- 修复 Windows GUI 打包态（无控制台）点击启动代理即崩溃挂起：引擎入口在导入任何三方库之前补齐 `sys.stdin/stdout/stderr`，避免 mitmproxy 日志处理器对 `None` 调用 `isatty()` 抛 `AttributeError` 并弹出阻塞式错误框。
- 修复 Secret 前缀配置被误丢弃与误限制：允许不带尾部连字符的自定义前缀（如 `hf_`、`x_`），显式清空 `secret_prefixes` 时不再被默认值回填；前缀中的 `-` 与 `_` 逐字符安全转义后视为等价，杜绝二次替换嵌套。
- 修复发布流水线长期停留在 Draft 状态：Release 资产上传完成后自动转为正式发布，发布标题统一为 `Data Maskit <tag>`。
- 修复 Rerank 接口未被纳入默认脱敏路径与业务字段扫描：新增 `/v1/rerank`、`/rerank` 默认路径，`documents` 纳入 LLM 业务键与扫描容器。

### 优化
- Rerank 响应用量提取兼容 Cohere 风格 `meta.tokens`。
- 设置页 Secret 前缀卡片补充说明文案与格式校验提示（重复前缀、非法格式）。

## [0.2.3] - 2026-09-11

反向代理兼容与配置健壮性修复版本。

### 修复
- 修复反向代理 / CDN（Nginx、EdgeOne 等）HTTPS 终止环境下页面白屏：静态资源（HTML / JS / CSS）不再经过 Origin 与 Host 校验，仅 `/api/*` 控制面接口进入安全防线。
- 修复 Origin 校验在反代回源 Origin 与源站不一致时把用户挡在面板之外的问题：新增配置项 `origin_check`（设置页「控制面访问安全」开关），以及环境变量 `MASKIT_DISABLE_ORIGIN_CHECK=1` 逃生舱。
- 增加控制台 Origin 拦截自救能力：登录门与配置接口在收到合法 Token 时精准识别拦截原因并提供一键解除通道，杜绝反代 Origin 错误导致设置页陷入死锁。
- 修复反向代理路由丢失 Query 参数的缺陷：完整保留客户端与 Target 自带的 query 参数（如 Azure OpenAI `?api-version=...`、Gemini `?key=...` 及流式参数等）。
- 修复配置归一化与 sidecar 同步脱节问题：配置清洗修正结果原子持久化写回磁盘，sidecar 与面板 100% 保持相同规范化路由表，锁内原子同步消除内存竞态。
- 修复多个纯中文名称客户端因内部路径前缀塌缩成同一 `/up` 而被整条丢弃的问题：自动生成 `up_N` 前缀、冲突时自动追加序号消解，客户端不再丢失；同名客户端改为去重并给出提示。
- 优化客户端预设路径与 Base URL 复制：前端一键复制符合 OpenAI SDK 规范的标准接入地址（自动带 `/v1`），预设剔除宽泛的裸 `/v1` 防范非 JSON 接口误伤，`Content-Type` 改为大小写不敏感。

### 文档
- 补充 Docker 端口按需映射说明（单模型仅需映射 18701）与 Nginx 反向代理参考配置（含 `MASKIT_TRUST_PROXY` 与 SSE 流式 `proxy_buffering off`）。
- 统一快捷登录链接口径为 `/#token=...`（fragment 不随请求发送、不进代理访问日志），规范 Docker 环境变量 Token 示例为标准 ASCII 格式。

## [0.2.2] - 2026-09-10

界面直达与价格同步优化版本。

### 优化与修复
- 顶栏导航区新增 GitHub 官方图标，支持点击一键打开系统默认浏览器直达开源项目主页。
- 修复手动点击「立即同步价格」时因开关校验导致的 HTTP 502 报错；手动触发自动视同授权并同步。
- 完善自托管价格源与 OpenRouter 格式的无缝兼容。
- 优化 DeepSeek 等主流系列模型的默认费率兜底，减少未收录后缀时的未定价展示。

## [0.2.1] - 2026-09-09

修复与体验优化版本。

### 优化与修复
- 修复 Windows 任务栏图标由于缺少多尺寸位图导致的白纸空白问题（补齐 16~256 全尺寸标准 ICO）。
- 移除关于页遗留的反馈卡片，避免重复入口。
- 修复高级设置中点击「去客户端管理配置」跳转导致下方内容空白的问题。
- 关闭 Dependabot 自动化拉取 PR 限制，保持仓库 PR 列表清爽。

## [0.2.0] - 2026-09-09

发布增强与上线版本。

### 优化与修复
- 增强桌面壳跨平台进程清理与守护机制（Unix 自底向上树状进程终止）。
- 增强面板安全边界校验（外部 URL 边界白名单、重定向凭据安全抹除）。
- 完善前端 TypeScript strict 模式类型检查与代码健壮性。
- 清理内部注释与代码规范，支持系统托盘本地化与平滑更新。
- 完整支持客户端远程无缝升级链路。

## [0.1.0] - 2026-09-09

首个公开开源版本。

### 功能
- 反向代理多端口脱敏：客户端 `base_url` 指向本机端口，请求体内敏感信息替换为 `{{LABEL_xxxxxx}}` 占位符后转发，响应流式逐事件还原。
- 内置规则：手机号 / 邮箱 / 身份证 / 银行卡 / IBAN / 车牌 / 内网 IP / API Key / JWT / 私钥 / 连接串等，另支持自定义词表与正则。
- 跨请求占位符滑动窗口复用，多轮对话上下文一致。
- Fail-closed：脱敏管线异常或请求体超 32MB 一律阻断，绝不放行明文。
- 透明直连兜底：代理未启动时端口仍由轻量层监听并原样转发，不断网。
- 被动安全审计：错误泄漏 / 身份换芯 / 工具调用改写 / SSE 异常 / 响应投毒 / 跨请求污染 / 危险动作信号。
- 本地事件库（SQLite）、统计仪表盘、战绩分享卡；凭据类事件只存摘要。
- Windows 桌面版（Tauri 2）：系统托盘、单实例、引擎崩溃自愈、开机自启。
- Docker 镜像（amd64 / arm64）内嵌 Web 控制台，远程访问需 `MASKIT_PANEL_TOKEN`。
- 中英文界面一键切换、深浅主题。

[0.4.0]: https://github.com/xiaYuTian11/maskit/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/xiaYuTian11/maskit/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/xiaYuTian11/maskit/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/xiaYuTian11/maskit/compare/v0.2.12...v0.3.0
[0.2.12]: https://github.com/xiaYuTian11/maskit/compare/v0.2.11...v0.2.12
[0.2.11]: https://github.com/xiaYuTian11/maskit/compare/v0.2.10...v0.2.11
[0.2.10]: https://github.com/xiaYuTian11/maskit/compare/v0.2.9...v0.2.10
[0.2.9]: https://github.com/xiaYuTian11/maskit/compare/v0.2.8...v0.2.9
[0.2.8]: https://github.com/xiaYuTian11/maskit/compare/v0.2.7...v0.2.8
[0.2.7]: https://github.com/xiaYuTian11/maskit/compare/v0.2.6...v0.2.7
[0.2.6]: https://github.com/xiaYuTian11/maskit/compare/v0.2.5...v0.2.6
[0.2.5]: https://github.com/xiaYuTian11/maskit/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/xiaYuTian11/maskit/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/xiaYuTian11/maskit/releases/tag/v0.2.3
[0.2.2]: https://github.com/xiaYuTian11/maskit/releases/tag/v0.2.2
[0.2.1]: https://github.com/xiaYuTian11/maskit/releases/tag/v0.2.1
[0.2.0]: https://github.com/xiaYuTian11/maskit/releases/tag/v0.2.0
[0.1.0]: https://github.com/xiaYuTian11/maskit/releases/tag/v0.1.0

