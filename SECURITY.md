# 安全政策（Security Policy）

## 支持的版本

| 版本 | 支持状态 |
|------|---------|
| 最新 release | 积极支持 |
| 更早版本 | 不再维护 |

## 报告漏洞（Reporting a Vulnerability）

请**不要**在 GitHub Issues 公开披露漏洞细节。通过以下方式私密报告：

1. GitHub Security Advisories（推荐）：仓库 → Security → Report a vulnerability
2. 或在 GitHub 上私信维护者 [@xiaYuTian11](https://github.com/xiaYuTian11)

请在报告中包含：

- 受影响版本
- 复现步骤（最小化）
- 影响描述（能拿到什么/破坏什么）
- 建议修复（可选）

我们承诺 7 天内回复确认，修复后按严重级别协调披露时间。

## 威胁模型与信任边界

Data Maskit 是一个**本地脱敏代理**：拦截本机 LLM API 请求，敏感信息替换为占位符后转发上游，响应返回前还原。

### 明文数据在哪、留多久、谁能读

数据目录：Windows `%APPDATA%\Maskit`，macOS `~/Library/Application Support/Maskit`，Linux `~/.local/share/maskit`，Docker `/data`（卷），源码运行 `engine/`。

| 数据 | 文件 | 保留时间 | 访问控制 |
|------|------|---------|---------|
| 事件明细（含普通 PII 原文） | `shield-events.sqlite3` | 默认 7 天（可配置；**无人打开日志页也会按期清理**） | Windows 打包版启动时 ACL 收紧到当前用户；其它平台依赖目录权限 |
| 凭据类原文（API key/token） | **不落库**（只存 preview + sha256 摘要） | — | — |
| proxy_token（面板 API 令牌） | `proxy_token` | 每次启动重新生成 | 同数据目录 |
| 配置（upstream/词表/规则） | `config.json`（+ `config.json.bak-*` 备份） | 永久 | 同数据目录 |
| 引擎 stdout/stderr | `engine-stdout.log`（+ 轮转 `.1`/`.2`） | 轮转保留 | 同数据目录；**`SHIELD` 事件行与事件库同口径投影**（见下方「日志写入分级」） |
| 调试日志（仅 `debug: true` 时） | `debug-YYYYMMDD.log`，**含未脱敏请求原文** | 最多 7 天自动清理 | 同数据目录；默认关闭，且**仅在「本地详细」模式下才写** |
| 运行期信号（限时排障截止时间、清空映射代号） | `engine-signals.json` | 排障窗口最长 60 分钟、重启即关 | 同数据目录；只含时间戳与计数，无正文 |

> **「凭据类」的范围**（2026-11-04 明确）：内置标签 `API_KEY / TOKEN / SECRET / ACCESS_KEY / JWT / CONNSTR / PRIVATE_KEY`，**加上**用户在词库里显式标记为凭据的自定义分类（`credential_categories`，例如中文的「密钥」）。
> 为什么需要后者：分类名会原样成为占位符标签，而早期判定只看内置集合——把 API key 放进一个叫「密钥」的中文分类，原文会以 `items[].original` 明文写进本地 SQLite。现在引擎统一走 `is_credential()`（内置集合 ∪ 用户标记），两侧口径由 `tests/test_placeholder_label_cjk.py` 守死。

> **日志写入分级（`log_mode`，默认值取决于安装方式）**：
> - `detailed`（本地详细，**老用户缺该字段时的迁移目标**）：保持原有能力——普通 PII 的「脱敏 ↔ 原文」对照与词榜明文（后者还受 `record_plaintext_words` 控制）；凭据始终只有 preview + 摘要。
> - `summary`（最小记录，**新安装的模板默认**）：只保存时间、入口、状态、原因、类别与耗时；**不保存**对话正文、`items[].original` 原文、凭据摘要、业务路径元数据与自由文本提示。每项只保留「类别 + 打码形态（`preview`，如 `张*` / `1**@***.com`）+ 还原结论（`restored`/`unresolved`）+ 长度」，词级明细同样只记类别 + 打码形态（如 `张*`），不含原文。
>   · 口径说明（2026-11-04）：早期版本连 `preview` 也一并丢掉，导致详情弹窗里只剩一排类别名，用户无法判断「脱敏的是什么」；同时 `restored` 缺失被前端当成了「已还原」。现改为「不能逆推出原文的字段可以留」：打码形态与布尔结论都不构成原文，保留它们才能保住可用性。**原文与凭据摘要仍然零落盘。**
> - `trace`（限时排障）：面板上显式开启，15 分钟（最多 60）后自动关闭、重启也自动关闭；去掉全部 `items[].original` 原文并把正文片段截断到 1000 字符，开头与末尾的凭据清洗照旧。
>
> 分级作用在**写入侧**，不是 UI 隐藏：数据库、`engine-stdout.log`、内存日志队列、诊断包与导出走同一套投影，`/api/logs/detail` 也回源同一份投影后的行——所以最小模式下任何读取路径都拿不到未落盘的正文。
>
> **诚实边界**：
> - 切换只影响**新写入**的记录，不自动抹除旧数据；清理旧数据必须另行确认。
> - 最小模式**不从历史日志预热**普通占位符映射：重启后未重建的历史占位符可能无法还原（自定义词仍按用户词库重建，凭据不引入落盘恢复）。**「零正文留存」与「任意重启后完整恢复」不能免费兼得。**
> - 删除是按 SQLite 语义的删除：WAL 归档、`config.json.bak-*` 备份与文件系统层（快照/恢复工具）可能仍留有旧副本。本项目**不承诺**文件系统层面的不可恢复擦除。
> - 清理只删事件与词级明细，**数字统计摘要（请求/脱敏/还原/token/费用趋势）刻意保留**，且与「清空审计记录」「清空数字统计」是三个彼此独立的动作。

> 内存中另有一张「占位符 ↔ 原文」复用表（不落盘）：规则命中的条目按该表 TTL 回收（至少 24 小时，`session_ttl` 更大时跟随），
> 只服务于跨请求复用与流式还原。**例外**：已启用的自定义敏感词（`custom_words`）其映射常驻到该词被禁用或删除为止——
> 它取自用户自己配置里本就明文保存的词表，长任务与工具调用需要它跨会话稳定；一旦禁用或删除，立即回到上面的回收规则。
>
> 该表可以**不改动任何落盘数据**地单独清空（设置 → 高级 → 「清空内存映射」，`POST /api/mappings/clear`，强制 `confirm=true`）。
> 它与「清空日志」「清空审计」「清空数字统计」是四个彼此独立的动作，互不影响；
> 面板与引擎两个进程各有一份表，靠数据目录里的 `engine-signals.json` 传递一个单调递增的代号（`mapping_reset_gen`），
> 引擎在下一个请求到达时消费并清一次（`engine_applied` 因此只能如实回传「已发出」而不能声称「已生效」）。
> 后果已在确认弹窗里写明：当前对话里携带的历史占位符会暂时还原不了（原样透传），直到被重新扫描到；
> 自定义词映射**不**被清空。
>
> 语义识别（NER）的结果缓存**不再保留原文**：键是「进程密钥 + 检测版本 + 模型身份 + 文本」的 HMAC 摘要
> （进程密钥每次启动重新生成、不落盘），值只存 `(start, end, type)`，命中时从当前文本即时切出。
> 缓存容量与命中行为不变（命中即字节一致），但内存里的原文副本不再因缓存而延长寿命。
>
> **另有**两张**不落盘**的缓存：
> - **叶子结果缓存**（多轮长会话每轮重发整段历史时，未变化的正文不再重复扫描）：
>   键是「进程密钥 + 文本」的 blake2b 摘要（**键不含原文**），值是**即将上行的那份文本**
>   （敏感段已换成占位符）+ 占位符清单 —— **被脱敏的值一个都不在里面**，命中时经会话映射表取回原文。
>   命中前会逐条确认占位符在原会话里仍指向**当初那个原文**（存的是原文的进程密钥摘要，
>   不是原文；只看「代号对得上」不够 —— 全局复用窗口淘汰后同一后缀会被重新签发给别的原文）；
>   抽样自检发现不一致即**整体关闭**。
>   必须说清楚的边界：**没有命中任何规则的叶子，其「脱敏文本」与原文逐字节相同**，也就是说这张表
>   会在内存里留一份正文（有容量与单条上限、随映射清空一起清、进程退出即消失）。它不改变
>   「哪个值算敏感」的口径，也确实不额外保留任何**敏感值**，但它是一份实打实的内存驻留，
>   不要把「不存原文」理解成「里面没有任何正文」。
> - **NER 预取**（最新消息优先）：只往上面那张语义识别缓存里写结果，不改任何映射、不产生任何副作用；
>   也**没有**自己的存储（预取只是提前把结果填进 NER 结果缓存）。

### 出站清单（本项目承诺零遥测，以下是全部主动出网点）

| 出站 | 默认 | 内容 | 关闭方式 |
|------|------|------|---------|
| 转发到你配置的 LLM 上游 | 开（这是产品功能） | 脱敏后的请求 | — |
| C1 上游接管旁路（`upstreams[].takeover=true` 时） | **关**：全部上游默认关闭，sidecar 进程内不启动 | 本机新增一个 `127.0.0.1:<随机端口>` 监听，把**已脱敏**的请求转发到请求头 `X-Maskit-Upstream` 指明的同一个上游——「同一个」不是描述而是**校验**：目标必须命中配置里声明的上游白名单，否则回 403 `shield_upstream_target_not_allowed` 并断开，这个环回口因此不能被本机进程当任意中继用。TLS 证书严格校验、超 32 MiB 回 413、失败回 502 不放行。该 socket 只绑环回、无鉴权，本机进程能借它做的，与它自行访问这几个已配置上游等价，不新增跨机可达面 | 面板「客户端编辑」→ 取消勾选「接管上游连接」 |
| 模型价格目录同步（`price_sync_url`，默认 `mask.ciyuanroute.com`，失败回退 openrouter.ai） | **关** | 仅 GET，不带任何用户数据 | 设置 → 高级 → 价格同步 |
| 版本检查 / 更新下载（桌面版经 Tauri Updater；Web / Docker 版先由**浏览器**直连 GitHub API，失败再退到**服务端** `/api/update/check`） | **自动**：启动后约 8 秒静默查一次，之后每 6 小时复查；点「检查更新」可立即触发 | 当前版本号 | 无法关闭；仅探测版本号与元数据，不发送任何使用数据，下载仅在点击「安装」后发生 |
| OCR 组件下载（`github.com/xiaYuTian11/maskit/releases/download/ocr-runtime/`，固定 Pre-release tag） | **关**：仅在设置页点「安装 / 检查更新」时访问 | 多平台清单 `latest-ocr.json` + 组件 zip（GET，不带任何用户数据） | 不点按钮就零出站；清单地址可用 `MASKIT_OCR_MANIFEST_URL` 指向内网镜像；组件启用前必过 sha256 校验 + 真识别自检 |
| 语义模型下载（内置中文模型 `github.com/xiaYuTian11/maskit/releases/download/v0.3.0/ner_mini_zh.zip`；AstrLink 可选后端经 `huggingface.co` 固定 commit 拉取，失败回退第三方镜像 `hf-mirror.com`） | **关**：仅在语义识别页点击「下载/更新模型」或开启开关时引导下载（桌面安装包已不内置模型）。注意：只要触发下载，直连 HuggingFace 失败后默认会回退 `hf-mirror.com` | 模型压缩包 / 权重文件（GET，不带任何用户数据；内置模型 zip 固定大小与 SHA256，AstrLink 固定 commit 与 5 个本地硬编码 SHA256，**不再下载或信任远端 `CHECKSUMS.json`**） | 不点下载就零出站；所有文件落地前必过本地钉死的大小与 SHA256 校验（镜像字节不符直接拒绝）；可用 `MASKIT_NER_MODEL_URL` 覆盖内置模型地址、`MASKIT_NER_GH_MIRROR` 指定 GitHub 镜像，设 `MASKIT_NER_DISABLE_MIRROR=1` 禁用 `hf-mirror.com` 回退 |

> Web / Docker 版先由浏览器直连 `api.github.com`（该源已在面板 CSP `connect-src` 放行）；
> 直连失败（浏览器到 GitHub 不通）时退到服务端 `/api/update/check`，源顺序为
> 「自定义源（`update_check_url`）→ 静态 `latest.json` → GitHub API」，结果缓存 10 分钟。
> 两条路都保留是因为出网能力属于谁取决于部署环境：国内服务器 + 用户本地有代理时
> 只有浏览器能通；内网/离线终端 + 服务器有出口时只有服务器能通。
> 静态 `latest.json` 不计入 GitHub 匿名 API 限流（60 次/小时/IP），服务端缓存
> 把多人共用出口的消耗压到 ~6 次/小时。可用 `update_check_url` 指向镜像或自建中转
> （设置 → 关于与更新）。

除上表外，引擎与前端**不发送任何统计、崩溃报告或日志**。反馈诊断包由用户主动预览、下载或保存，是否分享完全由用户决定。预览在面板内存中最多保留 3 份、每份 10 分钟；按预览 ID 保存的文件与预览内容逐字节一致，过期返回 410，不静默重新采集。

### 首条请求验证

`/api/onboarding/verification` 受控制面令牌、Host、Origin 校验保护。用户可在下一条对话中手动输入一次性标记，或显式选择“入口＋10 分钟时间窗”的弱关联。它只证明入口观察到请求，不认证应用进程身份，也不证明上游调用成功；本地试验与内置连通测试不作为验证证据。

标记使用 `MASKIT-VERIFY-` 前缀及 16 位随机辅音/数字后缀。仅这一完整保留格式不进入规则和 NER；相邻文本照常完整扫描。每条请求最多记录 16 个 SHA-256 摘要，摘要仅保留在本机事件库（包括最小日志模式），不写 stdout 或诊断包；标记本身不写日志、词统计、NER 缓存或诊断包。它不是凭据，也不是通用敏感内容豁免接口。

`onboarding-verification.json` 只保存摘要、入口、时间、事件引用和配置指纹，不保存标记原文或请求正文。新验证替换旧验证；配置变化、关闭入口、代理重启或面板重启使旧证据失效。扩展弱关联窗口内，即使零命中或关闭常规扩展事件记录，也会保留用于本次验证的请求事件。验证准备不产生出站；用户随后发送的客户端请求仍可能产生正常上游费用。

浏览器扩展（`extension/`）**只有一类出站：本机面板 `127.0.0.1` / `localhost` 的 `/api/ext/*`**（清单里 `host_permissions` 也只有这两个）。它不使用 `storage.sync`、不加载任何远程代码、不 `console.log` 请求正文，除面板外的任何地址都不在其权限范围内。

### 浏览器扩展桥接（Browser Bridge）

扩展把网页版 AI（ChatGPT / Claude）从浏览器发出的请求送进本引擎打码，回包按占位符流式还原。链路本身仍在**本机**完成，但**输入面比代理链路宽**，因此单独声明几条边界。

#### ① (A) / (B) 分流：只有引擎「明确拒绝」才阻断，其余一律直通

扩展按**响应里有没有 `blocking: true`** 判定，不是按状态码枚举：

- **(A) 阻断**——只有引擎显式标注 `blocking: true`：脱敏管线异常（503）、请求体超单条上限（413，默认 32MB、可配 `max_request_body_mb`）、请求体非法（400）。命中即 reject，页面看到失败。**另有一类不靠 `blocking` 标志的阻断：打码超时且引擎此刻可达（见 ①-b）。**
- **(B) 直通**——**其余全部**，包括 `403 ext_bridge_disabled`（面板关了扩展链路）、`403 invalid_token`（令牌错/轮换未更新）、引擎未启动 / 端口不通、任何未识别的状态码。

**必须明示的后果：`(B)` 里的 403 直通 = 未脱敏。**也就是说，**面板关掉开关或令牌失效时，请求会以原文发往上游**，扩展不会替你断网。这是刻意的默认（红线 3「绝不断网」优先），代价是「关掉/配错 ≠ 更安全，而是不脱敏」。扩展 popup 会把这些状态标成**红/黄色**并写明「未脱敏」，事件页/运行日志同时留痕，不要把它当成「已开启保护」。

枚举状态码必然漏（今日的 403 是直通，明天上游加个 418 就可能被误判成阻断导致全站断网），所以**默认桶只能给直通**。

**`ext_block_when_engine_down` 的作用范围是「整个 (B) 类」，不只是「引擎连不上」**（SPEC §0 / §5.1：该开关只管 (B) 类）。打开它等于把上面每一个 (B) 场景从「直通（未脱敏）」翻成「页面请求失败」：引擎进程未起、端口不通、令牌失效、**面板里关掉扩展开关**、以及任何未识别状态。代价要看清：

- 打开后，**「在面板关掉扩展开关」不再等于直通，而是网页 AI 全站不可用**（因为 403 `ext_bridge_disabled` 也属 (B) 类）。如果你只是想在引擎挂掉时断网、又想保留「关开关即直连」，就不要打开它。
- 反过来也成立：**它是唯一能让上面那些 403 变成阻断的开关**。追求「宁可不脱敏也不出网」的场景（如受限网络策略下）才该打开。
- **它管不到「打码超时」**：超时且引擎可达时恒阻断，与该开关无关（见 ①-b）。

引擎**明确**失败（`blocking:true`：脱敏管线异常 503 / 体积超限 413 / 请求体非法 400）恒阻断，无开关、不可配。

#### ①-b 打码超时：引擎可达即阻断（2026-12-16 起）

**旧行为（已修）**：打码调用一旦超时（SW→引擎 15s、页↔SW 18s；文件/图片为 150s / 180s），扩展一律按 (B) 直通把**原始明文**发出去。引擎活着、只是这一次慢（多标签页并发、引擎全局锁排队、机器繁忙）时，用户看到的是「页面完全正常」，而内容已经裸着出网；事件页上**一个字都没有**。浏览器扩展 e2e 曾以「出网 body 未打码 + 劈半占位符未还原」偶发失败（首次全量跑 134s、单独重跑 8s 通过），背后就是这条路径 —— 它不是测试不稳，是真漏。

**现在的行为**：打码失败分两类处置。

| 失败形态 | 处置 |
|---|---|
| 引擎明确阻断（`blocking: true`） | 阻断（不变） |
| **超时**，且探针确认引擎**可达**（或探针自己也超时，无法证明引擎不在） | **阻断**（fail-closed，页面请求失败），写一条 BLOCK 事件 |
| 超时/失败，且探针确认引擎**连不上**（连接被拒） | (B) 直通，由 `ext_block_when_engine_down` 决定 |
| 超时/失败，且引擎回 401/403（令牌失效、面板关了扩展桥） | (B) 直通（维持既有红标语义） |
| **SW 完全不应答**（扩展自身失效/被回收） | (B) 直通 —— 此时阻断等于整站瘫痪且无法自愈 |
| 其它非超时失败（无 `blocking` 的 5xx 等） | (B) 直通，但**必须留痕**（PASS 事件，归因码 `http_error`） |
| 用户显式关闭（扩展总开关 / 站点开关 / 面板扩展桥开关） | (B) 直通（这是选择，不是失败，不留痕） |

判定靠扩展侧新增的**三态探针**（`engine_state`，只读、不碰退避窗口）：`alive` / `unreachable` / `unauthorized` / `unknown`。本机引擎关闭是**立刻连接被拒**（`unreachable`），探针超时不构成「引擎不在」的证据，因此按 `unknown` → 阻断处理。

**只影响「出网方向」**：还原（restore）方向恒透传不变 —— 还原失败再阻断只会让用户看到半截响应，代价远大于漏还原。

**留痕**：任何一次打码失败（阻断或直通）都会经 `/api/ext/warn` 往引擎写一条事件（归因码白名单：`engine_timeout` / `engine_unreachable` / `engine_unauthorized` / `engine_down_window` / `http_error` / `unknown`），事件页可筛可查；被阻断的记 **BLOCK**（请求没有上行），直通的记 **PASS**（明文出网了）。上报只含元数据（host / 动作 / 归因码），**不含正文**；扩展侧与引擎侧各有一道 10s 去重。

**已知边界（未修）**：SW 完全不应答时仍按 (B) 直通。此时扩展已无法与引擎通信，阻断会让网页 AI 整站不可用且用户无从自愈；这条路径没有留痕（报告也送不出去），只能靠扩展自身的桥健康度记账触发 `restoreNativeAndStop`。

#### ② `ext_token`：位置、权限与轮换后果

- 位置：`config.json` 的 `ext_token`（与面板令牌 `proxy_token` / `X-Shield-Token` **是两个东西**）。
- **浏览器侧还有一份明文副本**：扩展把令牌存在 `chrome.storage.local` 的 `token` 键下（**不是** `storage.session`、**不是** `storage.sync`）。这意味着：① 它随浏览器 profile 落盘，profile 目录的任何读取者（同机其他用户、备份/同步工具、恶意扩展——后者本来就能读所有扩展的 local 存储）都能拿到它；② 它**不会**同步到你的浏览器账号（这正是禁用 `storage.sync` 的原因：那等于外传）。**因此 `ext_token` 的信任边界是「本机 profile」，不是「只有引擎知道」。** 设备共享或 profile 会被复制时，请到面板轮换令牌。
- 权限：只够打 `/api/ext/` 下的**五个**端点：`ping` / `mask` / `restore` / `mask-file` / `warn`。打 `/api/config`、`/api/ext/rotate-token` 等一律 403。轮换只能用面板令牌从 `/api/ext/rotate-token` 发起（**扩展自己没有旋转按钮**：它只有 `ext_token`，去调旋转端点必然 403；扩展设置页的「在面板中旋转令牌」只是替你打开面板设置页）。
- 这五个端点里**只有 `/api/ext/warn` 的调用方不受信任**：它是「疑似对话请求但 body 形态不受支持」与「本次打码失败」的上报口，`path` 由页面提供，因此**已启用站点的任意页面脚本**都能打（不限本扩展注入的那两个脚本）——`panel.py` 的 `_EXT_WARN_MAX` 注释已把这当作前提。它能造成的后果限于**污染事件库与运行日志**（写一条 PASS/SKIP/BLOCK 事件），不能读写配置、不能取回令牌；去重表有硬上限（200 条）防止刷满，且 `reason` 走**白名单**（不在名单内一律归 `unknown`），页面无法往事件库里注入任意字符串。其余四个端点都必须携带正确 `ext_token` 且由自身站点脚本发起才有意义。
- 轮换后果：扩展持旧令牌 → 全部请求 `403 invalid_token` → **(B) 直通 = 未脱敏**，直到你到扩展设置里填入新令牌。**`_backup_config_file` 生成的 `config.json.bak-*` 里仍含旧令牌**，作废旧令牌时请一并清理这些备份。
- **403 的降速重试（可观测行为，别误判成"卡死"）**：`invalid_token` / `ext_bridge_disabled` 是**持续性**拒绝，而扩展的还原调用是**每个 SSE 分片一次**。若每次都真打一次面板，一条回答就能把面板 800 行运行日志环形缓冲冲干净（诊断能力归零）。所以扩展对这两类 403 进入**退避**：最多每 5s 真发一次请求，期间其余调用直接按 (B) 直通。副作用是——**在扩展设置里改对令牌后，最长约 5s 才恢复脱敏**（退避期内的探测命中即自愈）；popup 在此期间显示红标「已降速重试中」。注意这个降速**只影响扩展侧的重试节奏，不影响拒绝日志本身**：面板仍然照常记录 403（见 ④ 最后一条），只是频率从"每分片一行"降到"每 5s 一行"。
- **Origin 校验的一个例外（已实测）**：`/api/*` 默认做 Origin 同源校验；`/api/ext/` 下的**五个端点**（`ping` / `mask` / `restore` / `mask-file` / `warn`）额外放行**浏览器扩展 scheme** 的 Origin（`chrome-extension://` / `moz-extension://` / `safari-web-extension://`）。原因是扩展 SW 的 POST **确实带 `Origin: chrome-extension://<扩展ID>`**（非 GET/HEAD 请求按 Fetch 规范一律附加 Origin），而**扩展 ID 随安装方式与浏览器 profile 变化、引擎无法枚举**，不放行则每个脱敏请求都被 403 打回、扩展按直通处理 = 全站静默未脱敏。**Web 页面 Origin 仍然被拒**（放行只作用于上述五个端点），`ext_token` 仍是主防线。`Origin: null`（沙箱 iframe / `data:` / `file://` 这类**无来源**上下文）**不在放行范围**：扩展上下文恒有 `chrome-extension://` 来源，放行 `null` 没有任何合法调用方，只会给「本地 HTML + 已知令牌」多开一道门。

#### ③ 共享部署 = 未隔离（重要）
引擎的会话表、还原缓冲、事件库都是**进程级全局**，按 `sid` 区分，而 `sid` 由引擎签发、扩展回传。所以：

- 把同一个引擎（尤其 Docker / 远程模式）暴露给多人协作使用时，**持 token 的一方可以拿别人的 `sid`+文本去打 `/api/ext/restore`**，从而还原他人占位符；跨会话的还原缓冲回落同样存在。
- 结论：**扩展桥接只适用于单人本机场景**。多人共享请每人一套实例（或至少一套数据目录），不要靠 token 做租户隔离。

#### ④ 扩展链路的明文同样落本地事件库

- 扩展事件的输入是**浏览器里命中白名单的 LLM 请求体**，覆盖面明显宽于「用户主动发给 AI 的内容」——可能包含登录后自动填充的表单文本、粘贴的整段文档。
- 这些请求会写进本地事件库（`shield-events.sqlite3`），**非凭据条目的原文照旧明文入库**（与代理链路同一口径，凭据类仍只有 preview + sha256）。数据不出本机。
- 两个开关控制它，都在「设置 → 高级 → 日志与隐私」：
  - `ext_record_events`（**记录浏览器扩展流量**，默认开）：关闭后扩展链路**不写事件库与统计**，但**脱敏/还原照常**、popup 的 (A)/(B) 状态照常、`/api/ext/ping` 计数照常。
  - `record_plaintext_words`（统计记录明文，默认开）：关闭后词榜只记打码形态。
- 写入粒度由 `log_mode` 决定（见上文「日志写入分级」）：最小记录下扩展链路的事件同样不存正文与原文，两个开关不是「唯一的关记录途径」。
- **「关统计 ≠ 不脱敏」**：`ext_record_events` 只停持久化。反过来说，**想不再被记录，不能用「关掉扩展」以外的办法**——因为关掉扩展功能本身会让请求直通（未脱敏，见 ①）。
- 一条不受本开关管：`api_guard` 的 403 拒绝日志（`reason=invalid_token` / `ext_bridge_disabled`）是**安全事件**，照常记录——关掉它等于看不见「有人拿错 token 打端点」。

### Docker / 远程访问模式

`MASKIT_PANEL_HOST=0.0.0.0` 时面板进入远程模式：Host 校验放开、Origin 改为同源校验，**所有 `/api/*` 仍必须携带 `X-Shield-Token`**（来自 `MASKIT_PANEL_TOKEN`、`MASKIT_PANEL_TOKEN_FILE`，或启动日志打印的随机值）。5801 与 187xx 端口只应暴露给可信网络，反代端口本身不做鉴权，Compose 默认只绑定回环地址。

**桌面版的局域网访问开关（`config.lan_access`，默认 `false`）**：设置页「高级选项 → 局域网访问」打开后，面板与反代端口一起改绑 `0.0.0.0`，**重启引擎生效**。这是把上面那组风险显式交给桌面用户，所以默认关闭，且打开时设置页会给出可见警告与局域网访问地址。令牌仍取自数据目录的 `proxy_token`（其它设备首次访问需粘贴）。环境变量 `MASKIT_PANEL_HOST` / `MASKIT_LISTEN_HOST` 优先级高于该开关，容器部署行为不受它影响；配置读取失败时**一律回落到回环**（安全开关的失败方向恒为关）。

如果 HTTPS 在可信反向代理处终止，请显式设置 `MASKIT_TRUST_PROXY=1`，并让代理覆盖单跳 `X-Forwarded-Proto` / `X-Forwarded-Host`；应用默认不信任这些头。浏览器登录推荐打开根路径后粘贴令牌，临时链接使用 `/#token=...`（fragment 不进访问日志）；`?token=...` 仅为旧版本兼容。

`/api/*` 除令牌外还有一层 Origin 同源校验（CSRF 纵深防御）。若前置代理/CDN 回源时改写了 `Origin`，校验会拒绝这些请求；**静态资源（HTML / JS / CSS）不参与该校验**，因此即使校验拒绝也只会影响接口调用，不会导致页面白屏。遇到拒绝时优先排查代理是否正确透传 `X-Forwarded-Proto` / `X-Forwarded-Host` 并配合 `MASKIT_TRUST_PROXY=1`；仅在确实无法对齐时才关闭校验：环境变量 `MASKIT_DISABLE_ORIGIN_CHECK=1`（需在启动前设置，日志会打印警告）或设置页的 `origin_check` 开关（默认开启）。**关闭后 `/api/*` 的跨源防御只剩 `X-Shield-Token` 单层**，此时必须确保面板端口只暴露给可信网络。

### 环境变量清单

| 变量 | 默认 | 作用 | 安全提示 |
|------|------|------|---------|
| `MASKIT_PANEL_HOST` | `127.0.0.1` | 面板监听地址；设 `0.0.0.0` 进入远程模式 | 远程模式只应暴露给可信网络 |
| `MASKIT_LISTEN_HOST` | `127.0.0.1` | 反代/透传/兜底端口的监听地址 | 同上；Docker 下通常一起设为 `0.0.0.0` |
| `MASKIT_SUBSCRIPTION_SIDECAR` | 不设置 | 仅由面板向独立订阅子进程注入 `1` | 内部进程隔离标记，不是系统环境开关；旧代理子进程会显式移除该标记 |
| `MASKIT_SUBSCRIPTION_CONTAINER_LOCAL` | `0` | 容器/远程模式显式允许监听 5803 CLI 代理通道（仅本机 Docker 桌面开发用） | 默认关闭；开启后仍不写入宿主机封装，并且只应配合 compose 的 `127.0.0.1:5803` 映射，严禁暴露 `0.0.0.0` |
| `MASKIT_PANEL_TOKEN` | 随机生成 | 固定面板令牌（<16 位直接忽略并回退随机） | 等价于面板控制权，勿写入镜像或仓库 |
| `MASKIT_PANEL_TOKEN_FILE` | 无 | 从文件读取令牌（容器 secret 场景） | 文件权限须仅属主可读 |
| `MASKIT_TRUST_PROXY` | `0` | 信任单跳 `X-Forwarded-Proto` / `X-Forwarded-Host` | **仅**在前置代理会覆盖（而非追加）这些头时开启 |
| `MASKIT_DISABLE_ORIGIN_CHECK` | `0` | 关闭 `/api/*` 的 Origin 同源校验 | 跨源防御降级为仅令牌单层，启动会打警告 |
| `MASKIT_OCR_ENGINE` | `auto` | OCR 后端偏好（auto/local/http）。`local` 强制本地引擎，`http` 走兼容路径 | 只影响后端选择，不降低任何安全判据 |
| `MASKIT_OCR_MANIFEST_URL` | 面板注入官方清单地址（`releases/download/ocr-runtime/latest-ocr.json`） | “OCR 组件”下载清单地址（`version`/`url`/`sha256`），空字符串 = 不注入默认、拒绝联网安装 | 组件包必须带 sha256，并在启用前跑一次真识别自检；镜像/内网自建清单时覆盖此变量 |
| `MASKIT_NER_MODEL_URL` | 空 | 覆盖内置中文语义模型的下载地址（内网镜像/离线分发场景），仅对内置模型生效 | 下载的压缩包仍必须通过内置的大小与 SHA256 校验，校验不过不会安装；只填可信来源 |
| `MASKIT_NER_GH_MIRROR` | 空 | GitHub 下载镜像前缀（用于内置模型与 AstrLink 后端的 GitHub 资源，自动拼接原地址） | 仅当你信任该镜像时设置；下载内容仍须通过本地硬编码的大小/SHA256 校验 |
| `MASKIT_NATIVE_CORE` | 未设置（启用内置加速内核） | 设为 `0`/`false`/`off`/`no` 时立即停用本地加速内核，全部改走纯 Python 实现 | 应急/排障开关；纯 Python 路径同样执行全部脱敏、fail-closed 熔断、流式还原与签名思考块保护规则 |
| `MASKIT_NATIVE_CORE_PATH` | 空（自动搜索安装目录与容器内相对路径） | 显式指定本地加速动态库（`.dll`/`.dylib`/`.so`）绝对路径 | 仅加载本机文件；文件不存在、非动态库或 ABI 版本不匹配时均安全回退纯 Python，不会崩溃或降级安全判据 |
| `MASKIT_NATIVE_REQUIRE` | 不设置 | 仅供差分/CI 测试脚本断言动态库确实加载成功（运行时代码不读取此变量） | 防止「库没加载、原生测试全部跳过却显示绿」的假阳性 |
| `MASKIT_NER_DISABLE_MIRROR` | 空（默认启用 `hf-mirror.com` 回退） | 设为 `1` 时禁止 AstrLink 等 HuggingFace 模型在官方源失败后回退到第三方镜像 `hf-mirror.com` | 严格出站合规/企业内网白名单场景建议设为 `1` |
| `MASKIT_OPENBLAS_THREADS` | 未设置时默认把 `OPENBLAS_NUM_THREADS` 限为 `1` | OpenBLAS 线程数覆盖（避免 numpy/OpenBLAS 按核数预分配约 480 MiB 线程缓冲池；模型推理由 onnxruntime 自有运行时执行） | 显式设置该变量才覆盖默认值 |
| `MASKIT_OCR_MODEL` | `xiaomi-ocr-0` | OCR 请求里的模型名（走兼容端点/自建网关时换成视觉模型 id） | 与端点/密钥同属一组部署事实；只从环境变量读 |
| `MASKIT_OCR_API_KEY` | 无 | OCR 服务的 Bearer 密钥（自建网关 / 兼容端点需要时） | **只从环境变量读**：不进 config.json、不进 `/api/config`、不进事件库（与上游 API key 同级） |
| `MASKIT_OCR_ENDPOINT` | `http://127.0.0.1:8082/v1/chat/completions` | 覆盖配置项 `ocr_endpoint`（图片/文档/PDF 脱敏用的本机 OCR 地址），优先级高于 config.json | **只接受环回地址**（`localhost` / `127.0.0.0/8` / `::1`）；填远端主机时该能力被整体禁用——这个请求的载荷是**图片原件**，允许外发等于开一条绕开脱敏管线的通道 |
| `MASKIT_IMAGE_CACHE_MB` | `48` | 图片脱敏缓存的**字节**上限（MB），与条数上限同时生效 | 条数上限管不住内存：128 条 × 一张 3MB 长截图 ≈ 384MB 常驻。按字节淘汰后，长跑/多图用户的常驻上界可算；单张超预算的图仍保留一条，否则等于关掉缓存 |
| `MASKIT_IMAGE_CACHE_SIZE` | `128` | 图片脱敏结果 LRU 缓存条数上限（基于图片 SHA-256 避免多轮会话重复 OCR 推理） | 缓存键为图像 SHA-256 与遮盖参数，仅保留脱敏后的安全图像字节，0ms 秒级命中，防多模态历史会话雪崩 |
| `MASKIT_ACCESS_LOG` | `0` | 打开 werkzeug 逐请求访问日志 | 默认关闭：面板每 2.5s 轮询一次，开启后 `engine-stdout.log` 会快速增长 |
| `MASKIT_DIAG_LOG` | 打包态开启；源码态/测试关闭 | 把 `[panel]` / `[engine]` / `[proxy]` 诊断行追加到数据目录 `engine.log`（超 2MB 轮转一份 `.1`）。存在的理由：引擎被壳层 `taskkill /F /T` 强杀，`engine-stdout.log` 的块缓冲来不及 flush，启动失败现场会整片消失 | SHIELD 事件行（含 `req_preview` / `original` 明文）**永不落盘**，只收诊断前缀；诊断包会带走这个文件，改口径时需同步隐私声明 |
| `MASKIT_START_READY_TIMEOUT` | `60` | 代理冷启动就绪等待上限（秒） | 只影响启动判定 |
| `MASKIT_BYTE_SPLICE` | `1` | 命中敏感词时只就地替换被脱敏的字符串字面量（保住客户端 body 排版与上游前缀缓存）；设 `0` 退回整棵重序列化 | 只影响回写字节与 CPU，**不改变发往上游的内容**：替换结果必须通过 `json.loads(结果) == 脱敏后的树` 等价校验，不过即退回重序列化 |
| `MASKIT_BIND_HOST` | `127.0.0.1` | `docker-compose.yml` 的主机侧绑定地址 | 公网部署必须显式确认 |
| `MASKIT_AUX_WORKERS` | 按有效核数自适应（1~4） | 响应还原/审计池宽，启动时读取，上限 4 | 不动态扩容；任务按条数和保留字节准入，满载不绕过保护执行 |
| `MASKIT_MASK_WORKERS` | 按核数自适应（1~4） | 脱敏线程池宽度；1~2 核机器自动为 1，可用本变量覆盖（上限 16） | 纯 Python 规则扫描受 GIL 约束，加宽收益有限；主要受益方是 NER（ONNX 推理释放 GIL）与避免队头阻塞。**加宽会同步放大并发 × 单请求内存**，容器里请对照 `--cpus` 设置 |
| `MASKIT_MASK_QUEUE_BYTES` | `max(单条上限, workers × 8MB)`（单条上限默认 32MB，见 `config.max_request_body_mb`） | 脱敏队列的**总字节预算**，超限即拒（503 `engine_busy` + `Retry-After`）。**下限必须 ≥ 单条上限**，否则大 body 会被自己的体积顶出准入，空闲机器也恒定 `engine_busy` | 这是背压保护而非吞吐参数：调大只推迟拒绝时刻，不增加算力。并发高且 body 大时先降并发 |
| `MASKIT_ENGINE_DEADLINE_S` | `120` | 单个请求的端到端脱敏等待上限（秒），超时回 503 `engine_timeout` | 超时**不会**中断已在跑的 worker（Python 线程不可中断）：该请求结果被丢弃，但已签发的占位符仍在会话表里 |
| `MASKIT_CONNECT_STALL_S` | `20`（下限 `5`；`0` = 关闸只观测） | 上游**建连 / TLS 握手的时间预算**（秒）。超预算且**请求尚未写出**时，网关会取消「正在建立这一跳的那个 asyncio task」，客户端立刻拿到干净的 502，而不是等内核 SYN 重传梯（实测 ≈127 s）到客户端自己超时 | mitmproxy 12.3.1 在 `proxy/server.py:212` 直接 `await asyncio.open_connection(...)`（12.2.3 同位置同行为，升级后实测未变），既无 timeout 也无 `wait_for`，且没有 `tcp_connection_timeout` 选项；addon 侧也拦不住它——黑洞实测 `flow.kill()` 与写 `flow.response` 都**不能让客户端少等一毫秒**（45s/50s 均拿到 0 字节）。唯一有效的执行点是取消这一跳的 task，mitmproxy 自己的 `CancelledError` 分支会落 `server_connect_error` 并回 502（实测：熔断后客户端连接仍可用、`max_conns` 信号量不泄漏）。判据、归因与「绝不猜」的匹配口径见 `ConnectionGovernance.stalled_before_send` 与 `_act_handshake_kills`。**这一项治的是「死等多久」，不是「为什么慢」**：握手丢包是链路层的事，本闸只是把不可归因的 180 s 冻结换成可重试的快速失败。计时从 `server_connect` 起算，脱敏排队与等连接槽位不计入；推理模型的慢首包完全豁免 |
| `MASKIT_CONNECT_KILL` | `1` | 握手预算的**执行开关**：`0` = 退回纯观测（照常统计与归因，只是不落刀） | 只影响上一行的熔断动作，不能把预算设成 0 来关闸以外的行为；`MASKIT_CONNECT_STALL_S=0` 时本开关自动失效。取消动作要求候选 task **恰好一个**（按 mitmproxy 自己的 task 名 + 客户端 peername 匹配），匹配到 0 个或多个时一律不动手，只在 metrics 的 `connect.kills` 记 `no_task` / `ambiguous` |
| `MASKIT_SSE_IDLE_S` | `120`（`0` = 关闸只观测） | 响应**首包之后**的连续静默预算（秒）：超预算就取消这条客户端连接，不再替客户端把一条已死的连接握到 mitmproxy 默认的 `tcp_timeout`（600 s） | 判据是**空闲间隔**而不是总时长（库里存在跑满 646 s 的合法长生成），首包之前的静默一律不管（推理模型几分钟不出首包是合法的）。建议值向 runtime metrics 的 `stream_idle.max_gap_s`（本机实测最大块间隔）要，不要拍 |
| `MASKIT_SSE_IDLE_KILL` | `1` | 静默流熔断的**执行开关**：`0` = 退回纯观测（照常统计，只是不断连接） | 只影响上一行的动作。动手前要求候选 task **恰好一个**（按 mitmproxy 自己的 task 名 + 客户端 peername 匹配），0 个或多个一律不动手，只在 metrics 的 `stream_idle.kills` 记 `no_task` / `ambiguous` |
| `MASKIT_WS_ENABLED` | `1` | Responses WebSocket 逐帧脱敏总开关。`0` 时在 `fail_closed=true` 下握手直接 403；只有在显式关闭 `fail_closed` 时才按透明直通处理 | 关闭它不会把 WS 变成“部分脱敏”：要么逐帧接管，要么明确拒绝/显式直通，不存在只处理握手不处理帧的中间态 |
| `MASKIT_WS_MAX_CONNECTIONS` | `64` | 同时接管的 Responses WS 连接上限；满了新握手返回 503 `ws_connection_limit` | 每连接独立会话与 turn 记账，不设上限会把内存与长连接 fd 交给上游决定 |
| `MASKIT_WS_MAX_TURNS` | `256` | 单条 WS 连接内保留的 turn 数上限，超出淘汰最旧 turn | 只淘汰历史记账，不影响当前 turn；用于防止超长连接内存无界增长 |
| `MASKIT_WS_IDLE_S` | `43200`（12 小时） | WS 连接的寿命/空闲双重硬上限（秒） | 长时间没有任何活动帧会回收；即使一直有帧，单条连接超过 12 小时也会回收，避免长连接把会话与 fd 永久钉住 |
| `MASKIT_WS_EXTRA_PATHS` | 空 | 额外放行进 WS 逐帧脱敏的**请求路径**（逗号分隔，精确匹配） | 默认只认 `/v1/responses` 与裸 `/responses`（原实现用 `endswith("/responses")`，`/foo/bar/responses` 之类同形路径会被误接管）。新增供应商把对话端点放在别的路径上时在这里显式加，不要放宽默认判定 |
| `MASKIT_WS_MAX_DROP_EVENTS` | `3` | 单条连接上「服务端坏帧」最多注入几条 error 事件 | 服务端发了非 JSON / 二进制帧时，网关**丢这一帧 + 注入一条 error**，但**不再把整条连接永久置为 blocked**（旧行为会让一条坏帧废掉整条连接）。注入条数有上限，避免坏帧刷爆事件库；实际丢弃帧数记在 RESTORE 事件的 `ws_dropped_frames` 里 |
| `MASKIT_POLL_MAX` | `512` | background / GET 轮询资源映射表的条数上限 | 只影响“资源 ID → 脱敏会话”的保留量，不影响请求本身是否被拦截 |
| `MASKIT_POLL_TTL_S` | `86400`（24 小时） | GET 轮询映射的存活时间（秒） | 超过后轮询响应按普通 GET 处理（不还原）；需要更长后台任务的用户可调大，代价是会话表更久不释放 |
| `MASKIT_POLL_BIND` | `strict` | GET 轮询还原的**来源绑定**：`strict` = 还原前校验「客户端 IP ‖ 上游凭据 ‖ User-Agent」的指纹与登记时一致，不一致就**不还原**并记 `poll_principal_mismatch`；`loose` = 退回旧行为（只按资源 ID 找会话，不校验来源） | 旧实现只按资源 ID 找会话：同一台机器上**共用同一个上游 key 的另一个应用**可以拿回别人会话的明文。`loose` 仅用于兼容旧客户端，代价是这条跨应用泄漏面重新打开 |
| `MASKIT_UPSTREAM_RETRY` | `2` | TCP 建连失败后的**内部重试次数上限**（含首次，`2` = 最多重试 1 次）。在 `TunnelLayer._handle_command` 层拦截 `OpenConnection`：首次 TCP 握手被 C3 熔断或网络层拒绝时，重置连接状态后立即重试一次，客户端**看不到 502**。TLS 失败不重试（证书错误不可重试） | `1` = 完全关闭重试（退回 C3 的快速 502 行为）；与 C3 叠加后有效失败率从 2.4% 降到约 0.06%（2.4% × 2.4%）。每次重试都会经历完整的 C3 预算（最坏 15s + 15s = 30s），但重试在同一个客户端连接内完成，不新建客户端 TCP |
| `MASKIT_NER_CONCURRENCY` | 按核数自适应（默认上限 4 路，用于计算预算额度） | NER 预算参考并发数；显式设置时同时覆盖在途信号量许可 | 过高会把 CPU 吃满，导致规则扫描与事件循环饥饿；默认每秒预算额度不受 `MASKIT_NER_SLOTS` 影响 |
| `MASKIT_NER_SLOTS` | 按核数自适应（默认上限 2 路） | NER **同时在推理**的信号量许可数（瞬时 CPU 峰值闸） | 默认 2 路将同时在跑的 ONNX 线程限制在 2×线程数，压掉多请求同时推理时的 CPU 瞬时尖峰；每秒预算额度仍按 `MASKIT_NER_CONCURRENCY` 计算，不因此降低吞吐配额 |
| `MASKIT_NER_IDLE_RELEASE_S` | `300`（5 分钟） | NER 模型空闲自动卸载秒数，`0` = 常驻不卸载 | 仅停止对话满 TTL 后才释放 `_SESSION/_TOKENIZER`（借用计数 >0 时绝不释放，含强制释放）；释放后下一次请求自动重载（实测约 0.3 秒），已缓存坐标结果继续命中。内存限额 ≤2.25G 的容器（cgroup 画像）会把**正数**生效值压到 120s（2G 档 240s），避免与 OCR 模型同时在 1G 容器里常驻；`0`（常驻不卸载）是显式选择，不被改写 |
| `MASKIT_NER_WARMUP` | 默认不预热（`ner_idle_release_s=0` 或 `ner_warmup_on_start=true` 时为 `1`） | 代理启动时是否后台预热 NER 模型（`1` 强制预热，`0` 强制懒加载） | 默认按需懒加载，避免主代理与订阅代理一启动就各常驻约 200MB 闲置模型；懒加载只在首次新文本请求多付约 0.3s，之后持续对话保持热常驻 |
| `MASKIT_NER_SHARED` | 开启（设 `0` 关闭） | 跨进程共享语义识别服务总开关：开启时由面板托管宿主唯一的 NER 推理服务，主代理与订阅代理共用一份模型 | 服务恒绑定 `127.0.0.1` 随机空闲端口，绝不暴露局域网；每次调用须携带面板生成的令牌 |
| `MASKIT_NER_RPC_URL` | 空（面板启动子进程时自动注入 `http://127.0.0.1:<端口>`） | 共享语义识别服务的回环 HTTP 地址 | 客户端强制校验只允许 `127.0.0.1` / `localhost` / `::1` 回环地址，非回环地址直接拒绝连接 |
| `MASKIT_NER_RPC_TOKEN` | 空（面板自动生成随机令牌并注入子进程环境变量） | 调用共享语义识别服务的认证令牌（请求头校验） | 令牌仅存在面板与本机子进程环境中，不落盘到事件库、不随请求外发上游 |
| `MASKIT_NER_RPC_FALLBACK_LOCAL` | `0`（关闭） | 共享语义推理服务暂不可达时是否回退到本进程本地加载模型推理（设 `1` 开启） | 默认关闭是为了防止子进程各自再加载一份模型造成内存翻倍；默认不可达时记 `rpc_unavailable` 跳过本次语义识别（确定性规则扫描不受影响） |
| `MASKIT_NER_MEM_ARENA` | `0`（默认关闭 ONNX Runtime 内存池 arena） | 是否启用 ONNX Runtime 默认内存 arena（设 `1` 开启） | 默认关闭可显著降低推理后的常驻内存占用；追求极限吞吐且不在意额外常驻内存时可设 `1` |
| `MASKIT_NER_BURST_MS` | `4×` 每秒速率（16 核机 48000） | NER 令牌桶的**突发额度**（容量，CPU 毫秒）。与回血速率（`MASKIT_NER_BUDGET`）分开 | 两者相等时容量只有「全速 1 秒」，而单条请求额度是 10 秒墙钟 × 4 线程 = 40000 CPU-ms，**一条长会话就能把桶打穿**（事件库 `budget_exhausted` 1.4%/15%/31% 的波动来源）。调大 = 更容忍突发、欠账恢复更慢；调小 = 更早限流 |
| `MASKIT_NER_BUDGET` | 按**实际可用核数**自适应（`有效核数 × 750`，下限 50） | NER 每秒可用的 **CPU 毫秒**预算（令牌桶）。按「推理墙钟 × 推理线程数」计费，不是按墙钟——旧口径按墙钟计时，同样的预算实测实际吃了近两倍 CPU | 预算用尽时**降级但不断链**：先在短窗口内等（见下一行），等不到就跳过并记 `global_throttled`（自检 S22 可见）。单条估价仍会**夹到桶容量**（否则长文本永远进不了识别），但结算会**追缴**实际超支（允许余额为负）——所以这是真的 CPU 上限，不是纸面上的数字 |
| `MASKIT_NER_CACHE_MAX` / `MASKIT_NER_CACHE_CHARS` | `32768` 条 / `20000000` 字 | 语义识别结果缓存的条数与字数上限（防长会话每轮把上一轮结果整批挤出） | 值只存 `(start, end, type)`、**不保留原文**，所以内存成本远低于字数；字数是「缓存覆盖了多少原文长度」的记账口径 |
| `MASKIT_NER_SPINNING` | `0`（关） | 是否允许 `onnxruntime` 的 intra-op 线程池在推理结束后继续忙等 | 默认关：实测推理结束后线程池还会忙等约 1 秒，白烧约 1.2 个核秒（请求之间有间隔时每轮都烧一次）。设为 `1` 恢复上游默认行为 |
| `MASKIT_NER_BACKFILL` / `MASKIT_NER_BACKFILL_ITEMS` / `MASKIT_NER_BACKFILL_CHARS` | `auto`（仅 `MASKIT_NER_SLOTS` ≥ 2 时开）/ `128` / `4000000`（低内存档 `1000000`） | 空闲时补算「被单请求预算截断」的文本并写入识别缓存（`0` 关、`1` 强制开） | 纯本地推理、零出站；只在没有前台推理、令牌桶余额过半、并发槽位空闲时动手，前台一开工就在下一个窗口边界收手；1~4 核机器默认恒关（后台占住唯一槽位会让前台 `sem_timeout` 降级） |
| `MASKIT_LEAF_CACHE_MAX` / `MASKIT_LEAF_CACHE_CHARS` / `MASKIT_LEAF_CACHE_MAX_LEAF` | `8192` 条 / `8000000` 字 / `262144` 字 | 叶子结果缓存的条数、总量与**单条**上限（长会话每轮重发整段历史时，未变化的正文不重复扫描） | 键是文本的进程密钥摘要，值是脱敏后的文本 + 占位符清单 + 每条占位符指向的**原文摘要**（不含原文）；命中前逐条核对，对不上就当未命中重跑。三个上限各有下限保护（256 条 / 1e6 字 / 4096 字），**要彻底关掉用下一个变量，不必调这三个** |
| `MASKIT_LEAF_CACHE` | `1` | 叶子结果缓存**总开关**，`0` = 一条也不缓存（全部当未命中→走完整扫描） | 缓存只是加速手段：怀疑它算错时当场停掉即可，不必回滚版本。与「抽样自检发现不一致→自动整位关闭」用的是同一个闸，区别只在于这个能**主动、立即**停 |
| `MASKIT_LEAF_CACHE_VERIFY` | `256` | 抽样自检周期：每 N 次调用中有一次**故意不走缓存**、完整重算并与缓存比对 | 命中路径不会重算，抽中是唯一能发现「缓存给了错文本」的网；一旦发现不一致就**整体关闭**该缓存（不降级、不冒风险） |
| `MASKIT_NORMALIZE_SCAN` | `1` | 输入归一化扫描总开关：把文本做 NFKC + 剥离零宽字符得到**只用于发现**的视图，规则在视图上跑，命中区间反投回原文坐标后**在原文上替换**。`0` = 回到「只在原文上扫」 | 治的是「视觉等价写法」绕过：零宽插入（`138\u200b0013…`）、全角数字/符号（`１３８…`、`alice＠example.com`）。**归一化不用于改写**：发往上游的字节除占位符那几段外逐字节等于用户输入（含全角与零宽），所以还原是逐字节精确的。纯 ASCII 走快路径（不产生新字符串） |
| `MASKIT_EGRESS_VERIFY` | `1` | 出口前复检总开关：脱敏后的字节**回头再扫一遍**，仍能匹配到本次登记的原文就**记录**（默认）/ 阻断（显式开启时）。`0` = 关掉这道网 | 它抓的是「规则漏了 / 路径豁免错了 / 覆盖项算错了」这类**已知会发生**的缺陷（不是假想风险）。超预算（needle 数或 body 大小）时**跳过并留痕**（事件带 `egress_skipped` / `egress_skip_reason`） |
| `MASKIT_EGRESS_BLOCK` | `0`（**不阻断**） | 复检命中时是否**阻断**请求。默认 `0` = 只记 `reason=egress_verify` 事件（`decision=flagged`）+ 取证，请求照常上行；`1` = 返回 503 `shield_egress_unmasked`（旧行为） | **用户第一准则（2026-10-26 定案）**：Maskit 是本地透明代理，阻断请求等于让用户的微信机器人 / 编辑器助手 / CI 整条不可用，而用户往往几小时后才发现。漏一个值可事后补救（日志、取证、改规则），断链不可。复检的角色是「告警 + 取证」，不是「闸门」。`FAIL_CLOSED` 管的是「脱敏管线抛异常」，与复检命中是两回事 |
| `MASKIT_EGRESS_MAX_NEEDLES` | `200` | 复检时允许的 needle（本次请求登记过的原文）条数上限 | 实测成本：200 个 × 4MB ≈ 46ms，而脱敏本身 166 ms/MB，即 <5% 开销。调高会线性增加复检耗时；调低则更多请求走「跳过并留痕」 |
| `MASKIT_EGRESS_MAX_BYTES` | `4194304`（4 MiB） | 复检允许的脱敏后 body 字节上限 | 与单条上限（默认 32 MiB）**故意不同**：复检是额外开销，预算要更小。超过就跳过（留痕），不阻断 |
| `MASKIT_EGRESS_DEDUP_WINDOW_S` | `600`（10 分钟） | `reason=egress_verify` 且 `decision=flagged` 事件的降频窗口（秒）：同一 (上游 host, 值指纹) 在窗口内只记**一条**，被抑制的条数累加到下一条的 `suppressed` 字段。`0` = 关闭降频（逐条记录） | **不改判定，只抑制重复行**。真机（2026-12-09）：930 条 flagged 只有 10 个不同值指纹，同一批账号/手机号在长会话里每轮重发，每隔十几秒报一次完全相同的内容，告警页被刷满后用户不再看任何告警。`decision=blocked`（显式开启 `MASKIT_EGRESS_BLOCK=1`）**不降频**——真拦了请求每一次都必须留行 |
| `MASKIT_SCAN_WARN_DEDUP_WINDOW_S` | `600`（10 分钟） | `SCAN_WARN`（响应侧发现模型自己生成的 PII）事件的降频窗口（秒），语义与上一条相同，但**独立一张表** | **不改判定，只抑制重复行**。真机（2026-12-09）：切 astrlink 后端后当天 `SCAN_WARN` 里 SECRET 从 3 条涨到 216 条，511 次命中全是同一个 6 位形态（模型在讨论脱敏代码，回复里反复写 `token=xxx` / `password=xxx` 示例）。与复检分开一张表：一边是引擎自身缺陷面，一边是上游模型行为，合表会让抑制偷到另一边、排障无法归因 |
| `MASKIT_SKILL_BUNDLE` | 无 | 覆盖占位符 Skill 包的目录（非标部署 / 自建包） | 只影响 `GET /api/skill/bundle` 从哪个目录取包，打包与校验仍走同一条路径；指向的目录必须符合包契约，否则端点显式 500 |
| `MASKIT_WEB_DIST` | 无 | 覆盖 Web 控制台静态资源目录（打包内置 `web_dist` / 源码 `frontend/dist` 之外的第三种可能） | 只影响前端托管路径；指向的目录不存在时会回退到内置路径 |
| `MASKIT_NER_PREFETCH_LEAVES` / `MASKIT_NER_PREFETCH_MAX_CHARS` | `512` / `32768` | 「最新消息优先」预取处理的叶子条数与单条上限 | 预取只写语义识别结果缓存，不改任何映射、不产生副作用；超深嵌套与超大叶子不预取（后者交给正常遍历按同一套降级路径处理） |
| `MASKIT_NER_PREFETCH_SHARE` | `0.5` | 单请求预算里分给「最新消息优先」预取的比例（`0` = 关闭预取，回旧行为） | 预取只填语义识别结果缓存、不改任何映射；不给它留余量会让**最老**的历史永远拿不到识别。超出单条预取上限（`MASKIT_NER_PREFETCH_MAX_CHARS`，默认 32768 字）的叶子不预取 |
| `MASKIT_MASK_WORKERS` / `MASKIT_AUX_WORKERS` | 按**实际可用核数**自适应（≤2 核恒为 1） | 脱敏池 / 辅助池的线程数 | 「弱机」按 cgroup 配额 ∩ 亲和性判，不是按宿主核数：16 核宿主上 `--cpus=2` 的容器旧版会拿到 4+4 个线程挤在 2 个核上（与 ONNX 线程数超配同一类问题）。上限 16 / 4 |
| `MASKIT_NER_WAIT_MS` | `2000` | 预算不足时等待的上限（毫秒，`0` = 立即跳过不等待） | 有界等待：等到就照常推理（记 `budget_waited`），等不到仍降级。等待会占住脱敏 worker，别设太大 |
| `MASKIT_NER_REQ_BUDGET_S` | `10` | **单个请求**的语义识别总预算上限（秒，1~120） | 引擎侧硬覆盖面板里的同项配置。这是「脱敏能有多慢」的上限：客户端解包超时通常 180 秒、上游首包实测可达 100 秒，调到 60 就会把大请求推过超时线（失败形态是客户端 `connection closed`，不是本机 503）。超预算时语义识别降级、确定性规则照常，事件里记 `budget_exhausted` |
| `MASKIT_NER_THREADS` | 按核数自适应 | `onnxruntime` 的 intra-op 线程数 | 弱机（1~2 核）应设为 1，否则 NER 会与规则扫描抢核 |
| `MASKIT_NER_BATCH` | `1`（逐窗） | 语义识别的批推理窗口数（1~8），**仅供评测** | 默认关闭：内置模型是动态量化 ONNX，batch 形状一变激活量化区间就变，同一段文本 batch=1/4 的实体集合不同（实测 1200 字 179 vs 160），而耗时几乎不变（403ms vs 458ms）——既不提速又会改变判定。批路径保留给非量化后端；批失败会自动逐窗重跑并计 `ner_batch_fallback`，**不会**因为批量优化变成漏扫 |
| `MASKIT_OCR_THREADS` | `clamp(核数 // 4, 2, 4)` | 图片 OCR 每个推理会话的 intra-op 线程数（1~8） | 上游 `rapidocr_onnxruntime` 从不应用这个参数，默认按物理核数开线程；16 线程机上实测 rec 53.2 ms/行、4 线程 8.7 ms/行（小 batch 被线程同步开销吃掉）。**调大不会更快**：8 线程只在 det 上略好、rec 反而更慢 |
| `MASKIT_OCR_CONCURRENCY` | `2` | 图片 OCR 的全局并发路数（1~4） | 每路本身还会开 `MASKIT_OCR_THREADS` 个线程，路数 × 线程数就是它从代理/面板那里拿走的 CPU。旧值 4 的前提（"每次推理只占 1 核"）不成立，4 路在 16 核机上会互相踩，并把脱敏 worker 全占住（现象：一发图片整机卡住） |
| `MASKIT_OCR_TILE_WORKERS` | `1`（关闭） | 长图切片之间的并行度（1~4），**仅供换机复测** | 实测为负结果：16 线程机上 9600px 长图串行（含 rec 分块）6.6s，片间并行 8.3s。原因是多个 Run 共用同一批 ORT 线程池，并行只增加争抢 |
| `MASKIT_AUDIT_SCAN_MAX` | `131072`（128KB） | 单次审计的扫描窗口字节数 | 调大=线性增加每次审计的 CPU/事件循环占用；调小=更早截断，检出面缩小 |
| `MASKIT_AUDIT_PARSE_MAX` | `2097152`（2MB） | 审计结构化解析的体积上限 | 超过则跳过解析并在事件里留痕（`parse_skipped`） |
| `MASKIT_AUDIT_TIME_BUDGET_MS` | `250` | 单次审计的时间预算（毫秒） | 超预算即停止后续信号并标记 `truncated` |
| `MASKIT_PASSTHROUGH_CONCURRENCY` | `128`（下限 8） | 透传（代理停止时的兜底直连）并发槽位数 | 调小可限制兜底路径的资源占用 |
| `MASKIT_PASSTHROUGH_SLOT_WAIT` | `5` | 兜底路径取槽位的等待秒数（超时回 503，来源 `fallback`） | 过小会在慢上游上误拒，过大会拖长兜底请求占用 |
| `LLM_SHIELD_DATA_DIR` | 平台约定 | 覆盖数据目录（配置、事件库、日志、`proxy_token`） | 指向共享目录会削弱文件权限隔离 |
| `LLM_SHIELD_PANEL_PORT` | `5801` | 覆盖面板端口 | 壳层与前端据此探活，改了要一并放通防火墙 |
| `LLM_SHIELD_UPSTREAM` | 空 | 覆盖检测到的本地上游代理 | — |

> **前缀说明**：`LLM_SHIELD_*` 是更名前（LLM Shield → Data Maskit）的遗留前缀，
> 仍在生效且会被继续支持（改数据目录/端口的口径已固化在文档与部署脚本里）。
> **新增变量一律使用 `MASKIT_*`**，不要新增 `LLM_SHIELD_*`。
> 面板端口的两个名字 `LLM_SHIELD_PANEL_PORT`（引擎侧）与 `SHIELD_ENGINE_PORT`
> （壳层早期用法）现在都能被壳识别，优先前者。

### CLI 代理接入通道（Beta，独立端口 5803）

1. **单入口、进程隔离**：右上角总开关控制旧代理和已启用客户端；配置启用功能不会自行启动总开关。通道采用独立子进程与探活、恢复、错误状态。端口冲突不杀占用者，通道出口失败不重启旧代理；旧显式端口、反代出口和 LAN 监听保持原样。首批支持 Antigravity（agy）、Claude Code（claude）、Codex（codex）三个客户端配置档，默认全部关闭；旧配置仅在顶层开启且缺省旧配置档时迁移为继续启用 agy。
2. **仅本机作用域**：默认仅绑定 `127.0.0.1:5803`，不跟随 `lan_access`。仅通道子进程使用当前已启用配置档的 SNI 白名单，非白名单 HTTPS 目标仍为原始隧道；旧代理不合并该白名单。不开系统代理、不写系统级 PATH、不写系统环境与第三方全局配置（不修改 `~/.claude/settings.json`、`~/.codex/config.toml`）、不向系统证书库安装 CA；合并证书与 CLI 封装需用户确认，封装支持备份和恢复。非 Windows 默认托管目录为 `~/.maskit/bin`，与官方 `~/.local/bin/claude` 隔离。
3. **覆盖边界**：
   - **Antigravity（agy）**：`daily-cloudcode-pa.googleapis.com` 的 CCPA 推理路径与既有控制面白名单。
   - **Claude Code（claude）**：`api.anthropic.com` 的 `/v1/messages`（含 `count_tokens` 与 `?beta=true`）为推理路径；仅放通最小控制面子前缀（`/api/oauth/`、`/api/event_logging/`、`/api/claude_code/policy_limits` 等），不放通整棵 `/api/`；白名单宿主上的未知写请求走 fail-closed 管线。
   - **Codex（codex）**：默认仅接管 `chatgpt.com`（不默认接管 `api.openai.com`），`/backend-api/codex/responses` 与 `/v1/responses` 为推理路径，`/backend-api/codex/responses` 支持 HTTP/1.1 WebSocket 逐帧脱敏与还原；`/backend-api/wham/` 等控制面放通；未知 POST 走 fail-closed。
4. **控制面与推理**：注册表列出的配额/控制面请求原样透传并记 BYPASS；推理与白名单宿主上的未知写请求经过 fail-closed 管线。WebSocket 握手（GET）先于控制面/只读早退进入协议裁决，未声明路径与 RFC 8441 extended CONNECT 均返回 403，不形成明文隧道。签名/密文块仅在已识别的协议位置豁免，不能依据任意业务字段名称豁免。
5. **Coding Agent 子进程环境变量边界**：局部封装与作用域片段对 `NO_PROXY` / `no_proxy` 采用**保留追加**（保留企业内网清单并追加回环地址）而非覆盖；claude/codex 默认不注入 `ALL_PROXY`（仅注入 HTTP/HTTPS 代理变量与证书）。`SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` 会指向合并根证书束，可能影响企业内网自签 CA 校验，如处于该类网络请合并自签根证书后再使用；Codex 额外保留 `CODEX_CA_CERTIFICATE`。Claude 后台会话（`claude agents` / `--bg`）不继承封装会话环境，需手动把高级设置中的作用域环境变量片段贴入其 env 配置。
6. **Codex API Key 场景**：API Key 直连 `api.openai.com` 推荐优先使用「客户端管理」中的反向代理通道（零 TLS 解密、无账号封禁风险；端口以客户端管理配置为准，不写死）；确需经本通道时须由用户手动将 `api.openai.com` 加入 Codex 的 SNI 白名单。
7. **CLI 自更新与封装漂移检测**：CLI 自动更新可能覆盖托管封装或迁移原生目标；状态接口通过 `wrapper_tampered`（已登记但封装标记丢失/失效）与 `target_missing`（登记的原生目标不存在）提示，页面提供重新启用/修复入口（需重走风险确认）。Windows 原生 CLI 位于系统级 PATH 时提示使用完整封装路径或高级设置中的 PowerShell 函数片段，不自动写入系统级 PATH。Windows 托管封装同时写入 `.cmd` 与 `.ps1`：PowerShell 解析同目录脚本时优先命中 `.ps1`，避免 PowerShell 向 `.cmd` 传参时剥损提示词内嵌双引号；旧版仅含 `.cmd`/POSIX 的托管封装仍识别为已安装，重新安装会补齐并登记 `.ps1`。
8. **5803 HTTP/2 与 WebSocket 边界**：存在启用 WebSocket 推理路径的配置档（如 Codex）时，仅对 5803 sidecar 强制 `http2=false`（不改主代理和用户全局配置），避免客户端协商 RFC 8441 extended CONNECT 而命中 403 `ws_http2_unsupported`；如果仍然收到 HTTP/2 WebSocket 连接，保持显式拒绝而不是放行明文。
9. **暂停与退出**：暂停通道时独立回环监听只返回 503，绝不连接上游；已有连接在停用后的请求也被阻断。退出应用完全回收该子进程与监听。旧通道的明文直连暂停策略保持不变，不承诺退出后继续转发。
10. **Docker / 远程边界**：远程模式不启动通道监听，一键启用返回不支持，禁止写宿主机 CLI 封装。容器回环地址和证书路径不能当宿主机接入参数；单纯映射端口不能修复该问题。仍支持现有反代与扩展，不开放无认证的 CONNECT 端口。
11. **升级边界**：实验阶段旧共享 5802 封装不自动改写用户文件。旧试用者应先恢复封装，再启用独立通道；不得沿用旧封装并假设新通道保护已生效。
12. **透明捕获边界**：本机透明捕获默认仅排除捕获进程自身，新通道子进程的外连可能被重复捕获。Beta 在 `capture_mode=local`（或旧本机透明进程仍运行）时禁止通道启用，保持旧代理的系统网络选择器不变；支持反代或显式模式下的独立接入。

#### 账号风险与责任边界（CLI 代理接入）

- 对白名单上游域名做 TLS 解密与脱敏/还原本质上是中间人代理；这可能违反上游服务条款或触发账号风控，存在被限流、封禁账号的风险。
- 每次启用任一客户端（含首次与后续重新启用）前端均强制弹出「启用前请确认风险」模态框，必须勾选确认后才能提交，**不提供「不再提示」**；关闭/取消不发出请求。
- 后端在 `/api/subscription/toggle`、`/api/config`、`/api/config/patch`、`/api/subscription/wrapper`（`install`）与 `/api/config/restore` 五个入口统一校验/剥离启用态：请求须携带与 `SUBSCRIPTION_RISK_ACK_VERSION` 一致的严格整数 `risk_ack_version`（排除 Python `bool`），否则返回 400 `risk_ack_required`；写入配置时记录 `risk_acks[profile_id] = {version, at}`。配置回滚到含启用态的旧备份时，只保留其余字段与 `risk_acks`，强制将总开关与全部 profile 置为停用并给出 warnings，需要用户在页面重新确认风险后启用。
- **这不是密码学门禁**：上述确认是产品流程约束，能阻止页面误触与绕过接口直接启用；用户手动编辑本机 `config.json` 属用户自主行为，不在防护承诺内（本机同用户进程本来就在既有信任边界之外）。
- Maskit 不承诺账号安全，不对封号、限流、扣费或数据损失等后果承担责任；是否启用由用户自行决定并自担全部风险。用户可随时点击「卸载并停用」还原本机封装并关闭通道。

### Beta 更新出站与隔离

`update_include_beta` 默认关闭。只有用户主动启用时才请求 GitHub 应用 Release 列表，排除草稿与没有应用更新清单的 OCR 资源；Stable/Beta 与自定义源使用不同缓存标识。Beta 使用 `beta.json`，不生成或覆盖正式 `latest.json`，也不覆盖 Docker `latest`。安装仍需用户点击并验证原有更新签名；检查与安装锁定同一版本。关闭 Beta 不自动降级。更新请求仅包含版本元数据，不上传正文、日志或隐私映射。

### 信任边界（明确不防什么）

- **不防本机恶意程序**：任何以当前用户权限运行的进程都可以读事件库/配置。数据目录 ACL 只挡其他用户，不挡同用户进程。
- **不防上游 relay 关联分析**：占位符跨请求复用（同一实体每轮对话用同一占位符），上游虽看不到明文，但能推断"同一个实体反复出现"。对高保密场景，请自行评估。
- **不防侧信道**：脱敏发生在请求上行前，但请求**时序/长度/频率**对上游可见。
- **不防模型复述**：模型可能在回复中复述占位符语义（如"你刚才提到的联系人"）。还原只处理占位符本身。
- **不回溯改写已经发出的历史（有界）**：字节固化会让一段文本沿用首次发出时的形态；学到新值后**下一轮**会补打，但**学到它的那一轮**里、发现点之前已处理完的叶子不补。详见下面「已发送字节固化与结果缓存」一节。
- **命令拦截（危险命令）只在响应阶段、只挡明文形态**：它拦的是「命令送到客户端（Agent 可能去执行）」，既不撤回已经发出的请求，也不代表上游没生成过。绕过形态包括写成 `a=rm; $a`、放进脚本再执行；改写/阻断只作用于「工具参数」通道内的明文，而 `Write`/`Edit` 的**文件内容也在该通道**（往 `.sql` 里写 `DROP TABLE` 会命中，属已知误伤面，白名单可豁免）；浏览器扩展链路不经过它。切到「阻断」时仅静默已勾选的通道，非流式响应会被换成 503，客户端 SDK 可能按上游故障重试同一条命令。

### 协议不可改写状态（签名/密文）

上游为了让多轮 / 多步对话复用模型内部推理，会下发**不可改写状态**：签名（覆盖某段正文）或密文（自包含句柄）。客户端原样回放才被承认，改写正文、签名或密文任一侧都会让状态失效——轻则降级，重则整轮 400 且用户无法自救（Anthropic 检索结果的密文被改写会直接返回 `Invalid encrypted_content in search_result block`）。

判据一律是「协议位置 + 角色 + 真实数组」，**不是字段名集合**：`engine/protocol_contracts.py` 是唯一判据来源，每条载体都带官方文档来源。本版覆盖的载体：

- Anthropic `messages[].content[]` 里带 `signature` / `data` 的 `thinking` / `redacted_thinking`（assistant 轮）——**整块**不脱敏：签名覆盖正文，只保护签名等于保证上游 400。
- Anthropic 服务端检索结果 `web_search_tool_result.content[].encrypted_content`（`web_search_result` 记录）——只锁该密文字段，标题与正文照常扫描。
- OpenAI Responses `input[]` 里 `type = "reasoning"` 项的 `encrypted_content`——必须是真实数组元素（同名的 `input` 对象不豁免），只锁该密文字段。
- Gemini `contents[].parts[]`（model 轮）上的 `thoughtSignature` / `thought_signature`——只锁签名本身，`functionCall.args` 里的业务参数与同名键照常扫描。
- Gemini 经 OpenAI 兼容端点（如 `/v1beta/openai/chat/completions`）返回的 `messages[].tool_calls[].extra_content.google.thought_signature` / `thoughtSignature`（或消息级 `extra_content.google.*`，仅 `assistant`/`model` 角色）——`slot` 作用域只锁该签名字段，同对象兄弟字段、`function.arguments` 业务 JSON 内的同名结构及 user 角色伪造结构一律照常扫描；签名原样上行不扫描，按漏检豁免计入 `signed_blocks_skipped`（依据：https://ai.google.dev/gemini-api/docs/thought-signatures）。
- LiteLLM `messages[].thinking_blocks[]` 与 OpenRouter `message.reasoning_details[]`（`reasoning.text` 带 `signature`、`reasoning.encrypted` 带 `data`，assistant 轮）——整块不脱敏；`reasoning.summary` 等无签名内容照常扫描。
- **明确不豁免的位置**（对抗夹具锁死，见 `tests/test_protocol_contracts.py`）：user 轮的同名块、`tool_result` 内嵌块、`tool_use.input` / `functionCall.args` 里的同名键、字符串里内嵌的 JSON、未知协议容器。它们照常扫描——"字段名像"从来不是放行理由。
- **这是漏检面，如实上报**：命中豁免时计数进 MASK 事件的 `signed_blocks_skipped`（本版起覆盖全部载体），不静默跳过；事件页显示的该数字就是「按协议契约故意未扫」的块数，被豁免块内部不做任何扫描。
- **响应侧共口径**：还原的"不还原块类型"集合由同一张契约表导出；整包 / 压缩回退还原、SSE 增量兜底、NDJSON 非槽位字段都走同一个 `_restore_tree` 判定，因此思考轨迹与签名型推理在客户端显示为占位符形态，而无签名约束的推理通道（OpenAI `reasoning_content`、`reasoning.summary`）照常还原。
- **不声明的保证**：协议识别是**结构性**的（键名 + 父键 + 角色 + 真实数组），没有叠加 HTTP 路径与配置协议做联合识别；未知结构一律退回原来的保守扫描，不因"不认识"而放宽。

### 请求方式覆盖边界（当前版本起）

这张表是「哪些请求方式真的逐字节过脱敏/还原管线」的诚实清单；不在表内的形态不得按"应该兼容"理解。

| 请求方式 | 覆盖 | 说明 |
|---|---|---|
| OpenAI Chat Completions / Responses HTTP JSON | ✅ | `POST /v1/chat/completions`、`/v1/completions`、`/v1/responses`；请求树全字符串扫描，响应整包还原。 |
| OpenAI Responses WebSocket | ✅ | `wss://api.openai.com/v1/responses`；客户端 `response.create` / `response.steer` / `response.cancel` 逐帧脱敏，服务端事件逐帧还原。非法二进制帧、非 JSON 帧、未实现协议一律丢弃并注入结构化 error，连接进入 blocked；不把原文放行。 |
| OpenAI background / GET 轮询 | ✅（文本） | `background:true` 的创建响应登记 response id；`GET /v1/responses/{id}`、`/v1/batches`、`/v1/files`、`/v1/threads`、`/v1/vector_stores` 等资源路径命中同一会话后还原 JSON。登记了轮询资源 ID 的会话受 24 小时硬上限与 512 条映射上限约束；未登记资源 ID 的普通同步响应仍按 `session_ttl` 回收。 |
| Anthropic Messages HTTP/SSE | ✅ | `/v1/messages`、`/v1/messages/count_tokens`；`text` / `input_json_delta` 等增量槽位与整包路径共用既有管线；`thinking_delta` 与 `signature` 覆盖的思考块按协议契约整块只读，不建还原槽位。 |
| Gemini 公开 API HTTP/SSE | ✅ | `/v1beta/models/{model}:generateContent`、`:streamGenerateContent`（含 `?alt=sse`）、`/v1/models`；另覆盖 `/v1beta/openai/` 的 OpenAI 兼容入口（按 OpenAI Chat Completions 形状处理）。`candidates[].content.parts[].text` 跨 chunk 还原，`thoughtSignature` 按协议契约只读。 |
| OpenAI Assistants HTTP/SSE | ✅（文本） | `/v1/threads`、`/v1/assistants` 及其子资源；`thread.message.delta`（JSON 里的 `object` 字段，不依赖 SSE 的 `event:` 行）按 `asst.{index}.text` 通道缓冲还原，`thread.message.completed` 收尾。文件上传/下载内容仍不在文本管线内。 |
| OpenAI 兼容的国内厂商 | ✅（需路由） | Qwen/DashScope 兼容模式、Kimi、GLM、Ark/豆包、混元、千帆 v2、硅基流动等只要 base URL + path 被配置为上游，就与 OpenAI 走同一条 JSON/SSE 管线；面板「供应商模板」可一键填入官方地址。默认只预置 OpenAI / DeepSeek / Anthropic / Gemini 四个上游，未配置的 host 不会被自动拦截。 |
| DashScope / 讯飞星火 / 文心 ERNIE 原生 SSE | ✅（文本） | 已补 `output.choices`、`payload.choices`、`result` 槽位与终点判据；未做真实厂商账号联调，属于"按公开协议实现、按单测锁定"的覆盖。 |
| OpenAI Realtime / Gemini Live（WSS 音频） | ❌ | 不是 Responses 文本事件；`/v1/realtime`、Gemini Live 的音频/控制帧会被 fail-closed 拒绝（默认 403），不会以"支持 WS"名义放行明文。 |
| Bedrock eventstream / SigV4 | ❌ | 二进制 eventstream 与 AWS 签名不在当前管线内；需要单独实现帧解析与签名保持。 |
| Anthropic Batch 结果 JSONL / 下载文件内容 | ❌ | Batch 结果、Files 下载、音频/视频/PDF/Office 内联二进制不做内容还原；文本 JSON 响应仍会还原。 |
| 多模态内联二进制（图片/音频/PDF/Office base64） | ❌ | 代理链路不解析这些载体的内部内容；需要文件脱敏工作台或扩展上传路径，不能把"请求整体过了代理"当成"文件内容已脱敏"。 |
| HTTP/2 extended CONNECT 形态的 WebSocket | ❌（显式拒绝） | 只覆盖普通 HTTP/1.1 `Upgrade: websocket`；RFC 8441 的 `:protocol=websocket` 在 `fail_closed=true` 下返回 403 `ws_http2_unsupported`，不会把帧当普通请求放行；只有显式关闭 `fail_closed` 才直通。 |
| 超过 32 MiB 的 WebSocket 单帧 | ❌（阻断） | 与 HTTP body 上限同一口径：`ws_frame_too_large`，丢帧 + 注入 error；不会"只扫前 N 字节"后放行。 |

WebSocket 的失败闭合语义（默认 `fail_closed=true`）：不支持路径 → 握手 403；帧脱敏/还原异常 → `drop + inject error` 并 blocked；单连接上限 64、单连接寿命/空闲硬上限 12 小时；这些限制只影响可用性，不会把未脱敏帧送出去。显式关闭 `fail_closed` 时，未配置路径/未实现协议才允许退回透明直通（此时不再声称脱敏）。

Codex 的覆盖口径：使用 API Key、把 `OPENAI_BASE_URL` 指到本机反向代理端口的 Codex，走 `/v1/responses`（HTTP 或 WS）已覆盖；ChatGPT 订阅登录使用的 `chatgpt.com/backend-api/codex` 不属于默认反向上游，推荐通过「CLI 代理接入」的 Codex 配置档启用（默认仅接管 `chatgpt.com`），或自行在反代上游中新增 host/path（其 OAuth 流程不在反代链路内）。

**不引入「永久不可发送」路径，也不做来源登记（§A3，2026-10-03）**：

- **永不阻断**：协议不可改写位置（上表全部载体）命中时一律 `skip + 报告`，**从不阻断**。原因是这类字段用户无法编辑（Anthropic 的思考正文不可改），阻断它等于把该会话变成"永久不可发送"——每次重试再阻断一次，用户无法自救。该约束由三层钉住：`signed_blocks_skipped` 的原因码类别是 `exempt`、`inspection.BLOCKING_CATEGORIES` 只含 `degraded`（即只允许「检测没跑完」类降级阻断），以及豁免计数**不进入**严格模式判据的唯一输入 `ner_skips`。契约表新增载体时若忘了同步，`tests/test_protocol_state.py::NoPermanentBlockTests` 会红。
- **没有来源登记，也没有"已授权"记忆**：不做"记住这个来源上次授权过、这次不用再问"的记录。登记的收益是「避免重复打断用户」，而默认动作是 skip（不打断），因此登记在当前定案下**没有对象**；只报告"该本地入口/上游级来源观察到请求"。
- **不宣称严格会话隔离**：本产品不建立可靠会话标识，因此**不得**把上述任何计数或事件当成密码学意义的会话验证，也不得信任客户端自报的 ID。这些计数只能等价于"该入口/来源见过这类请求"。
- **前提已实测（R1，2026-10-03）**："登记是内存态、重启即失效"不构成降级理由——本机实测引擎连续运行 **18 小时 26 分**无重启，且代码层穷举后引擎进程只有两条退出路径（收到 SIGINT/SIGTERM，即壳层关停/重启；以及 `atexit` 收尾），配置保存与代理启停都是**进程内**操作（前者靠 mtime 热重载），不会重启进程。降级理由因此是上一条（登记没有对象），**不是**"重启频繁"。

### 出口前复检（2026-10-25 新增）

脱敏完成后、字节上行前，引擎会**回头再扫一遍**脱敏后的正文：仍能匹配到本次请求登记过的原文就**记录**（`reason=egress_verify`、`block_source=egress`、`decision=flagged` + `leaked` 残留明细），**请求照常上行**。

它抓的是「规则漏了 / 路径豁免错了 / 覆盖项算错了」这类**已知会发生**的缺陷，不是假想风险——本版 A-1/A-2 修掉的三条漏检路径（`.env` 形态的 SECRET 全漏、工具定义区被误豁免、未知 body 形态在 explicit/local 模式直通），任何一条若再出现，这一层都能兜住。

- **默认不阻断（用户第一准则，2026-10-26 定案）**：Maskit 是本地透明代理，阻断请求等于让用户的微信机器人 / 编辑器助手 / CI **整条不可用**，而用户往往几小时后才发现（上层应用只会报「上游 503」）。漏一个值可事后补救（日志、取证、改规则），断链不可。所以复检的角色是「**告警 + 取证**」，不是「闸门」。
  - 需要旧行为（命中就拦）的用户显式设 `MASKIT_EGRESS_BLOCK=1`，那时才返回 **503 `shield_egress_unmasked`**。
  - 与 fail-closed 主闸的分工：主闸管「脱敏管线**抛异常**、不知道遮没遮」（放行等于必然明文出网，阻断是对的）；复检管「脱敏看起来成功、某处有残留」（大概率是规则主动放过，不该断链）。
- **事件类型不区分阻断与否**：命中记录与真阻断都写 `type=BLOCK`（兼容既有过滤与导出），靠 `decision=flagged`（只记录、请求照常上行）/ `decision=blocked`（真的没上行）区分。统计「被阻断的请求数」必须按 `decision` 过滤；直接按 `type=BLOCK` 计数会把已放行的记录算成阻断（2026-10-29 排查时踩过，当时把 2598 条 `flagged` 误读成阻断）。
- **超预算不阻断**：needle 数 > `MASKIT_EGRESS_MAX_NEEDLES`（默认 200）或正文 > `MASKIT_EGRESS_MAX_BYTES`（默认 4 MiB）时**跳过并留痕**（事件带 `egress_skipped` / `egress_skip_reason`）。方向是保守的：大 body 恒定 503 会把可用性问题变成不可用。
- **残留明细进事件**：命中时 `leaked` 字段给出 label / 长度 / 掩码预览 / 条数，用户不必回放整包就能定位是哪个值、哪条规则。该字段刻意不进导出（`tests/test_attribution.py` 的 `NOT_EXPORTED`）。
- **凭据原文不进 needle 集**：它们会被写进正则对象，而 `re.compile` 的 pattern 会进异常信息与日志——等于把凭据原文放到诊断面。
- **剥占位符再扫，且不拼接**：占位符是「已脱敏」形态，不剥会把「值恰好是标签的一部分」误判成泄漏；但**不能删掉**——删掉会让占位符两侧的文字拼回原文（正文里出现「部分被遮」示例时必然发生），那是假阳性。实现上把占位符换成不可拼接的分隔符（NUL）。
- **与扫描规则同口径复判（2026-10-26 修）**：同一个值在别处出现时，形态可能本来就是规则**主动拒绝**的（落在更长数字串里、被字母包住、邮箱结尾多一个点、落在 URL 里…）。旧实现做裸精确子串比对，把这些正常输出判成泄漏 → 真机 12 条 503。现在 needle 的每个出现位置都用**它自己 label 对应的规则**复判（含边界断言与 `_xxx_ok` 值校验），规则在该位置会遮才算泄漏。
- **归一化扫描与主扫描同口径（2026-10-26 修）**：归一化补充扫描此前缺少 `IP_PUBLIC` / `IPV6_PRIVATE` / `CONNSTR` 三项值校验，于是同一段文本仅因为含变形字符（全角数字/零宽）就会把环回地址 `127.0.0.1` 当公网 IP 遮掉，而纯 ASCII 叶子按 `_ip_public_ok` 拒绝不遮 —— 两套口径直接制造出复检残留。已补齐。
- **豁免不静默**：复检放过残留时计入 `egress_passed`（随 MASK 事件发出），用户能区分「复检没跑」与「跑了但全放行」。
- **不做归一化匹配**：NFKC / 零宽 / 分隔符盲那一层由输入归一化扫描在**更早**的位置处理（更准、误报更低），复检只做精确子串比对。

### per-kind 三态与值级白名单（2026-10-25 新增）

每条内置规则可单独设为 `mask` / `warn` / `block`：

| 取值 | 行为 | 安全含义 |
|---|---|---|
| `mask`（默认） | 替换成占位符 | 历史行为 |
| `warn` | **只提醒、不改写、不阻断** | ⚠️ **明文出网**。它只记 `warned` 计数与 `warned_labels`，用于「先观察误报率再决定」。设成 warn **不安全**，UI 与本文档必须让用户看到这一点 |
| `block` | 遮 + 阻断该请求（503 `shield_rule_blocked`） | 高风险类型（私钥、连接串口令）可要求「命中就拦」 |

另有**值级白名单** `allow_values`（整值精确匹配、大小写不敏感、上限 200 条 × 256 字符）：用户遇到规则误报时可以钉住单个值，不必关掉整条规则（后者会扩大漏检面）。它是整值匹配，不是子串——放行 `Uint8Array` 不等于放行 `Uint8ArrayFoo`。

### 输入归一化扫描（2026-10-25 新增）

「视觉等价写法」会让规则整体失效：零宽插入（`138\u200b0013…`）、全角数字/符号（`１３８…`、`alice＠example.com`）。用户从微信/Word/PDF 复制粘贴时这些是常态。

做法：把文本做 NFKC + 剥离零宽字符得到一个**只用于发现**的视图，规则在视图上跑，命中区间经坐标映射反投回原文，替换发生在**原文**上。

- **归一化不用于改写**：发往上游的字节除占位符那几段外，逐字节等于用户输入（含全角与零宽）。所以还原是逐字节精确的，上游也不会看到用户从没输入过的文本。
- **纯 ASCII 走快路径**：不产生新字符串、不建映射表。
- 归一化出错时退回「只在原文上扫」——是**降级不是漏检**，原文扫描照常进行。

### 中文姓名启发层（2026-10-25 新增）

NER 是概率模型，`客户陈建国` 这类「角色词 + 姓名」的固定句式常漏检，`张开的括号` / `王国的军队` 会被误标成人名。`engine/zh_names.py` 用纯 stdlib 的「姓氏表 + 上下文证据 + 反例词表」双向修正：

- **只在 `ner_enabled=true` 时生效**：它是 NER 的后处理，不是独立检测器——关掉 NER 时跑它等于给用户一个他没开的检测面。
- **反例词表优先**：`张量` / `高度` / `程序` 这类以姓氏字开头的普通词永远不是人名。
- **上下文证据必须明确**（角色词 / 称谓 / 前置动词），不用「前后是汉字」这种弱判据——那会把任意两字词都标成人名，用户看到满屏占位符会直接关掉功能。
- 降级时计数进 MASK 事件的 `zh_names` 原因码（不静默）。

**已覆盖的载体与未覆盖的范围（如实声明）**：

| 项 | 说明 |
|---|---|
| 生效条件 | 仅 `ner_enabled=true`。关掉 NER 时不跑（它不是独立检测器） |
| 扫描窗口 | **每段字符串前 32KB**（`zh_names.MAX_SCAN_CHARS`）。超限部分不做姓名识别 |
| 窗口外的可见性 | 超限且**含汉字**时上报 `zh_names_truncated`（进事件详情与设置页计数），**但不降级**——它是加分项，不是「所配置的检测」本体 |
| 窗口外不含汉字时 | 不报截断（截断没损失任何候选，报了就是噪声） |
| 判据强度 | 三条同时成立才算（姓氏形态 + 上下文证据 + 反例词表），刻意保守：**宁可少补几个，也不把普通文本大面积打码** |

窗口外的姓名不会被这一层识别——长对话里 32KB 之后的正文属于未覆盖面，由 NER 本体（它有自己的分段与预算）负责。

### 媒体与内联二进制（2026-10-29 新增）

图片/音视频/Office/PDF 的内联数据（data URL）与媒体地址**整块不扫描**，原样上行：

| 项 | 说明 |
|---|---|
| 豁免判据 | 媒体专属键（`image_url` / `file_data` / `file_url` / `file_id` / `input_image` / `b64_json`）下的**二进制 MIME** data URL，与 http(s) 地址 |
| 为何必须豁免 | 改写 base64 必然让上游解码失败（`Only base64 data is allowed` 400）；而 base64 里不承载可脱敏的自然语言。真机事故（2026-10-29）：Codex 上传含图表的 Excel，图表 PNG 的 base64 被自定义短词命中并替换，坏数据还被客户端存进历史，之后每轮重发都 400 |
| **不**豁免 | `data:text/*`、`+xml`、`+json`（可能藏 PII）；以及业务区里的同名字段（`{"type":"redacted_thinking","data":…}` 必须照常扫描，`tests/test_protocol_contracts.py` 锁死） |
| 可见性 | 每次豁免计数进 MASK 事件 `media_skipped`、`reason_codes` 原因码（`partial_scope`，不降完整度、不阻断），并进导出白名单；不静默跳过 |
| **尚未覆盖** | 图片像素里的文字（图表标题/图例/截图文字）。默认不扫描；打开 `multimodal_vision` 后由下面「图片载体」一节覆盖 |

代理链路（`transparent.py`）**不解析** Office/PDF 等文件内容：Excel 以 base64 塞进 JSON 时，表格内容属于上述「未覆盖」范围，等于明文上行。需要文件内容脱敏时，使用面板的「文件脱敏」工作台（`/api/files/*`，默认本机处理、零出站；远端 OCR 例外见下节），或浏览器扩展的 `/api/ext/mask-file`（只覆盖扩展上传的内嵌图/文档图）。

### 图片 / 文档 / PDF 载体与 OCR 脱敏（默认关闭，2026-10-31 新增）

图片里的文字是一条完整的漏脱敏通道：文本叶子全都扫过，像素里的工号/手机号/表格却一扫即过。
开关 `multimodal_vision`（默认**关**，设置页「浏览器扩展」卡片）打开后，**三条入口**都把像素先送
**本机** OCR，命中的文字在图上物理打码后再上行。它只做「识别 + 打码」：不看 prompt、不猜意图、
**不把图片转成文本**（换文本等于改动用户发给模型的内容，OCR 认错字还会变成第二类污染）。

| 入口 | 覆盖 |
|---|---|
| 代理链路（`transparent.py`） | 请求体 JSON 里媒体位置上的**图片 data URL**（`image_url` / `input_image` / `file_data` / `b64_json`…，含 `{"image_url": {"url": …}}` 嵌套形态）——Cursor / Claude Code 等客户端的截图走的就是这条路 |
| `POST /api/ext/mask-image` | 独立图片 / 页面截图（扩展 `mask_image` 动作，multipart 与单文件 Blob 直传两条路）|
| `POST /api/ext/mask-file` | `.docx/.xlsx/.pptx` 的 `word/media` / `ppt/media` / `xl/media` 内嵌图片；**PDF**（逐页渲染 → OCR → 页内打码；干净页保持矢量原文，脏页换位图）|
| **不覆盖** | 扩展里以 ArrayBuffer 直传的图片（只处理 Blob / FormData 两条常见上传路径）；GIF/SVG/EMF/WMF 等打不了码的格式（**阻断**，不放行）；代理链路里以 http(s) 链接或 `file_id` 引用的图片（本机拿不到字节）；手写体与极小字号/低对比度文字的 OCR 漏检；非文字视觉隐私（人脸、二维码、证件底纹）；开关关闭时的全部图片 |

**失败语义（分两类：扫描本身失败 / 定位不全）**

> 2026-12-15 起，下表里"扫描本身失败"的各行不再一律阻断，而是按 `vision_cover_mode`
> 处理（默认 `tile`，见下方小节）；把该设置改成 `block` 即恢复本表描述的原始行为。

| 情形 | 行为 |
|---|---|
| OCR 没启动 / 超时 / 返回不可解析 / 输出被截断 | 阻断：代理链路 `503` `mask_pipeline_failed`（`msg` 带 `vision:<原因>`），扩展链路 `503` + `blocking:true`。原因码 `ocr_unavailable` / `ocr_timeout` / `ocr_bad_response` / `ocr_truncated` |
| OCR 地址被改到非环回主机，且未显式打开 `ocr_allow_remote` | 同上，`ocr_not_loopback`——能力被**禁用**，不是「仅告警」 |
| 引擎缺 Pillow / `visual_redactor` / `pdf_redactor` | 同上，`pillow_missing` / `visual_redactor_unavailable` / `pdf_dependency_missing` |
| 单张图超过 8MB 或 16MP（含解压炸弹，解码前即拦），或文档内嵌图超单次预算（40s）、PDF 超页数/像素/预算（120s） | 同上，`image_too_large` / `ocr_budget_exhausted` / `pdf_too_many_pages` / `pdf_pixel_budget` |
| 本机 OCR 组件未安装/损坏、推理期崩溃、排队超时（≤`min(4, CPU/2)` 个并发，排队上限 10s） | 同上，`ocr_runtime_missing` / `ocr_engine_error` / `ocr_busy`。组件崩溃只阻断当前请求，不影响引擎与文本脱敏 |
| 认识文字但拿不到坐标（裁图复认失败） | 代理链路与扩展上传的**独立图片**、PDF 页：**只遮失败的块**（按该块外扩 0.5 倍行高，失败块像素零保留，其余内容正常保留）并计数 `vision_covered`，请求照常放行；**文档内嵌图例外**（`mask_embedded_image_bytes` 不传 `allow_cover`）→ 仍阻断 `geometry_unavailable`（换位图会破坏文档结构，遮盖语义另定）。已确认图里有敏感内容、只是画不准框，兜底遮盖比阻断更彻底（2026-11-03 定案；2026-11-05 修正代理链路把“已遮盖”当失败的错误；2026-12-22 起从整图涂灰改为按失败块遮盖——一个边缘残字块失败曾让整张截图变纯灰，模型只看到白板） |
| 矢量图（EMF/WMF/SVG）/ GIF / 损坏图片 | 文档内嵌图换成占位图（像素零保留、结构不坏）；独立图片与代理解析阻断。均计数，不静默跳过 |

**扫描失败时的降级方式（`vision_cover_mode`，2026-12-15 起默认不再是"一律阻断"）**

上表里"扫描本身失败"的各行（OCR 未就绪 / 超时 / 解码失败 / 超大 / 动图 / 全部片都失败）
现在按 `vision_cover_mode` 处理（设置页「扫描失败时」，默认 `tile`）：

| 值 | 行为 | 请求 | 原图像素 |
|---|---|---|---|
| `tile`（默认） | 长图逐片扫描，坏片只涂那一条；**所有片都失败**或整张解码失败 → 换成一张"图片已省略"说明图 | 照常上行 | 零保留 |
| `whole` | 任一失败整张涂灰 | 照常上行 | 零保留 |
| `placeholder` | 任一失败就换说明图 | 照常上行 | 零保留 |
| `block` | 任一失败阻断该请求（升级前的默认行为） | 拒绝 | 零保留 |

**这一档改的是"请求是否被拒"，不是"是否放行明文"**：任何一档都不会把未扫描的原始像素发出去
—— 说明图与灰块都是重新生成的图，不含原图字节，也不带 EXIF/XMP 等元数据；图片缓存按降级方式
分别建键（同一张图在不同档位不会命中同一份结果）。

**仍然无条件阻断**（与降级方式无关）：空字节 / 非位图 MIME / data URL 超限 / base64 解码失败 /
元数据脱敏异常（`block_metadata`）—— 这些情况连"图里有什么"都无从判断，或属于文本侧
fail-closed 红线。文本脱敏管线本身也仍是 fail-closed（未捕获异常 → 阻断）。

要恢复"一张图扫不动就拒绝整条请求"的旧行为，把 `vision_cover_mode` 设为 `block`。

**本地 OCR 引擎（默认路径，零出网）**

坐标来自本机 **det+rec OCR**（`engine/ocr_engine.py`，PP-OCR，onnxruntime，模型 13.1MB，常驻 ~100MB，CPU 单核）。它**不随主包分发**：主包只有开关 + 下载器，用户启用时下载「OCR 组件」（约 60~90MB），校验 `sha256` → 解压（zip-slip 防护）→ **真跑一次识别自检** → 才启用；任一步失败回到 `disabled` 并清掉半成品，可回滚上一版。清单地址由面板层注入官方默认（见出站清单），`MASKIT_OCR_MANIFEST_URL` 可指向镜像/内网；组件包由 `scripts/build-ocr-runtime.py` 构建、`.github/workflows/ocr-runtime-release.yml` 发布到固定 Pre-release tag `ocr-runtime`（恒不参与 `releases/latest`，不会干扰桌面更新器）。 生成（依赖闭包 + `*.libs` + 单文件模块，实测 93MB/991 文件）；容器/服务器则直接 `pip install -r requirements-ocr.txt`（镜像 +200MB，换零外网依赖）。
为什么要这么做：把 207MB 依赖塞进主包，会让所有用户为"默认关"的功能付体积；而聊天式视觉模型给的坐标实测是**按行号编造**的（真值 y=50/200/350 → 返回 190/390/590），拿它打码只能二选一：框错（漏遮）或整图变灰（废图）。

**打码粒度与"不误伤"**

只涂**敏感子串本身**（实体级），不是整行：实测整行遮会把"手机："标签一起盖掉。定位靠「东亚宽度加权 + 0.5em pad + 裁图复认」，复认失败退整行框（计数 `vision_lines_masked`），再失败按**失败块外扩遮盖**（计数 `vision_covered`，请求照常放行；文档内嵌图仍阻断）——**扫描本身失败**（OCR 超时/未就绪/解码失败）才是阻断，两者不要混为一谈。实测在 1200×760 的客户列表截图上，遮住的面积占 **3.59%**，表头/姓名/部门仍完整可读。

**自建网关例外（`ocr_allow_remote`，默认 `false`）**

默认只允许环回端点，因为发给 OCR 的是**未脱敏原图**。若你的 OCR 跑在自建网关 / 本机独显服务的另一台机器上：把 `ocr_endpoint` 填成那台机器，并在 `config.json` 里显式写 `"ocr_allow_remote": true`。
打开后请明确接受：**原图会离开本机**，送到该地址；产品不判断那台主机是否可信，只保证默认不外发。把这个地址登记到你的内部网络策略里，并在威胁模型里按「受信任内网主机」对待。
关闭该开关时，非环回地址一律禁用（`ocr_not_loopback`），不会「告警后照发」。

**OCR 提示词与重试（实测调优结果）**

标记合规性不是“模型能力”，而是**提示词能否把它钉住**。同一批网关模型各 3 次实测：
宽松提示词（只说“每行前缀 loc”）合规率 **50%**（deepseek 2/3、gemini 1/3，gemini 还会把后三个坐标写成 `<39><140><394>`，丢掉 `loc_` 前缀）；把「y/x 方向、四个数各是什么、不得省略标记、拿不准就整页框 `<loc_0><loc_0><loc_1000><loc_1000>`」写死后，两个模型都是 **3/3**。
即便如此仍会偶发整篇不带标记，所以**只在“已确认有敏感内容但坐标不全”时重试一次**（判定为干净时不重试，省 7~10 秒）。单张图总预算 32s（含一次重试），仍不合规才阻断/遮盖。

**坐标标记覆盖率闸门（2026-10-31 实测引入）**

打码前提是"知道敏感文字在哪一行"。同一个提示词喂不同视觉模型，标记纪律差别很大（实测）：`deepseek-v4-flash` 5/5 行规整；`gemini-3.8-flash` 14 行只标了 3 行，还把第二个坐标写成 `<38>`（缺 `loc_` 前缀）。
所以 OCR 输出必须通过**行覆盖率**检查：解析出的带坐标行数 < 文本行数 → 视为「没定位全」，独立图片阻断（`geometry_unavailable`）、文档内嵌图与 PDF 页整页遮盖。只遮解析到的那几行，等于让剩下的行带着手机号原样露出去。

**实测参考（2026-10-31，900×380 合成图 / 1000×900 密集 14 行图）**：`deepseek-v4-flash` 约 6s / 8.3s（满页 4096 token 输出规整）；`gemini-3.8-flash` 约 6~14s 但标记不全；`auto` 与 `gemini-4-argon` 在该网关上分别 502 / 403。单图超时 20s、PDF 页预算 6144 token 即按这些实测值定的。

**可观测性**：代理链路每轮的图片数进 MASK 事件 `vision_masked`、其中触发兜底遮盖的张数 `vision_covered`（定位不全的失败块/条带/说明图）、图片链路总耗时 `vision_ms`（毫秒，与 `mask_ms` 区分：后者含文本脱敏）——「这次请求为什么慢 / 为什么被拦」靠这三个字段直接定位，不必再拿总量倒推；扩展链路的内嵌图进 `dialog`
的「内嵌图 N 张：打码 X / 遮盖 Y」（同样带 `vision_covered` / `vision_ms`），PDF 进「PDF 已逐页扫描」；所有阻断进 `BLOCK` 事件
（`block_source=ocr`）。扫描过且干净的图片**不**计入 `media_skipped`（那不是豁免）。

**预算**：代理链路里一次请求的**所有**图片共用 60s 预算（2026-11-05 由 25s 上调：实测 3 张 1440×1000 网页截图 `mask_ms` 落在 23.8~25.5s，密集表格图单张 10.1s、同一批用例 P95 4.4s，旧值已无余量、逐次在成功与 `ocr_timeout` 之间抖动）；单张图另受 20s 单次调用与 32s（含一次重试）约束。超预算仍阻断，不放行未扫过的字节。

**依赖**：`pillow`（像素操作）、`pypdfium2`（PDF 渲染，Apache-2.0 / PDFium BSD）、
`pypdf`（PDF 合并，BSD-3）——三者都是宽松许可；**不允许**引入 AGPL 渲染器。

### 文件脱敏工作台（2026-11-24 新增，独立于代理链路）

`/api/files/*` 是面板侧的本机文件处理，不参与代理请求拦截，也不写入 `shield-events`（设计决策 D7）。它与代理链路共享进程，但通过任务级空表与 `isolated` 旁路隔离，不下发、不读取任何用户对话数据。

| 项 | 事实 |
|---|---|
| 处理位置 | 扫描、文本层/隐藏文字检测、涂黑与合成在引擎本机进程完成；PDF/图片 OCR 默认用本机引擎或环回端点，远端端点须显式 `ocr_allow_remote`（见上节），此时**未脱敏页图**会发往该地址 |
| 数据落盘 | `DATA_ROOT/file-jobs/<job_id>/`：`src.bin` 原始、`staged.bin` 中间、`encoding.txt`（纯文本探测编码名，无原文）、`out/` 成品、`preview/` 页预览；不做跨机上传 |
| 保留时间 | 待确认 60 分钟（`files_review_ttl_min` 可配）、完成 30 分钟、失败 10 分钟；启动清 >24h 孤儿目录 |
| 历史 | `DATA_ROOT/file-jobs.json` 最多 200 条，只存打码文件名、扩展名、大小、载体、状态、计数、耗时；不存原文、命中清单、真实文件名，工作台可只读查看 |
| 下载与另存为 | 下载使用 HMAC 一次性链接（120 秒），令牌不进 URL。桌面单文件另存受 G748 目录守卫保护。批量 ZIP 最多包含 2 GiB 成品，浏览器流式下载，桌面写入用户所选位置。临时归档存于 `DATA_ROOT/file-exports/`，下载流关闭即删除，逾期未取的归档由工作台清扫。 |
| 路径模式 | 仅 `files_path_source=true` 且**非**远程/Docker 模式；远程部署只能上传字节 |
| 稳定性与编码 | 文件任务在可取消协同下启用耐心模式等待 NER 速率与槽位，避免限速静默漏脱，发生任何 NER 跳过必进 `warnings` 显式告警；纯文本按 BOM / UTF-8 / GB18030 自动探测并在成品阶段尽量按原编码回写；大图/超长图按配置上限放宽切片并采用 180 秒离线 OCR 预算 |
| OOXML 内嵌图与媒体 | 文字识别（OCR）组件就绪时默认逐张扫描内嵌图片并像素级打码（复用规则/NER/敏感词表，结果不复用旧缓存）；不支持或无法精确定位的图片整图替换为灰块占位图并告警；OCR 未就绪时跳过内嵌图片并告警，不影响正文脱敏；内嵌音视频等非图片媒体默认原样保留并在覆盖声明中告警，支持生成时显式剥离 |
| 未扫描嵌入物 | OLE 内嵌对象与 PDF 二进制附件默认剥离并计数；显式保留时必须在覆盖声明里告警 |
| 认证 | 除一次性下载外，全部 `/api/files/*` 走 `api_guard`（Host / Origin / `X-Shield-Token`） |

### 脱敏取证与还原失败归因（2026-10-25 新增）

**取证**：内存环形缓冲留最近 50 条「厂商实际收到的 body」（单条最多 8KB），`GET /api/logs/egress-preview` 可取。仅内存、重启即清、不落盘；存的是**脱敏后**的正文（占位符形态），不碰原文。

**还原失败归因**：真机事件库复盘（2026-10-25，43763 条事件）显示 `no_placeholder_in_response` 占 **33.8%**，而真正的 `unresolved` 只有 **3 条（0.01%）**、最终响应残留占位符只有 **1 条**。也就是说「占位符没被还原」几乎不存在，那个 34% 的大桶混了三种完全不同的事，用户看到只会以为引擎坏了。现在拆成：

| 状态 | 含义 | 是否要排查 |
|---|---|---|
| `restored` | 真还原过 | 否 |
| `not_mentioned` | 模型压根没提那些值 | 否（正常） |
| `placeholder_rewritten` | 模型提了、但形态被改写且没兜住 | **是** |
| `response_incomplete` | 响应没走完（流中断/客户端断开） | 查网络，不查规则 |
| `unresolved` | 本机签发过、但映射已丢 | **是**（唯一告警态） |

### 已发送字节固化与结果缓存（2026-11-05 新增）

长对话每轮都会把整段历史重发一遍。为了不让上游前缀缓存每轮失效、也不让同一段历史被反复重扫，引擎有两层「记住上次结果」的机制。它们只改变**要不要重新计算**，不改变「出网的字节是什么」——但边界必须讲清楚。

- **已知值正向打码（`_KNOWN`）**：值一旦被确认敏感（≥ 8 字符、非凭据类、非内置规则命中），其后**任何位置**出现都换成同一个占位符。短名（2~3 汉字）另有「已确认」表：被强上下文（角色词、称谓）确认过的短名，其后在任何请求里都不再走「无语境按普通词跳过」的降噪。
- **已发送字节固化（`sent`）**：一段文本首次发出时命中过哪些已知值会被记下来（键 = 覆盖项指纹 + 文本哈希，值 = 区间与占位符，**不含原文**）；之后同一段文本沿用记下的区间，不再按当前 known 重算 —— 否则 known 一扩张，历史字节就变，上游前缀缓存整段重写。
- **叶子结果缓存（`_leaf_cache`）**：整段字符串叶子的脱敏结果按「进程随机密钥的摘要」做 memo。命中前逐条校验「该占位符在当前复用表里仍指向同一个原文且未过 TTL」，并抽样（默认每 256 次一次）故意重算比对，不一致即**整体关闭**缓存；`MASKIT_LEAF_CACHE=0` 可关。零命中的叶子只存一个「未改动」标记，不存文本副本。**本次发生过短名降噪跳过的叶子不跨请求复用**（那个「不遮」结论取决于当时是否已确认，否则会顶掉重判）。
- **定向复核**：引擎记录单调递增的已知值学习序号（`_KNOWN_SEQ`），`_KNOWN_NEW` 以完整原文为键、有界淘汰；每条冻结记录按键维护已核验序号水位 `_SENT_WM`（`sent` 淘汰时同步清理）。冻结命中时只取出序号大于水位的新增已知值，过滤已禁用标签后按与正向打码一致的标识符边界判据找位置；覆盖区间按**严格重叠**合并并用二分判定是否已被冻结区间覆盖（相接区间不合并，避免跨接点误判）。单次复核位置预算 `_SENT_RECHECK_POS_BUDGET`（普通机 8192，≤1.2G 内存容器降为 4096）耗尽即触发一次重算并落水位。复核只决定「要不要重算这段历史」，不改变脱敏安全判据。

**明确不保证什么**（如实声明，不要当成已覆盖）：

- **不回溯修改已经发出的历史**：一段文本在首次发出时**没被识别出来**的值，其冻结记录里没有它的区间。定向复核把窗口压到「学到该值后的下一轮」，但**学到它的那一次请求**里、发现点之前已处理完的叶子仍是旧形态 —— 所以仍然会「多漏一轮」，不会「一直漏」。
- **短名确认有 24 小时上界**：误报一旦被强上下文确认会粘到 TTL 到期，用户可用**值级白名单**精确放行那一个值（白名单在所有命中路径上生效）。从未被确认过的陌生短词仍按误报跳过（0.15.1 的误报修复不受影响）。
- **两层记录都在进程内存里，不落盘**，随引擎退出消失；TTL / LRU 双双有界（复用表 32768 条、已知值 2000 条、冻结 8192 条、结果缓存 8192 条或 3200 万字符）。32768 是上限而非固定值：cgroup 内存限额 ≤2.25G 时按资源画像收缩到 16384 条（1G 档 1024 条），只降低命中率、不影响脱敏与还原正确性。

### 本地 Rust 加速内核（maskit-core）的安全与资源边界

引擎内置了一个极小的 Rust 原生动态库（`maskit-core`，约 0.6–0.8 MB，静态链接进本机动态库分发，无任何第三方运行时动态库依赖），仅承担四类纯函数确定性计算加速：规则必含子串特征预筛（Aho 自动机位掩码）、已知值多模式扫描与覆盖区间判定的定向复核、上下文可证实中文姓名候选扫描。设计边界如下：

- **零出站、零后台线程、零子进程、零遥测**：内核不打开任何 socket、不写磁盘、不派生线程，所有计算在当前调用线程内完成；Python 调用 FFI 时由 `ctypes` 自动释放 GIL，不阻塞事件循环与其他请求线程。
- **仅加速判定候选，从不放宽安全判据**：预筛返回的是「该规则**可能**命中」的位掩码，只有严格无假阴性的子串证明才会跳过对应规则正则；CI（忽略大小写）特征对普通非 ASCII 文本直接给出确定结果，仅当文本含 `lower()` 会产生 ASCII 的特殊字符（如 Kelvin `K`）时才交 Python 做完整 `lower()` 复核，保证与纯 Python `text.lower()` 结果逐位一致。原生复核同样只决定冻结记录是否沿用，命中疑点仍回退完整重算。
- **永久保留纯 Python 等价实现 + 急停开关**：动态库加载失败、路径不存在、ABI 版本不符、返回错误码、遇到 lone surrogate 无法按 UTF-8 编码，或任何 Python 侧异常，均自动回退原纯 Python 实现（差分测试以 2 万组随机对抗文本与全码点检查逐条比对）。`MASKIT_NATIVE_CORE=0` 可一键完全禁用。
- **内存/句柄安全**：全部导出函数包裹 `catch_unwind`（panic 不跨 FFI 边界），出参缓冲区仅由 `mk_free_buffer` 按原 `(ptr, len, cap)` 释放一次，入参只读借用 Python `bytes` 缓冲不跨调用留存。线程局部临时缓冲受上限约束（`resource_profile` 按 cgroup 内存限额分级：≤1.2G 容器单向量 256 KiB、≤2.3G 为 1 MiB、普通机 2 MiB，超限即释放交还系统）；特征预筛的线程 memo 只在文本长度 ≤ 上限（1G 容器 32 Ki 字符、普通机 1 Mi 字符）时缓存，避免 worker 线程把扫过的 32 MiB 大请求体一直钉在内存里。

### 连接诊断与请求取消

- 连接诊断只记录本地生成的连接标识、阶段、布尔状态和耗时，不保存认证头、TLS 会话密钥、请求正文或远程端点凭据。错误事件沿用本地 SQLite 保留策略；运行指标是单个原子覆盖的快照，没有新增出站探测或遥测。
- `resp=0` 只表示错误发生时没有 HTTP 响应对象。`request_written=null` 表示缺少发送证据，不能据此推断上游未执行或自动重放 POST。客户端断开也可能是 SDK 超时，并不一定是用户主动取消。
- **上游静默有四条互不相同的时间线，排查前先对齐口径**：
  - **响应流空闲闸** `MASKIT_SSE_IDLE_S`（默认 120 秒，接管与未接管同一条通路都受它管）盯的是**首包之后相邻两个数据块的间隔**：连续 120 秒收不到一个字节，网关就取消这条客户端连接，事件落 `reason=upstream_idle` / `failure_owner=upstream`。判据是间隔不是总时长——本机库里同时存在 876 块 / 412 KB / 跑满 646 秒的合法长生成，按总时长设闸等于砍真请求；首包之前的静默一律不管（推理模型几分钟不出首包是合法的）。落刀要求恰好匹配到那一个客户端连接 task，匹配到 0 个或多个时不动手（只在 metrics 的 `stream_idle.kills` 计数），这种连接继续由下面第二条兜住。`MASKIT_SSE_IDLE_S=0` 或 `MASKIT_SSE_IDLE_KILL=0` 退回纯观测。
  - **未接管的连接**在上一道闸没落刀时的兜底是 mitmproxy 的 `tcp_timeout`（12.3.1 默认 600 秒，与 12.2.3 一致，本机不改写）。它是整条客户端会话的无活动看门狗，`on_timeout` 取消的是**客户端**读任务，于是现场错误落成 `Client disconnected.`，与真·客户端挂断在文本上不可区分。证据成立时（响应流已开、且距最后一次收到上游字节达到 `tcp_timeout` 减 15 秒余量；一个字节都没收到时退回「请求即将出网」的时刻，此时静默时长即上游首包超时）网关把它改判为 `reason=upstream_idle` / `failure_owner=upstream`；拿不到锚点一律回落 `client`，不猜。**不把看门狗调低**：它同时守着上游 keep-alive 空闲连接，调低等于把连接复用一起掐掉，而复用正是接管方案要保的东西。
  - **接管的连接**（`upstreams[].takeover`）走引擎侧 httpx 池，读超时 120 秒是**间隔**语义（相邻两个数据块之间静默 120 秒才断），只作用于上游侧：既不受上一条 600 秒支配，也不会误杀合法的长生成。
  - `MASKIT_CONNECT_STALL_S`（默认 20 秒）只预算「请求尚未写向上游」时的建连 / TLS 握手，与首包和流时长无关。
  - 归因只回答「这次等待该谁背」，不缩短任何等待；真正把静默上游的等待从 600 秒压到 120 秒的是上面第一条空闲闸（未接管连接也受益），开启接管则是让**上游侧**自己也带上 120 秒间隔超时。**「最后一次收到上游字节」只记一个本地时刻**（`time.time()` 的秒数），不含正文、凭据与远端标识，没有新增出站探测；跨挂钟跳变可能让静默秒数偏差几秒，只影响这条判据落在窗口哪一侧，不影响断链本身。
- 当前连接适配器仅在已验证的 mitmproxy 12.3.1 上补充实际选连接证据（12.2.3 → 12.3.1 升级后建连与超时行为已逐项复核：`server.py:212` 裸 `open_connection` 未变、`tcp_timeout` 默认仍 600s）；其它版本保留公共钩子观测并明确标记证据不完整。**本版不实施独立 TCP/TLS deadline、空闲 TTL 或严格禁复用**，显式请求这些控制会被拒绝，不能把配置中的描述性默认值当成已生效的能力。
- 请求总 deadline 从本地准入开始计时，取消标记贯通 NER 和递归扫描边界；在固定版本适配器中，H1 断开/H2 单流取消会在 mitmproxy 暂停队列之前唤醒本地钩子，钩子正常返回以完成框架清理。已运行的 ONNX/正则调用仍是协作式停止，不能强制中断。未执行的排队任务到期后不再开始扫描，真实资源额度到 worker 退出才归还。完整 NER 缓存不消耗推理预算，但不能让已取消的请求继续上行。
- NER 不完整时仍保留原有“确定性规则 + 显式降级记录”行为，没有静默改为严格语义阻断，也不保证识别所有实体。过期结果不缓存为完整结果。
- 响应任务限制为最多 64 个保留任务和 128MiB 输入预算；按实际 wire/decoded 输入核算，解码工作区串行，不再给每条压缩回复长期预留 32MiB。响应解码上限为 32MiB；请求快照使用出站前已准入的脱敏后大小，避免合法展开的请求让响应审计被跳过。这不是进程 RSS 的硬上限：网络缓冲、原生解码窗口和 Python 解析树另占内存。已收到上游结果后的本地 503 携带 `x-should-retry: false`，抑制遵守该头的 SDK 重试；不保证所有第三方客户端都会遵守。
- 任务、Future、取消事件只放运行时对象，不进入 mitmproxy 可持久化 metadata；EOF、错误和中途取消都会清理流式回调保留的明文会话。未知/不支持的磁盘连接策略保留原配置并告警，不整份回退成默认配置；控制面保存仍严格拒绝不支持的启用请求。
- Linux `--release-only` 在独立目录构建，不删除源码态配置/事件库，也不覆盖源码态引擎资源；实际 frozen 引擎必须通过隔离冒烟。Rust 对本机面板的请求显式绕过环境代理，防止控制面令牌被代理环境转发。
- 发布产物必须通过包内内容断言（`build.sh` 与 `release.yml` 同口径）：`.deb` / `.AppImage` 里确实存在 `resources/engine/MaskitEngine`、`_internal/transparent.py` 等引擎文件；桌面轻量包同时反向断言不得包含 `_internal/models/ner_mini_zh/`、`_internal/cv2/`、`_internal/rapidocr_onnxruntime/`（NER 模型与 OCR 重依赖改为按需下载），缺失引擎或混入禁用文件均中止发布。这是完整性校验而非加密签名：它证明引擎文件被正确打进包且没有夹带应按需下载的大文件，不证明产物来自某台特定构建机。
- 自动 `stream_large_bodies` 被拒绝，因为它可能在完整脱敏前转发请求正文；响应 SSE 仍由已有的逐事件还原回调处理。新装/缺字段配置统一默认 HTTP/2 关闭，保留显式开启值，不承诺关闭 HTTP/2 能治愈所有网络错误。

### 根证书说明

- 反向代理多端口模式（推荐）**不需要安装任何证书**。
- 仅本机透明捕获（WinDivert，需管理员）会向系统信任库安装 mitmproxy CA。卸载请执行：`certutil -user -delstore Root "mitmproxy"`（或对应 store）。
- 该 CA 只用于本机捕获，不随程序分发。

### fail-closed 设计

- 脱敏管线异常 → 503 阻断，**绝不放行未脱敏原文上行**。
- 非 JSON 请求体 → 503；JSON 解析失败 → 400；请求体超上限 → 413（错误体带 `hint`/`blocking`/`limit_bytes` 与统一检测口径，代理与扩展两条链路同口径；闸门是**内容盲**的，看不到“大在正文还是大在媒体”，因此提示只能说缩小附件/上下文，不得声称“附件过大”）。单条上限**可配置**：`config.max_request_body_mb`（1~256 MiB，默认 32），面板与引擎两进程同源；抬高它会等比抬高「单条上限 × 脱敏池宽」的内存预算，并按实测 ≈112 ms/MiB 拉长单条脱敏耗时，因此不是“开得越大越好”。
- **可选严格模式（`ner_require_complete`，默认关）**：开启后，本轮语义识别因预算/超时/模型不可用而没跑完时在请求出网前返回 503（`semantic_incomplete`），不冒充“已扫干净”。模型“明确不适用”与纯过程信息（取消、直通）不触发阻断；协议契约豁免（签名思考块）也不算降级。**它不自动取消，也不会因回滚静默失效**，只能由用户关掉开关；它只约束“本次检测是否执行完”，**不构成“全生命周期不外传”保证**。
  - **2026-12-16 修复**：此前引擎的配置读取漏掉了这个键，开关与 `config.json` 里的值**从未生效**（事件库里有降级请求一条都没被拦）。现在按开关执行 —— **升级前打开过它的用户，升级后会开始收到 503**，属预期行为；不想要就把它关掉。
- 审计信号触发自动停用 upstream 的开关（`audit.fail_closed`）默认关闭，用户自选。

## 能力边界：审计扫描预算（默认值即上限）

响应侧审计**不保证覆盖整个响应体**，这是刻意取舍：

- 单次扫描有**字节上限（默认 128KB）与时间预算**，超出即停止并把该次审计标记为 `truncated`；
- 被截断的响应仍会**完整**下发给客户端：只是"没扫到的那部分没被审计"，不会因此阻断流量；
- 截断、跳过解析（非 JSON / 压缩 / 黑名单主机）、未做语义识别（NER 预算用尽）这几类降级都会写进事件并在自检结论里可见，不会静默发生。

调大上限是**线性增加 CPU** 的（耗时按字节增长，且跑在请求路径上）。并发高时应优先降并发，而不是调大上限。

## 已审计项

- 后端 0 处 `eval`/`exec`/`os.system`/`shell=True`/`pickle.load`
- event_store.py 0 处 SQL 字符串拼接（全参数化）
- 凭据类事件恒只存摘要，导出恒剔除 `items[].original`
- 数据目录 ACL 启动时自动收紧（`_harden_data_dir_acl`）
- 扩展桥接端点全部挂在 `/api/` 命名空间内（受 Host / Origin / 令牌三重校验），根空间只有静态资源
- 扩展 `host_permissions` 只有 `127.0.0.1` / `localhost`；无 `storage.sync`、无远程代码、无请求正文日志
- 语义识别（NER）降级恒可见：跳过原因（`too_long` / `deadline` / `infer_failed` / `budget_exhausted` / `model_unavailable` / `model_missing` / `om_compose` / `runtime`）既进事件（`ner_truncated` + `ner_skip_reasons`，MASK 与 RESTORE 都带）也进设置页计数，引擎与前端键集合一致由 `tests/test_regressions.py` 的契约测试锁住——**静默降级等于「以为开了、其实没脱」**
- 已登记的上游依赖告警：RustSec **[RUSTSEC-2024-0429](https://rustsec.org/advisories/RUSTSEC-2024-0429.html)**（`glib::VariantStrIter` 迭代器实现 UB，`informational = "unsound"`，修复版本 `>=0.20.0`）。`glib` 经 Tauri → GTK 引入（`atk → gtk ← libappindicator ← tray-icon ← tauri`），**仅 Linux 目标存在**（`cargo tree -i glib` 在 Windows 目标下为空），发布物（Windows NSIS / macOS DMG / Python 引擎镜像）不含该依赖，自有代码也不调用受影响方法
  - 2026-09-24 核验：**当前无任何可用升级能消除它** —— `tauri 2.11.6`（最新稳定）仍 `gtk ^0.18` + `tray-icon ^0.24`；`tray-icon 0.25.1`（最新）仍 `gtk ^0.18` + `libappindicator ^0.9`；`libappindicator 0.9.0`（最新）仍 `glib ^0.18`；gtk-rs 最新稳定 `gtk 0.19.0` 也仍低于要求的 `0.20`。唯一带 gtk 0.20 的可能路径是 `tauri 3.0.0-alpha`，属预发布、不适合生产
  - 因此**不本地改依赖、不锁版本、不打 `[patch]` 强提**：强行把 glib 提到 0.20 会与同族 gtk 0.18 的 API 不兼容，直接打断 Linux 构建。下次升 Tauri 时用 `cargo tree -i glib` 复检，升到 `gtk >= 0.20` 即自然消除



