<!-- @guard G732 中英两份的一级标题槽位必须逐一相等（README.md ↔ README_EN.md）；只改一份就会让两份从这一版开始漂移。 -->
<!-- @guard G734 每个 <details> 都必须有 </details>：漏闭合会把同页后半篇整个吞进折叠区，且 GitHub 不报任何错。 -->
<p align="center">
  <img src="frontend/public/favicon.svg" width="96" height="96" alt="Maskit Logo" />
</p>

<h1 align="center">Data Maskit (数据面具)</h1>

<p align="center">
  <strong>专为大模型打造的本地隐私脱敏与还原网关 · 多协议多入口 · 图片/文档 OCR 打码 · 本地 NER · 安全审计 · 100% 本地运算零遥测</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-blue.svg" alt="License: AGPL-3.0"></a>
  <a href="https://github.com/xiaYuTian11/maskit/releases/latest"><img src="https://img.shields.io/github/v/release/xiaYuTian11/maskit?color=green&label=Release" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Docker-blueviolet" alt="Cross Platform">
  <img src="https://img.shields.io/badge/Privacy-100%25%20Local%20%26%20Zero%20Egress-success" alt="100% Local">
</p>

<p align="center">
  <a href="README_EN.md">English Documentation</a> ｜ <strong>简体中文</strong>
</p>

---

## 💡 为什么需要 Maskit？

当你在使用 **Cursor、Claude Code、Codex、ChatGPT 或各类 AI 编程助手** 时，真实数据往往在不知不觉中被上传至云端模型：

- 🔑 **代码密钥与凭据**：`sk-proj-...`、`ghp_...`、云厂商 AccessKey、JWT、PEM 私钥；
- 🌐 **内网资产拓扑**：数据库连接串（`mysql://root:pass@192.168.1.50:3306/db`）、内部 IP 与域名；
- 👤 **业务敏感信息（PII）**：手机号、身份证、真实姓名、邮箱、银行卡与保密代号；
- 🖼️ **截图与文档附件**：终端报错截图、Word 内嵌图片、扫描件 PDF —— **肉眼可见但文本规则抓不到**。

**Maskit 的使命**：在你的开发终端与大模型之间架设一道透明的本地网关 —— **出网前在本地打码成结构化占位符（图片则物理涂黑），模型回答时毫秒级流式无感还原为原文！**

---

## 🔄 效果对比一览

<p align="center">
  <img src="docs/architecture-zh.svg" alt="Data Maskit 工作原理架构图" width="100%" />
</p>

| 环节 | 内容示例 | 说明 |
|---|---|---|
| **你的原始输入** | `排查数据库：mysql://root:Pass123@192.168.1.50:3306/db，联系人李四 13800138000` | 包含高危数据库连接串与联系电话 |
| **大模型收到的内容** | `排查数据库：{{CONNSTR_zkpmqx}}，联系人{{TERM_fnqtsw}} {{PHONE_bcdfgh}}` | 敏感数据全被置换，**外部大模型完全看不见真实隐私** |
| **模型生成的回答** | `建议检查 {{CONNSTR_zkpmqx}} 的连通性，并让 {{TERM_fnqtsw}} 核对权限` | 模型围绕占位符正常推理与回答 |
| **你最终看到的呈现** | `建议检查 mysql://root:Pass123@192.168.1.50:3306/db 的连通性，并让 李四 核对权限` | **本地毫秒级无感还原，开发体验零割裂！** |

<details>
<summary><b>🔍 点击展开：查看真实脱敏与还原明细截图（含 CoT 思维链分析与实时高亮对照）</b></summary>
<br />
<p align="center">
  <img src="docs/screenshots/event-detail.png" alt="真实脱敏与还原事件明细" width="85%" />
</p>
</details>

---

## 🚀 下载与安装

<!-- @guard G731 本段必须紧跟「效果对比一览」、排在「核心亮点」之前：访客第一屏就要看到安装包在哪。 -->
<!-- @guard G733 五种接入方式与六张截图引用不得因重排而丢失（本段只搬位置、只压缩代码块）。 -->

> 📦 **一步到位**：前往 **[GitHub Releases 最新发布页](https://github.com/xiaYuTian11/maskit/releases/latest)** 下载对应平台安装包。

| 平台 | 产物 | 说明 |
| :--- | :--- | :--- |
| **Windows** | `Maskit_<版本>_x64-setup.exe` | 托盘常驻，全自动无缝更新 |
| **macOS (Apple Silicon)** | `Maskit_<版本>_aarch64.dmg` | 拖入「应用程序」即可 |
| **Linux** | `.deb` / `.AppImage` | x86_64 与 aarch64 |
| **Docker** | `ghcr.io/xiayutian11/maskit:latest` | amd64 / arm64，内嵌 Web 控制台 |

### 🧪 稳定版与 Beta

默认只检查稳定版。在「设置 → 关于与更新」中主动打开「接收 Beta 预发布版本」才会检查测试版；可随时关闭，关闭后不自动降级。Beta 使用单独的更新清单，不覆盖稳定版更新或 Docker 的 `latest` 标签。

Beta 适合愿意反馈问题的测试用户，不建议直接替换团队稳定网关。手动下载请在 Releases 中选择明确标记为预发布的版本；Docker 测试请使用完整 Beta 版本标签，而非 `latest`。出现问题可退出 Beta 并手动重装上一个稳定版，保留本地数据目录备份。

**macOS 首次打开**若提示未验证：右键点击 Maskit → 打开，或终端执行 `xattr -cr /Applications/Maskit.app`。

---

### 🐳 Docker 私有网关（团队 / 服务器 / NAS）

```bash
docker run -d --name maskit --restart unless-stopped \
  -p 127.0.0.1:5801:5801 -p 127.0.0.1:18701:18701 \
  -p 127.0.0.1:18702:18702 -p 127.0.0.1:18703:18703 \
  -p 127.0.0.1:18704-18711:18704-18711 \
  -v maskit_data:/data ghcr.io/xiayutian11/maskit:latest
```
浏览器打开 `http://127.0.0.1:5801` 进入管理控制台。

<details>
<summary><b>🔧 点击展开：源码编译与本地开发指引</b></summary>
<br />

#### 运行环境
- Python 3.13+
- Node.js 20+
- Rust 1.80+（若需编译桌面壳层）
- PowerShell 7+（Windows 打包脚本请用 `pwsh` 执行）

#### 本地启动
```bash
git clone https://github.com/xiaYuTian11/maskit.git
cd maskit
pip install -r requirements.txt
cd frontend && npm install && npm run build && cd ..
python engine/panel.py     # 默认端口 5801
```
</details>

<details>
<summary><b>🛡️ 点击展开：安全边界、已知限制与进阶说明</b></summary>
<br />

1. **思维链轨迹保护（Thinking Blocks）**：Anthropic 签名思考块整块不做脱敏以保证签名完整性（避免会话 400 破坏）；无签名约束的正文、工具参数与其它模型思考块照常打码还原；
2. **多模态图像脱敏特性**：图片脱敏为物理覆盖、不可逆阻断；上游模型无法回答被覆盖的原图内容；
3. **危险命令拦截边界**：作为辅助安全网，主要检查明文形态高危命令（如 `rm -rf /`、`DROP DATABASE`），仅在配置开启后告警/阻断，不承诺覆盖高级混淆变种；
4. **日志隐私级别**：支持「最小记录（不落盘原文）」、「本地详细」与「15分钟临时排障」三种模式，敏感凭据恒只记录哈希摘要。
</details>

---

## ✨ 核心亮点

### 🛡️ 1. 文本脱敏：22 类内置规则 + 自定义词库
- **22 类内置规则，开箱低误报**：API Key、银行卡、数据库连接串、邮箱、身份证、座机、手机号、单位/机构名称等 8 类默认开启；PEM 私钥、JWT、云 AccessKey、内网/公网 IP、车牌、MAC、IBAN、统一社会信用代码等 14 类按需一键开启；
- **自定义词库与 `re:` 正则**：按标签分组管理业务词、姓名与项目代号，支持逐条启停、整词匹配与 `re:` 正则词；可另配 Secret 前缀（`sk-`、`ghp_`、`hf_`…），内置规则也可逐条开关，避免把目录名、版本号误打码；
- **每条内置规则三种处置**：脱敏（默认，替换为占位符）/ 只提醒（不改写、原文照常发出，仅用于观察误报）/ 拦截（脱敏并阻断该请求）；
- **多轮会话稳定复用**：同一会话里同一个值始终复用同一个占位符（如 `{{PHONE_bcdfgh}}`），不串号，也不破坏 prompt cache；6 位纯辅音随机后缀消除模型对占位符做算术改写的诱因；
- **本地试验台**：在面板粘贴任意文本，原地查看脱敏结果、占位符映射表与往返还原，不发上游、不需要 Key。

### 🧠 2. 本地语义识别（NER）
- **两套离线模型可选**：内置中文 NER（约 98MB，识别人名、机构与地址，开箱即用）与 AstrLink Guard（约 36MB，面向中英混排、代码片段与英文地址，按需下载），均在本机 CPU 经 ONNX Runtime 推理；
- **独立「语义识别」页**：并排对比、切换与下载模型，集中查看运行状态、降级原因计数、缓存命中率与当前生效预算；
- **工程边界可控**：单请求预算、严格模式（语义检测未完整即阻断）、自定义「姓名字段标签词」（承租人 / 被保人 / 持卡人… 后面的短人名不再被当普通词放过）；超时、跳过与降级都有计数，不静默失效。

### 🔌 3. 全协议、流式与长连接接管
- **主流协议全覆盖**：OpenAI Chat / Completions / Responses / Assistants、Anthropic Messages（含 `count_tokens`）、Google Gemini，以及 DashScope、讯飞星火、文心 ERNIE、Cohere 等原生流式；
- **SSE 毫秒级流式还原**：逐事件增量还原、跨 chunk 缓冲拼接，保留原生打字机体验；工具调用参数（tool call arguments）同样还原，Agent 执行时拿到的是真值；
- **WebSocket 长连接逐帧接管**：Responses 长连接（`response.create` / `response.steer` / `response.cancel`）逐帧脱敏与还原，后台任务轮询结果也能还原；
- **签名思考块只读保护**：Anthropic 带签名的 thinking / redacted_thinking 块整块不扫描、不还原，签名与正文保持原样；其余思考内容、正文与工具参数照常处理。

### 🧭 4. 多种接入方式，按场景选入口
| 接入方式 | 适合场景 | 怎么用 |
|---|---|---|
| **多端口反向代理（默认）** | Cursor、Claude Code、Codex、Pi、OpenCode 等所有可改 Base URL 的客户端 | 在「客户端管理」为每个上游建一张本地端口卡片，复制 Base URL 即可；内置 OpenAI、Anthropic、Gemini、DeepSeek、Qwen、Kimi、GLM、火山方舟、混元、千帆、硅基流动 11 家供应商模板 |
| **显式代理 / 本地捕获** | 不方便改 Base URL 的工具 | 在「高级设置 → 捕获模式」切换反向代理、显式代理或本地捕获 |
| **CLI 代理接入通道（Beta）** | 不改 Base URL 的官方 CLI（Antigravity / agy、Claude Code、Codex） | 「CLI 代理接入」一键生成局部 CLI 封装与联合证书包，只对该工具生效，不改系统代理，停用即还原；每次启用前必须确认账号风险 |
| **浏览器扩展（Chrome / Edge）** | ChatGPT、Claude、DeepSeek 网页版 | 扩展把网页请求交给本地引擎，网页对话与附件文档同样打码并流式还原 |
| **文件脱敏工作台** | Word / PPT / Excel / 文本 / PDF / 图片文件 | 本机扫描 → 逐项确认替换 → 下载脱敏副本（见第 5 条） |
| **Docker / 局域网** | 团队、NAS、服务器共享网关 | 内嵌 Web 控制台，多架构镜像；支持访问令牌与局域网绑定 |
| **占位符 Skill 包** | Claude Code / Cursor / Codex 等编程助手 | 从客户端页下载并安装，让模型把占位符当作不可拆改的标记原样使用 |

<details>
<summary><b>📡 点击展开：CLI 代理接入通道（Beta，默认关闭）详细说明</b></summary>
<br />

> **⚠️ 账号风险提示**：通过本地代理对官方 CLI 的 HTTPS 流量做 TLS 解密与脱敏/还原，可能违反上游服务条款或触发账号风控，存在被限流、封禁账号的风险。每次启用任一客户端前都会强制弹窗要求勾选确认，**没有「不再提示」**；是否启用由你自行决定并自担全部风险，Maskit 不承诺账号安全，不对封号、限流、扣费或数据损失承担责任。

- 首批支持 Antigravity（agy）、Claude Code、Codex 三个客户端 Tab（默认全部关闭，旧已启用 agy 配置自动保留）。页面上的「启用功能」只配置接入，**右上角总开关统一启动或暂停全部代理通道**，没有第二个启停入口。
- 默认独立监听 `127.0.0.1:5803`（可通过 `subscription_proxy.port` 设置空闲高端口）；旧显式 `5802`、反代端口、局域网设置和原出口保持不变。订阅端口冲突或出口失败只影响订阅通道，并显示独立错误。
- 通过用户确认的局部 CLI 封装或目标进程环境接入，只给目标客户端注入代理与联合证书束；`NO_PROXY` 保留并追加本机回环地址，不覆盖企业内网清单；Claude Code / Codex 不注入 `ALL_PROXY`（Codex 额外保留 `CODEX_CA_CERTIFICATE`）。Windows 同时生成 `.cmd` 与 `.ps1` 局部封装，PowerShell 调用时优先命中 `.ps1` 以保留含双引号或换行的提示词。不改系统代理、系统级 PATH、系统证书库或第三方全局配置，请勿把这些环境变量导出到通用终端或系统环境。
- Claude Code 请移除 `~/.claude/settings.json` 与 Shell 中的 `ANTHROPIC_BASE_URL`；后台会话（`claude agents` / `--bg`）请复制页面高级设置中的作用域环境变量片段手动贴入。Codex 请检查 Shell 中的 `OPENAI_BASE_URL` 与 `~/.codex/config.toml` 中的地址；API Key 直连 `api.openai.com` 推荐改用「客户端管理」中的反向代理通道（零 TLS 解密、无封号风险）。
- 配置会持久保存；软件重启时跟随既有“自动启动代理”，电脑重启后自动生效还需开启“开机启动”。无需重复配置或单独启动通道。暂停后的请求会被明确阻断；退出软件不保留后台代理，停用功能会恢复备份的 CLI 文件。配置回滚到含启用态的旧备份时会自动停用通道，需在页面重新确认风险后启用。
- Windows、Linux、macOS 的本地引擎在反代或显式模式下可使用该通道；Beta 暂不与本机透明捕获同时启用，避免新子进程被二次捕获影响全局网络；**Docker / 远程控制台暂不支持一键 CLI 代理接入**，宿主机不能直接使用容器内的回环地址或证书路径。不要映射该端口或将监听改为公网；这些环境仍使用既有反代与浏览器扩展功能。
- 已试用旧共享 `5802` 封装的用户须先停用并恢复旧封装，再重新启用生成新封装。签名思考块、图片和未知协议等限制见 `SECURITY.md`；Beta 不代表已经完成所有客户端与平台的实机认证。
</details>

### 🖼️ 5. 图片与文档多模态脱敏（OCR 字符级物理打码）
- **多载体全覆盖**：终端截图、浏览器扩展上传的图片与文档附件、Word（`.docx`）内嵌图片、扫描件 / 矢量 PDF 页面；
- **实体级精准打码**：只涂手机号、身份证、邮箱等敏感字符，**保留「姓名：」「手机：」「部门：」等结构标签**，模型仍能理解排版；
- **PDF 文本层彻底清洗**：敏感页转为位图打码并清除底层不可见文本层（防复制泄漏），干净页保留原有高清矢量；文档元数据、批注、表单值、书签与文本附件同步扫描；
- **按片降级不卡流程**：长截图分片识别，扫不动的那一片单独涂掉，整张坏图换成「图片已省略」说明图；失败策略可选 `tile` / `whole` / `placeholder` / `block` 四种；
- **可选本地 OCR 引擎**：RapidOCR + ONNX Runtime 按需安装、自动校验与回滚，默认只允许本机环回地址；图片与命中页为物理遮蔽，**不可还原**；
- **文件脱敏工作台**：Word / PowerPoint / Excel / 纯文本 / PDF / 图片拖入后先在本机扫描，命中项可逐项替换或保留，PDF 与图片支持矩形与画笔遮盖；成品通过一次性链接下载，桌面与 Docker 使用同一套页面，历史只存打码文件名与计数。

### 🕵️ 6. 安全审计中心（响应侧威胁检测）
- **7 类审计信号**：S1 错误泄漏、S2 身份换芯（请求模型与响应模型不一致）、S3 工具调用改写、S4 SSE 异常、S6 响应投毒、S7 跨请求污染、S9 危险动作；
- **被动审计 + 主动探针**：被动审计对正常请求 / 响应产生安全信号；主动探针按需发起隔离性验证请求（可设严重度阈值）；审计档位提供「纯净留痕（默认）/ 仅记录更多 / 严格防护」三档；
- **危险动作时间线**：识别删根、格式化磁盘、删库、fork 炸弹等高危命令，默认只告警留证，可按通道开启响应级阻断并维护命令白名单；
- 审计中心是独立于脱敏的观测与防护层：不替代请求脱敏规则，也不改变脱敏管线。

### 📊 7. 可观测、统计与成本看板
- **拦截日志**：逐条查看脱敏 / 还原 / 放行 / 阻断 / 错误事件与明细（含 CoT 思考链分析与实时高亮对照）；默认隐藏透传、跳过等噪声事件，可一键展开；
- **出口前复检**：对脱敏后的请求再核对一遍本轮原文是否残留，命中按配置阻断或仅记录，预算不足跳过也会留痕；
- **统计与费用**：请求量、脱敏量、还原量、告警与审计趋势、模型 Token 用量与费用估算（内置价格表 + 在线目录同步 + 自定义覆盖）；
- **日志隐私三档**：最小记录（不落盘原文）/ 本地详细 / 15 分钟临时排障，凭据类恒只存摘要；诊断包仅在本机生成，先预览再决定是否分享。

### 🔧 8. 高可用与安全兜底
- **Fail-Closed 熔断**：脱敏管线异常返回 503、请求体超限返回 413，绝不把可能未脱敏的请求放行出网；严格模式下语义检测未完整同样阻断；
- **停止三模式**：停止代理后可选择「错误响应」「明文直连兜底（不断网）」「直接阻断」，按对可用性与安全的取舍配置；
- **免装自签名根证书**：默认反向代理架构，不需要向操作系统导入 CA 根证书；订阅通道用受控的局部 CLI 封装与联合证书包，不改系统证书库；
- **上游连接优化**：可按上游开启进程级连接池接管（复用 TCP + TLS 握手），内置建连 / 握手预算与响应流空闲闸（默认 120 秒无字节才断，正常长生成不受影响）；
- **配置自动备份回滚**：每次保存自动备份，保留最近 10 份，一键回滚；
- **100% 本地运算与零遥测**：无遥测、无埋点、无云端上报；凭据在事件库中只存哈希摘要；控制面接口带令牌与 Origin 校验；界面支持中英双语与深浅主题。

---

## 🛠️ 1 分钟极速接入

只需将你工具中的 **API Base URL** 指向 Maskit 对应的本地端口即可！
> 默认端口映射：OpenAI 协议 `http://127.0.0.1:18701/v1` ｜ DeepSeek 协议 `http://127.0.0.1:18702/v1` ｜ Anthropic 协议 `http://127.0.0.1:18703` ｜ Gemini 公开 API `http://127.0.0.1:18704`

> CLI 代理接入通道、文件脱敏工作台、Docker 共享网关与占位符 Skill 包见上方「核心亮点 · 第 4 条」。下面是 5 种最常见的客户端接入方式。

### 1. Cursor
打开 Cursor → `Settings` → `Models`：
- **OpenAI Base URL**：`http://127.0.0.1:18701/v1`
- 填入你的真实 API Key（Maskit 在本地安全转发给上游服务）。

### 2. Claude Code
在 **[cc-switch](https://github.com/farion1231/cc-switch)** 中将渠道 Base URL 改为 `http://127.0.0.1:18703`，或直接通过终端环境变量启动：
```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:18703"
claude
```

### 3. CLI / 环境变量（Codex / Pi / Aider 等）
```bash
# Linux / macOS
export OPENAI_BASE_URL="http://127.0.0.1:18701/v1"
export OPENAI_API_KEY="your-api-key"

# Windows PowerShell
$env:OPENAI_BASE_URL = "http://127.0.0.1:18701/v1"
$env:OPENAI_API_KEY = "your-api-key"
```

### 4. 代码调用（Python / LangChain）
```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:18701/v1", api_key="your-api-key")

# 正常调用，全链路自动本地打码与流式还原
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "排查数据库连接：mysql://root:Pass123@192.168.1.100:3306"}]
)
print(response.choices[0].message.content)
```

### 5. 浏览器扩展（ChatGPT / Claude / DeepSeek 网页版）
从 [Releases](https://github.com/xiaYuTian11/maskit/releases/latest) 下载 `Maskit_<版本>_extension.zip`，在浏览器扩展管理页开启「开发者模式」并加载解压目录，在桌面端开启扩展联动并填入令牌即可无感打码。

---

## 📸 功能界面概览

| 控制台概览 (Dashboard) | 客户端多端口管理 (Clients) |
|:---:|:---:|
| ![控制台概览](docs/screenshots/dashboard.png) | ![客户端管理](docs/screenshots/clients.png) |
| **实时拦截日志 (Logs)** | **敏感词库与正则 (Words)** |
| ![拦截日志](docs/screenshots/logs.png) | ![敏感词库](docs/screenshots/words.png) |
| **数据统计与成本看板 (Stats)** | **安全审计中心 (Audit)** |
| ![数据统计](docs/screenshots/stats.png) | ![安全审计中心](docs/screenshots/audit.png) |

---

## ❤️ 赞助支持

如果 Data Maskit 帮你省下了一些麻烦，可以自愿赞助作者。

**赞助纯属自愿，不构成任何服务对价，也不解锁任何功能。**

| 微信支付 | 支付宝 |
|:---:|:---:|
| <img src="frontend/public/sponsor/wechat.png" width="180" alt="微信支付收款码" /> | <img src="frontend/public/sponsor/alipay.png" width="180" alt="支付宝收款码" /> |

> 收款码仅用于接受自愿赞助；企业商用与私有化部署请通过 [GitHub Issues](https://github.com/xiaYuTian11/maskit/issues) 联系作者。

---

## 🙏 支持者

感谢每一位支持过这个项目的人。**名单只写昵称、不写金额**，按首次支持时间排列。

> 暂无 —— 第一位支持者出现后更新。赞助后到 [GitHub Issues](https://github.com/xiaYuTian11/maskit/issues) 留一句昵称即可上榜（也可以选择匿名）。

---

## 🤝 参与贡献与社区

欢迎提交 Issue 与 Pull Request！请查阅 [CONTRIBUTING.md](CONTRIBUTING.md) 了解开发规范与门禁流程。

- **GitHub Issues**：[问题反馈与功能建议](https://github.com/xiaYuTian11/maskit/issues)
- **开源协议**：本项目基于 [AGPL-3.0 License](LICENSE) 开源。
