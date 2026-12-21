<!-- @guard G732 The top-level heading slots must match between README.md and README_EN.md one for one; editing a section means editing both files. -->
<!-- @guard G734 Every <details> needs a matching </details>: an unclosed one swallows the rest of the page into the collapsed area and GitHub renders it without any error. -->
<p align="center">
  <img src="frontend/public/favicon.svg" width="96" height="96" alt="Maskit Logo" />
</p>

<h1 align="center">Data Maskit</h1>

<p align="center">
  <strong>Local Privacy Masking & Real-Time Restoration Gateway for LLMs · Multi-Protocol & Multi-Entry · OCR Image/Document Redaction · Local NER · Security Audit · 100% Local & Zero Telemetry</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-blue.svg" alt="License: AGPL-3.0"></a>
  <a href="https://github.com/xiaYuTian11/maskit/releases/latest"><img src="https://img.shields.io/github/v/release/xiaYuTian11/maskit?color=green&label=Release" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Docker-blueviolet" alt="Cross Platform">
  <img src="https://img.shields.io/badge/Privacy-100%25%20Local%20%26%20Zero%20Egress-success" alt="100% Local">
</p>

<p align="center">
  <strong>English Documentation</strong> ｜ <a href="README.md">简体中文</a>
</p>

---

## 💡 Why Maskit?

When using **Cursor, Claude Code, Codex, ChatGPT, or AI coding assistants**, confidential data is often silently sent to external cloud providers:

- 🔑 **Code Credentials & Secrets**: `sk-proj-...`, `ghp_...`, Cloud AccessKeys, JWTs, PEM private keys;
- 🌐 **Internal Infrastructure**: Database strings (`mysql://root:pass@192.168.1.50:3306/db`), private IPs, internal domains;
- 👤 **Business Privacy (PII)**: Phone numbers, ID numbers, personal names, emails, credit cards, codenames;
- 🖼️ **Screenshots & Attachments**: Error screenshots, ID badges, images embedded in Word / PPT, scanned PDFs — **visually exposed yet invisible to standard regex**.

**Maskit's Mission**: A zero-overhead local privacy gateway between your developer tools and external LLMs — **mask secrets into structured tokens (and black out sensitive pixels) before egress, then restore them in real-time typewriter stream as answers arrive!**

---

## 🔄 How It Works: Real-World Comparison

<p align="center">
  <img src="docs/architecture-en.svg" alt="Data Maskit Architecture" width="100%" />
</p>

| Stage | Example Content | Practical Effect |
|---|---|---|
| **What You Typed** | `Connect to DB: mysql://root:Pass123@192.168.1.50:3306/db, contact Alice 13800138000` | Contains real DB credentials and telephone numbers |
| **What LLM Receives** | `Connect to DB: {{CONNSTR_zkpmqx}}, contact {{TERM_fnqtsw}} {{PHONE_bcdfgh}}` | Sensitive data replaced; **external model never sees raw secrets** |
| **What LLM Answers** | `Check connectivity for {{CONNSTR_zkpmqx}} and verify permissions with {{TERM_fnqtsw}}` | Model reasons, plans, and writes code naturally using placeholders |
| **What You Actually See** | `Check connectivity for mysql://root:Pass123@192.168.1.50:3306/db and verify permissions with Alice` | **Restored in real-time typewriter stream with zero workflow disruption!** |

<details>
<summary><b>🔍 Click to expand: View real-world masking & restoration dialog screenshot (with CoT & highlight mode)</b></summary>
<br />
<p align="center">
  <img src="docs/screenshots/event-detail.png" alt="Real Masking & Restoration Details" width="85%" />
</p>
</details>

---

## 🚀 Download & Installation

<!-- @guard G731 This section must directly follow "How It Works" and stay above "Key Highlights": visitors should see where to download on their first screen. -->
<!-- @guard G733 None of the five integration paths or six screenshot references may be lost. -->

> 📦 **Get it now**: download the installer for your platform from **[GitHub Releases](https://github.com/xiaYuTian11/maskit/releases/latest)**.

| Platform | Artifact | Notes |
| :--- | :--- | :--- |
| **Windows** | `Maskit_<version>_x64-setup.exe` | Tray resident, Minisign-signed auto-updates |
| **macOS (Apple Silicon)** | `Maskit_<version>_aarch64.dmg` | Drag to Applications |
| **Linux** | `.deb` / `.AppImage` | x86_64 and aarch64 |
| **Docker** | `ghcr.io/xiayutian11/maskit:latest` | amd64 / arm64, embedded Web Console |

**macOS Gatekeeper notice**: if prompted about an unidentified developer, right-click and choose "Open", or run `xattr -cr /Applications/Maskit.app`.

### 🧪 Stable and Beta updates

Only stable updates are checked by default. Enable “Include Beta pre-releases” in Settings → About & Updates to opt in. Turning it off stops Beta checks without automatically downgrading. Beta uses its own update manifest and never replaces the stable manifest or Docker `latest` tag.

Beta is intended for testers, not a direct replacement for a team's stable gateway. Choose a Release explicitly marked as a prerelease for manual downloads, and pin Docker tests to a full Beta version tag rather than `latest`. To roll back, opt out and manually reinstall the previous stable release, keeping a backup of the local data directory.

---

### 🐳 Docker Private Gateway (Teams & NAS)

```bash
docker run -d --name maskit --restart unless-stopped \
  -p 127.0.0.1:5801:5801 -p 127.0.0.1:18701:18701 \
  -p 127.0.0.1:18702:18702 -p 127.0.0.1:18703:18703 \
  -p 127.0.0.1:18704-18711:18704-18711 \
  -v maskit_data:/data ghcr.io/xiayutian11/maskit:latest
```
Open `http://127.0.0.1:5801` to access the management dashboard.

<details>
<summary><b>🔧 Click to expand: Build from Source & Local Development</b></summary>
<br />

#### Prerequisites
- Python 3.13+
- Node.js 20+
- Rust 1.80+ (if compiling the desktop shell)
- PowerShell 7+ (run Windows packaging scripts with `pwsh`)

#### Quick Run
```bash
git clone https://github.com/xiaYuTian11/maskit.git
cd maskit
pip install -r requirements.txt
cd frontend && npm install && npm run build && cd ..
python engine/panel.py     # default port 5801
```
</details>

<details>
<summary><b>🛡️ Click to expand: Security Boundaries & Advanced Notes</b></summary>
<br />

1. **Reasoning Traces (Thinking Blocks)**: Anthropic signed thinking blocks are passed unmasked to preserve signature validity (preventing HTTP 400 conversation breaks); unsigned body and other model reasoning traces are masked and restored as usual;
2. **Multimodal Masking Behavior**: Image redaction applies physical pixel coverage; external models cannot reconstruct masked secrets;
3. **Command Interception Scope**: Acts as a secondary safety net inspecting plaintext high-risk shell commands (e.g. `rm -rf /`, `DROP DATABASE`), logged or blocked only when configured;
4. **Log Privacy Levels**: Supports "Minimal (no plaintext stored)", "Local Detailed", and "15-minute diagnostic" modes; credentials are only ever stored as hash digests.
</details>

---

## ✨ Key Highlights

### 🛡️ 1. Text Masking: 22 Built-in Rules + Custom Wordlists
- **22 built-in rules, low false positives out of the box**: API Key, bank card, DB connection string, email, ID card, landline, mobile phone, and organization names are on by default; 14 additional rules (PEM private keys, JWT, cloud AccessKeys, private/public IPs, license plates, MAC, IBAN, unified social credit codes, and more) can be enabled with one click;
- **Custom wordlists & `re:` regex**: tag-grouped dictionary for proprietary terms, names, and codenames with per-entry toggles, whole-word matching, and `re:` regex words; Secret prefixes (`sk-`, `ghp_`, `hf_`…) are configurable, and each built-in rule can be toggled individually to keep directory names and version numbers intact;
- **Three actions per built-in rule**: Mask (default — replace with a placeholder) / Warn only (leave the text as written — unsafe, for observing false positives) / Block (mask and reject the request);
- **Stable across turns**: the same value reuses the same placeholder throughout a conversation (e.g. `{{PHONE_bcdfgh}}`), preserving model reasoning and prompt cache; 6-consonant random suffixes discourage arithmetic rewriting of placeholders;
- **Local playground**: paste any text in the panel to see the masked output, placeholder map, and round-trip restoration — no upstream call, no API key needed.

### 🧠 2. Local Semantic Recognition (NER)
- **Two offline models**: built-in Chinese NER (~98 MB, names, organizations, addresses — ready out of the box) and AstrLink Guard (~36 MB, mixed EN/ZH text, code snippets, English addresses — download on demand), both running locally on CPU via ONNX Runtime;
- **Dedicated Semantic NER page**: compare, switch and download models; inspect runtime status, degradation counters, cache hit rate, and the effective budget in one place;
- **Controllable boundaries**: per-request budget, strict mode (block when semantic detection is incomplete), and custom “name field labels” (e.g. tenant / insured / cardholder — short names right after them are no longer skipped); timeouts, skips, and degradations are always counted, never silent.

### 🔌 3. Full-Protocol, Streaming & Long-Lived Connection Takeover
- **Broad protocol coverage**: OpenAI Chat / Completions / Responses / Assistants, Anthropic Messages (including `count_tokens`), Google Gemini, plus native streams from DashScope, iFlytek Spark, ERNIE, Cohere and more;
- **Millisecond SSE stream restoration**: event-by-event incremental restoration with cross-chunk buffering keeps the native typewriter feel; tool call arguments are restored too, so agents execute with real values;
- **Per-frame WebSocket takeover**: Responses long-lived connections (`response.create` / `response.steer` / `response.cancel`) are masked and restored frame by frame; background task polling results are restored as well;
- **Read-only signed thinking blocks**: Anthropic signed thinking / redacted_thinking blocks are neither scanned nor restored, keeping signatures intact; other reasoning content, body text and tool arguments are processed as usual.

### 🧭 4. Multiple Access Paths — Pick What Fits
| Access path | Best for | How it works |
|---|---|---|
| **Multi-port reverse proxy (default)** | Any client with a configurable Base URL: Cursor, Claude Code, Codex, Pi, OpenCode… | Create one local-port card per upstream in Clients and copy its Base URL; 11 provider presets built in (OpenAI, Anthropic, Gemini, DeepSeek, Qwen, Kimi, GLM, Volcengine Ark, Hunyuan, Qianfan, SiliconFlow) |
| **Explicit proxy / local capture** | Tools that cannot change their Base URL | Switch capture mode under Settings → Advanced between reverse proxy, explicit proxy, and local capture |
| **CLI proxy access channel (Beta)** | Official CLIs that cannot change Base URL (Antigravity / agy, Claude Code, Codex) | One click on CLI Proxy Access generates a scoped CLI wrapper and combined CA bundle; affects only that tool, leaves the system proxy untouched, restores on disable, and requires account-risk confirmation before every enable |
| **Browser extension (Chrome / Edge)** | ChatGPT, Claude, DeepSeek web apps | The extension routes web requests through the local engine; chats and uploaded documents are masked and restored in stream |
| **File Workbench** | Word / PPT / Excel / text / PDF / image files | Scan locally → confirm replacements one by one → download masked copies (see item 5) |
| **Docker / LAN** | Team, NAS, or server-shared gateways | Embedded Web Console, multi-arch images, access-token protection, and LAN binding |
| **Placeholder Skill bundle** | Coding assistants such as Claude Code / Cursor / Codex | Download from the Clients page so models treat placeholders as opaque markers: never invent, split, or replace them |

<details>
<summary><b>📡 Click to expand: CLI proxy access channel (Beta, off by default)</b></summary>
<br />

> **⚠️ Account risk notice**: Intercepting TLS on an official CLI's HTTPS traffic for masking/restoration may violate upstream terms or trigger fraud controls, including rate limits or account suspension. Every enable requires a risk-confirmation dialog with no "don't ask again" option; enabling is your own decision and you assume all risks. Maskit does not guarantee account safety and is not liable for suspension, throttling, charges, or data loss.

- The first release provides three client tabs: Antigravity (agy), Claude Code, and Codex (all disabled by default; existing enabled agy configs are preserved). Enabling the feature on the page only configures access; **the top-right switch starts or pauses all proxy channels together**. There is no second start/stop entry point.
- The dedicated listener defaults to `127.0.0.1:5803` (an unused high port can be configured through `subscription_proxy.port`). The existing explicit `5802`, reverse ports, LAN binding, and egress are unchanged. Port or egress failures affect only the subscription channel and have separate error reporting.
- Confirmed, local CLI wrappers or target-process environments provide the proxy and combined CA bundle. `NO_PROXY` is preserved with loopback entries appended instead of overwritten; Claude Code / Codex do not receive `ALL_PROXY` (Codex also keeps `CODEX_CA_CERTIFICATE`). Windows writes both `.cmd` and `.ps1` wrappers; PowerShell resolves `.ps1` first so prompts with double quotes or line breaks are preserved. System proxy, system-level PATH, system trust stores, and third-party global configuration are untouched. Do not export these variables into general-purpose shells or system environments.
- For Claude Code, remove `ANTHROPIC_BASE_URL` from `~/.claude/settings.json` and your shell; copy the scoped environment snippet from Advanced Settings into background sessions (`claude agents` / `--bg`). For Codex, check `OPENAI_BASE_URL` and addresses in `~/.codex/config.toml`; API-key traffic to `api.openai.com` should prefer the reverse-proxy channel in Clients (no TLS interception or account risk).
- Settings persist across restarts. App restarts follow Auto-start Proxy; automatic access after a computer reboot also requires Launch at Startup. No separate channel start is needed. Pausing explicitly rejects requests; quitting leaves no background proxy, and disabling restores backed-up CLI files. Restoring an older config backup that had the channel enabled strips the enabled state and asks for risk confirmation again.
- Local engines on Windows, Linux, and macOS can use this channel in reverse or explicit mode. Beta does not enable it alongside local transparent capture, avoiding re-interception of the new child process and global-network side effects. **One-click CLI proxy access is not yet supported for Docker or remote panels**: container loopback addresses and certificate paths are not host paths. Do not publish this listener or expose it publicly. Existing reverse-proxy and browser-extension access remain available there.
- Users of the experimental shared `5802` wrappers must first disable and restore them, then enable again to generate fresh wrappers. See `SECURITY.md` for signed reasoning, images, and protocol limits. Beta does not imply every client/platform has passed real-device certification.
</details>

### 🖼️ 5. On-Device Multimodal Redaction (OCR Entity-Level Physical Masking)
- **Universal multi-format coverage**: terminal screenshots, images and documents uploaded through the browser extension, Word (`.docx`) embedded pictures, and scanned/vector PDF pages;
- **Entity-level precise redaction**: only sensitive strings (phones, ID numbers, emails…) are blacked out while **structural labels like "Name:", "Phone:", "Dept:" stay intact** so models still understand the layout;
- **PDF text-layer sanitization**: sensitive pages are rasterized and masked with their hidden text layers stripped (no copy-paste leaks); clean pages keep crisp vector text; document metadata, annotations, form values, bookmarks, and text attachments are scanned as well;
- **Tile-level degradation**: long screenshots are recognized in tiles; only the unreadable strip is covered, and an unreadable image becomes a short "image omitted" notice; failure policy selectable among `tile` / `whole` / `placeholder` / `block`;
- **Optional local OCR engine**: RapidOCR + ONNX Runtime installed on demand with automatic verification and rollback, loopback-only by default; masking is physical and **not restorable**;
- **File Workbench**: drop Word / PowerPoint / Excel / plain text / PDF / images for local scanning; review and replace findings one by one, with rectangle and brush tools for PDFs and images; results download via one-time links, same page on desktop and Docker, history stores only masked file names and counters.

### 🕵️ 6. Security Audit Center (Response-Side Threat Detection)
- **7 audit signals**: S1 error leak, S2 identity swap (requested vs. returned model mismatch), S3 tool-call rewrite, S4 SSE anomaly, S6 response poisoning, S7 cross-request pollution, S9 dangerous action;
- **Passive audit + active probing**: passive audit derives signals from live traffic; active probes issue isolated verification requests on demand (severity threshold configurable); three audit tiers: Clean record (default) / Record more / Strict guard;
- **Risky-action timeline**: flags destructive commands such as root deletion, disk formatting, database drops, and fork bombs; records by default, with optional per-channel response blocking and a command allowlist;
- The Audit Center is an observation and defense layer independent of masking: it neither replaces masking rules nor alters the masking pipeline.

### 📊 7. Observability, Statistics & Cost Overview
- **Intercept logs**: per-request masked / restored / passed / blocked / error events and details (with CoT reasoning analysis and live highlight comparison); noise (pass-through, skips) hidden by default with one-click expansion;
- **Pre-egress re-check**: re-scans the masked request for any residual original values; blocks or records according to configuration, and logs when a check is skipped for budget;
- **Statistics & cost**: request, mask, and restore counts, alert and audit trends, token usage and cost estimates (built-in price table + online catalog sync + custom overrides);
- **Three log privacy modes**: Minimal (no plaintext on disk) / Local detailed / 15-minute diagnostic; credentials are always stored as hashes only; diagnostic bundles are generated locally and previewable before sharing.

### 🔧 8. High Availability & Safety Nets
- **Fail-closed circuit breaker**: pipeline errors return 503 and oversized bodies return 413 — a request that may be unmasked is never allowed to leave; strict mode also blocks incomplete semantic detection;
- **Three stop modes**: when the proxy is stopped, choose between error response, plaintext direct fallback (never lose connectivity), or hard block;
- **No self-signed root CA needed**: the default reverse-proxy architecture requires no OS-level CA import; the subscription channel uses a scoped CLI wrapper and combined CA bundle without touching the system trust store;
- **Upstream connection optimizations**: opt-in per-upstream process-level connection pooling (reuses TCP + TLS handshakes), connect/handshake budgets, and a response-stream idle guard (trips only after 120 s with no bytes, so long generations are untouched);
- **Automatic config backup & rollback**: every save is backed up, the latest 10 are kept, rollback in one click;
- **100% local & zero telemetry**: no telemetry, tracking, or cloud reporting; credentials stored as hash digests only; control-plane APIs enforce token and Origin checks; UI supports Chinese/English and light/dark themes.

---

## 🛠️ 1-Minute Quick Start

Simply point your tool's **API Base URL** to Maskit's local port:
> Default ports: OpenAI protocol `http://127.0.0.1:18701/v1` ｜ DeepSeek protocol `http://127.0.0.1:18702/v1` ｜ Anthropic protocol `http://127.0.0.1:18703` ｜ Gemini public API `http://127.0.0.1:18704`

> For the CLI proxy access channel, File Workbench, Docker shared gateway, and Placeholder Skill bundle, see item 4 of Key Highlights above. Below are the 5 most common client setups.

### 1. Cursor
Open Cursor → `Settings` → `Models`:
- **OpenAI Base URL**: `http://127.0.0.1:18701/v1`
- Enter your API Key (Maskit forwards it securely to upstream providers).

### 2. Claude Code
In **[cc-switch](https://github.com/farion1231/cc-switch)**, change the channel Base URL to `http://127.0.0.1:18703`, or launch via terminal:
```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:18703"
claude
```

### 3. CLI / Environment Variables (Codex, Pi, Aider)
```bash
# Linux / macOS
export OPENAI_BASE_URL="http://127.0.0.1:18701/v1"
export OPENAI_API_KEY="your-api-key"

# Windows PowerShell
$env:OPENAI_BASE_URL = "http://127.0.0.1:18701/v1"
$env:OPENAI_API_KEY = "your-api-key"
```

### 4. SDK Integration (Python / LangChain)
```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:18701/v1", api_key="your-api-key")

# Standard call: automatically masked and restored in stream
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Connect to DB: mysql://root:Pass123@192.168.1.100:3306"}]
)
print(response.choices[0].message.content)
```

### 5. Browser Extension (Web AI)
Download `Maskit_<version>_extension.zip` from [Releases](https://github.com/xiaYuTian11/maskit/releases/latest), enable "Developer mode" in `chrome://extensions`, load the unpacked directory, and enable the extension bridge in Maskit Settings.

---

## 📸 Interface Preview

| Dashboard Overview | Client Port Management |
|:---:|:---:|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Clients](docs/screenshots/clients.png) |
| **Real-time Logs** | **Custom Words & Regex** |
| ![Logs](docs/screenshots/logs.png) | ![Words](docs/screenshots/words.png) |
| **Stats & Token Costs** | **Security Audit Center** |
| ![Stats](docs/screenshots/stats.png) | ![Audit](docs/screenshots/audit.png) |

---

## ❤️ Sponsor

If Data Maskit saved you some trouble, you can voluntarily support the author.

**Sponsoring is entirely voluntary, constitutes no consideration for any service, and unlocks no features.**

| WeChat Pay | Alipay |
|:---:|:---:|
| <img src="frontend/public/sponsor/wechat.png" width="180" alt="WeChat Pay QR code" /> | <img src="frontend/public/sponsor/alipay.png" width="180" alt="Alipay QR code" /> |

> These QR codes are only for voluntary sponsorship. For commercial licensing or on-premise deployment, please reach the author via [GitHub Issues](https://github.com/xiaYuTian11/maskit/issues).

---

## 🙏 Supporters

Thanks to everyone who has supported this project. **Names only, no amounts**, ordered by first support date.

> None yet — updated as soon as the first supporter appears. After sponsoring, leave your nickname on [GitHub Issues](https://github.com/xiaYuTian11/maskit/issues) to be listed (anonymity is fine too).

---

## 🤝 Contributing & Community

Issues and Pull Requests are warmly welcome! Please review [CONTRIBUTING.md](CONTRIBUTING.md) for workflow details.

- **GitHub Issues**: [Bug Reports & Suggestions](https://github.com/xiaYuTian11/maskit/issues)
- **License**: Released under the [AGPL-3.0 License](LICENSE).
