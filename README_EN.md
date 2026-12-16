<!-- @guard G732 The top-level heading slots must match between README.md and README_EN.md one for one; editing a section means editing both files. -->
<!-- @guard G734 Every <details> needs a matching </details>: an unclosed one swallows the rest of the page into the collapsed area and GitHub renders it without any error. -->
<p align="center">
  <img src="frontend/public/favicon.svg" width="96" height="96" alt="Maskit Logo" />
</p>

<h1 align="center">Data Maskit</h1>

<p align="center">
  <strong>Local Privacy Masking & Real-Time Restoration Gateway for LLMs · Physical Redaction + Seamless Stream Restoration · 100% Local & Zero Telemetry</strong>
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

### 🛡️ 1. Deep Text Masking & Multi-turn Consistency
- **21 Built-in Scanner Rules**: Core privacy & credentials (API Key, bank card, DB connection string, email, ID card, landline, phone) enabled by default; 14 additional rules (PEM keys, JWT, cloud AccessKeys, IP addresses) available with one click;
- **Custom Wordlists & Regex**: Categorized dictionary management for proprietary terms, codenames, and custom regex;
- **Sliding-window Placeholder Reuse**: Placeholders stay identical across long conversations. "Alice" receives the same token in turn 1 and turn 20, preserving model reasoning consistency;
- **Local AI Entity Recognition (NER)**: Lightweight on-device ONNX model detects unstructured Chinese names, organizations, and addresses.

### Official subscription access (Beta, disabled by default)

- For official subscription clients that cannot change their Base URL. Enabling the feature on the subscription page only configures access; **the top-right switch starts or pauses all proxy channels together**. There is no second start/stop entry point.
- The dedicated listener defaults to `127.0.0.1:5803` (an unused high port can be configured through `subscription_proxy.port`). The existing explicit `5802`, reverse ports, LAN binding, and egress are unchanged. Port or egress failures affect only the subscription channel and have separate error reporting.
- Confirmed, local CLI wrappers or target-process environments provide the proxy and combined CA bundle. System proxy, system trust stores, and third-party global configuration are untouched. Do not export these variables into general-purpose shells or system environments.
- Settings persist across restarts. App restarts follow Auto-start Proxy; automatic access after a computer reboot also requires Launch at Startup. No separate subscription start is needed. Pausing explicitly rejects requests; quitting leaves no background proxy, and disabling restores backed-up CLI files.
- Local engines on Windows, Linux, and macOS can use this channel in reverse or explicit mode. Beta does not enable it alongside local transparent capture, avoiding re-interception of the new child process and global-network side effects. **One-click subscription access is not yet supported for Docker or remote panels**: container loopback addresses and certificate paths are not host paths. Do not publish this listener or expose it publicly. Existing reverse-proxy and browser-extension access remain available there.
- Users of the experimental shared `5802` wrappers must first disable and restore them, then enable again to generate fresh wrappers. See `SECURITY.md` for signed reasoning, images, and protocol limits. Beta does not imply every client/platform has passed real-device certification.

### 🖼️ 2. On-Device Multimodal Masking (OCR Entity-Level Redaction)
- **Universal Multi-Format Coverage**: Chat screenshots, browser extension uploads, Word (`.docx`) embedded pictures, and scanned/vector PDF pages;
- **Entity-Level Precise Redaction**: Targets only sensitive strings with physical blacked-out pixel masking, **leaving structural labels (e.g. "Name:", "Phone:", "Dept:") intact** so models understand layouts;
- **PDF Text Layer Sanitization**: Sensitive PDF pages are rasterized and masked, while underlying invisible text layers are stripped (preventing copy-paste leaks). Clean pages retain crisp vector text;
- **Physical & Non-Restorable by Design**: Images are permanently masked before upload (models cannot answer with secrets they never saw); uses an optional, on-demand **RapidOCR + ONNX Runtime** local engine with sha256 verification.

### 🌐 3. Universal Developer Tool Compatibility
- **All Coding Assistants**: Cursor, Claude Code, Codex, Pi, OpenCode, Aider, and any tool/SDK supporting custom Base URLs;
- **Browser Extension (Chrome / Edge)**: Seamless privacy masking and typewriter stream restoration for ChatGPT, Claude, and DeepSeek web versions, including direct attachment masking;
- **Millisecond SSE Stream Takeover**: Incremental chunk-by-chunk token reassembly preserves native typewriter responsiveness without lag.

### 🔒 4. 100% Local Processing & High Availability
- **No Untrusted Root CA Required**: Standard local reverse proxy architecture avoids installing self-signed root certificates;
- **Pause Fallback**: While the app is running, pausing the existing proxy defaults to plaintext direct forwarding (explicit rejection is configurable). Quitting closes all listeners. Paused subscription requests are always blocked, never silently sent unmasked;
- **Zero Telemetry & Compliance**: Runs 100% locally with zero external telemetry or user tracking; credentials are saved as hashes only.

### 📄 5. File Workbench (Word / PDF / Images / Text)
- **On-device scan, review and edit**: drop in Word, PowerPoint, Excel, plain text, PDF, or images; findings can be replaced or kept one by one, and history stores only masked file names and counters;
- **Visual redaction**: page-by-page preview for PDFs and images with rectangle and brush tools; sensitive pages are rasterized so text cannot be copied, while clean pages stay untouched where possible;
- **Controlled output**: unscanned embedded objects are stripped by default, PDF document info can be cleared, and the result downloads through a one-time link on both desktop and Docker.

---

## 🛠️ 1-Minute Quick Start

Simply point your tool's **API Base URL** to Maskit's local port:
> Default ports: OpenAI protocol `http://127.0.0.1:18701/v1` ｜ DeepSeek protocol `http://127.0.0.1:18702/v1` ｜ Anthropic protocol `http://127.0.0.1:18703` ｜ Gemini public API `http://127.0.0.1:18704`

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
