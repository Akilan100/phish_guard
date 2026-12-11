<div align="center">

<picture>
  <img src="assets/readme/hero.svg" alt="PhishGuard Lite — Detect. Explain. Protect." width="100%">
</picture>

<br>

<img src="assets/readme/status-pipeline.svg" alt="Illustrative 6-stage PhishGuard Lite inspection pipeline" width="84%">

<br><br>

<img src="assets/readme/badge-version.svg" alt="Version 2.0.0-rc.1">
<img src="assets/readme/badge-mv3.svg" alt="Manifest V3">
<img src="assets/readme/badge-offline.svg" alt="Core Engine 100% Offline">
<img src="assets/readme/badge-deps.svg" alt="Zero Runtime Dependencies">
<img src="assets/readme/badge-tests.svg" alt="314 Named + 5 Benchmark + Legacy Tests Passed">
<img src="assets/readme/badge-browser.svg" alt="Verified on Chrome 156 Linux">
<img src="assets/readme/badge-license.svg" alt="PSL License MPL-2.0">

<br><br>

**DETECT. EXPLAIN. PROTECT.**<br>
<sub>Privacy-first local phishing detection, Public Suffix List domain analysis, and signed threat blocking for Chromium browsers.</sub>

<br><br>

[Overview](#overview) · [Features](#features) · [Demo](#demo) · [Architecture](#architecture) · [Detection Engine](#detection-engine) · [Installation](#installation) · [Configuration](#configuration)<br>
[Threat Intelligence](#threat-intelligence) · [AI Integration](#ai-integration) · [Benchmarks](#benchmarks) · [Security](#security--privacy) · [Development](#development--testing) · [Roadmap](#roadmap) · [License](#license--author)

</div>

---

## Overview

**PhishGuard Lite** (`v2.0.0-rc.1`) is a Manifest V3 browser extension built for **local-first hyperlink inspection**, **explainable risk scoring**, and **verified malicious navigation prevention**.

### Why PhishGuard Lite?

Conventional browser warnings are often binary and opaque—either a page is silently loaded or blocked without explaining *why*. Meanwhile, cloud-based URL scanners frequently transmit every hovered or visited URL to third-party servers, creating privacy exposure and network latency.

PhishGuard Lite separates four distinct security responsibilities:

| Layer | Responsibility | Execution Boundary |
| --- | --- | --- |
| **Heuristic Risk Detection** | Inspects URL structure, PSL registrable boundaries, brand impersonation, Unicode confusables, redirects, and link-text claims (`0–100` score). | **100% Local / Offline** |
| **Known-Threat Matching** | Matches URLs, hostnames, domains, and path scopes against an operator-installed, ECDSA P-256 signed threat database. | **Local Store** (optional HTTPS updates) |
| **Active Navigation Protection** | Enforces `Monitor`, `Balanced`, or `Strict` policies via same-tab activation guards and `declarativeNetRequest` main-frame session rules. | **Local Browser Policy** |
| **AI Explanations** *(Optional)* | Summarizes up to two already-observed signal IDs using Chrome's on-device Prompt API, a loopback server, or an opt-in HTTPS endpoint. | **Disabled by Default** (no URLs sent) |

> **Important Distinction:** Heuristic risk scores (`0–100`) measure structural and contextual risk indicators—they are **not** statistical phishing probabilities, and a `Low risk` score does not guarantee a site is legitimate. Only independently verified, cryptographically signed threat entries trigger automatic `declarativeNetRequest` blocks.

---

## Features

### Link Inspection & Accessibility
- **Hover & Keyboard-Focus Analysis:** Scores `a[href]` elements on mouseover and keyboard `focusin`, including links inside open Shadow DOM roots via `composedPath()`.
- **Shadow-Isolated On-Page Badge:** Renders `#pg-lite` inside an isolated shadow tree with text-only DOM assignment (`textContent`) to prevent host CSS interference or markup injection.
- **Manual URL Scanner:** Inspects pasted URLs, bare hostnames, or IPv6 literals directly in the extension popup without opening the destination.

### Deterministic Heuristic Engine (32 Signal IDs)
- **Public Suffix List (PSL) Resolution:** Distinguishes ICANN suffixes from private/shared hosting namespaces (e.g., `github.io`, `ngrok-free.app`) using a bundled MPL-2.0 PSL snapshot (`src/core/psl.js`).
- **Brand & Lookalike Detection:** Detects brand impersonation in domains/subdomains, leetspeak/glyph substitutions (`0→o`, `1→l`, `rn→m`, Cyrillic/Greek homoglyphs), and single-edit typosquatting.
- **Obfuscation & Redirect Inspection:** Flags `userinfo_spoof` (`user:pass@`), percent-encoded hostnames/paths, hidden bidi/zero-width formatting characters, and nested cross-site redirect parameters (bounded up to depth 2).
- **Contextual Link-Claim Analysis:** Compares visible anchor text against the resolved destination site (`link_host_mismatch`, `link_brand_mismatch`).

### Protection & Threat Intelligence
- **Three Protection Modes:** `Monitor` (advisory only), `Balanced` (blocks verified threats, warns on heuristics), and `Strict` (blocks verified threats + requires confirmation on high-risk heuristic links).
- **Exact-Host Temporary Exceptions:** Suppresses hover/focus heuristic badges for a chosen hostname (`1 hour`, `24 hours`, or `7 days`; max 50 entries) while keeping verified threat blocks active.
- **Signed Threat Store & DNR Blocking:** Validates ECDSA P-256 signatures, SHA-256 digests, sequence numbers (anti-rollback), and expiry windows before syncing main-frame `declarativeNetRequest` session rules.

### Optional & Configurable Capabilities
- **Optional AI Explanations** *(Disabled by default)*: Supports Chrome on-device Prompt API, local loopback OpenAI-compatible servers (e.g., Ollama), or opt-in external HTTPS `/chat/completions` endpoints.
- **Theme & Local Statistics:** Supports `System`, `Light`, and `Dark` themes, local scan/protection counters, and full factory reset.

---

## Demo

<div align="center">
  <img src="assets/readme/demo.gif" alt="PhishGuard Lite workflow demonstration showing hover badges, manual scanner, evidence breakdown, and verified threat blocking" width="800">
  <br>
  <sub>Real Chrome 156 capture using controlled local loopback fixtures and synthetic URLs.</sub>
</div>

<br>

### Real Extension Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/readme/low-risk.webp" alt="Low-risk hover badge" width="100%">
      <br><sub><b>Low Risk Hover Badge (0/100)</b> — Canonical hostname &amp; local analysis</sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/readme/suspicious.webp" alt="Suspicious hover badge" width="100%">
      <br><sub><b>Suspicious Hover Badge (35/100)</b> — Amber warning with evidence</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="assets/readme/high-risk.webp" alt="High-risk hover badge" width="100%">
      <br><sub><b>High Risk Hover Badge (100/100)</b> — Brand + tunnel host detection</sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/readme/blocked.webp" alt="Verified threat navigation warning" width="100%">
      <br><sub><b>Verified Threat Interstitial</b> — Synthetic loopback threat block (no override)</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="33%">
      <img src="assets/readme/popup.webp" alt="Extension popup" width="100%">
      <br><sub><b>Popup</b> — Mode, stats &amp; offline status</sub>
    </td>
    <td align="center" width="33%">
      <img src="assets/readme/scanner.webp" alt="Manual URL scanner" width="100%">
      <br><sub><b>Manual Scanner</b> — Local URL inspection</sub>
    </td>
    <td align="center" width="33%">
      <img src="assets/readme/detailed-risk.webp" alt="Detailed evidence breakdown" width="100%">
      <br><sub><b>Evidence Breakdown</b> — Point contributions</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="33%">
      <img src="assets/readme/threat-intel.webp" alt="Threat intelligence settings" width="100%">
      <br><sub><b>Threat Intelligence</b> — Signed DB status</sub>
    </td>
    <td align="center" width="33%">
      <img src="assets/readme/ai-analysis.webp" alt="AI explanation interface" width="100%">
      <br><sub><b>Optional AI Summary</b> — Verified on mocked fixture</sub>
    </td>
    <td align="center" width="33%">
      <img src="assets/readme/settings.webp" alt="Extension settings page in dark mode" width="100%">
      <br><sub><b>Settings (Dark)</b> — Policy, trust &amp; reset</sub>
    </td>
  </tr>
</table>

<details>
<summary>View Light Theme Appearance (Settings)</summary>
<br>
<div align="center">
  <img src="assets/readme/settings-light.webp" alt="Extension settings page in light mode" width="72%">
</div>
</details>

---

## How It Works

<div align="center">
  <img src="assets/readme/detection-pipeline.svg" alt="PhishGuard Lite 13-stage detection and protection pipeline" width="100%">
</div>

<br>

```mermaid
flowchart TD
    A[Hyperlink Hover / Focus / Manual Scan] --> B[Bounds Check & Native URL Parse]
    B --> C[Canonical Hostname & PSL Boundary Resolution]
    C --> D[Extract 32 Heuristic & Contextual Signals]
    D --> E[Apply Group Caps & Deterministic Score 0-100]
    E --> F{Signed Threat DB Match?}
    F -- Yes (Verified) --> G[Enforce Block Policy / DNR Session Rule]
    F -- No --> H{Protection Mode & Thresholds}
    H -- Monitor --> I[Informational Advisory Only]
    H -- Balanced --> J[Hover/Focus Badge Warning >= 35]
    H -- Strict & Score >= 70 --> K[Same-Tab Confirmation Interstitial]
    G --> L[Deterministic Explanation + Optional AI <=2 Signal IDs]
    I --> L
    J --> L
    K --> L
```

---

## Architecture

<div align="center">
  <img src="assets/readme/architecture.svg" alt="PhishGuard Lite System Architecture and Trust Boundaries" width="100%">
</div>

<br>

| Component | Files | Responsibility |
| --- | --- | --- |
| **Content Script & UI** | `src/content/content.js`, `src/content/content.css` | Observes hover/focus/click events, extracts signals, scores links, and renders the `#pg-lite` Shadow DOM tooltip. |
| **Shared Core Modules** | `src/core/psl.js`, `src/core/settings.js`, `src/core/threats.js`, `src/core/scanner.js` | Bundles the PSL snapshot, normalizes settings/exceptions, evaluates threat scopes, and prepares manual scan inputs. |
| **MV3 Service Worker** | `src/background/worker.js`, `src/background/threat-store.js`, `src/background/navigation.js` | Verifies P-256 signed threat packages, manages rollback/LKG recovery, syncs `declarativeNetRequest` session rules, and handles tab-bound warning references. |
| **Extension Pages** | `src/ui/popup.*`, `src/ui/options.*`, `src/ui/warning.*`, `src/ui/threat-ui.js`, `src/ui/ui.css` | Provides the manual scanner, settings/trust management, and navigation warning interstitial. |
| **Optional AI Layer** | `src/ai/ai.js`, `src/ai/ai-service.js`, `src/ai/ai-popup.js`, `src/ai/ai-options.js` | Minimizes evidence (no URLs/hostnames) and validates AI-selected signal IDs against `PhishGuardEngine.signalIds`. |

---

## Detection Engine

The shared heuristic engine (`src/content/content.js`) evaluates URLs bounded to `131,072` characters (`MAX_URL_LENGTH`) and query strings up to `65,536` characters. Unsupported schemes such as `mailto:` return `null` (no badge), while `javascript:`, `data:`, and `vbscript:` trigger `dangerous_scheme` (`85`).

### Correlated Group Caps & Weights

To prevent weak signals from stacking into false positives on legitimate URLs, related signals are bounded by group caps in `DEFAULT_CONFIG`:

<details>
<summary>Inspect Full Signal Weights & Group Caps (from src/content/content.js)</summary>

| Group / Category | Cap | Signals & Base Weights |
| --- | --- | --- |
| **Encoding & Obfuscation** | `encodingCap: 55` | `encoded_host` (35), `encoded_path` (25), `hidden_format` (25), `unusual_ip` (20) |
| **Brand & Script** | `brandScriptCap: 54` | `brand_domain` (48), `lookalike_domain` (40), `brand_subdomain` (35; capped at `26` if uncorroborated), `mixed_script` (25), `punycode_or_unicode` (4) |
| **Structure** | `structureCap: 35` | `many_subdomains` (19, `+16` depth boost at `>=3`), `hyphenated` (17), `very_long` (8, only if other scoring evidence exists) |
| **Link Context** | `linkContextCap: 48` | `link_host_mismatch` (40), `link_brand_mismatch` (30), `link_hidden_format` (13) |
| **Tunnel + HTTP** | `tunnelHttpCap: 34` | `tunnel_host` (30), `insecure_http` (15) |
| **Uncapped / Direct** | — | `dangerous_scheme` (85), `parse_error` (80), `ip_host` (53; `0` if `private_ip`), `userinfo_spoof` (45), `oversized_url` (35 floor), `incomplete_redirect_scan` (35 floor), `credential_brand_path` (29), `external_redirect` (27), `auth_lure` (24), `suspicious_tld` (22), `shortener` (20), `oversized_query` (15, 35 floor), `nested_redirect` (12) |
| **Shared Hosting** | Boosted | `shared_hosting` (`0` base; `+24` with lure or `+26` with structure/HTTP on PSL private rules) |

</details>

### Synthetic Reasoning Examples

| Synthetic Input | Score | Classification | Key Evidence |
| --- | --- | --- | --- |
| `https://example.invalid/` | `0 / 100` | **Low risk** | Clean HTTPS host, no impersonation or obfuscation |
| `https://bit.ly/fixture` | `20 / 100` | **Low risk** | `shortener` (20) — notes final destination is unknown |
| `https://%65xample.invalid/` | `35 / 100` | **Suspicious** | `encoded_host` (35) — percent-encoded authority |
| `https://user:pass@paypal-verify.example.invalid/` | `100 / 100` | **High risk** | `userinfo_spoof` (45), `brand_subdomain` (35), `auth_lure` (24), capped at 100 |

---

## Risk Classification & Protection Modes

| Classification | Score Range | Meaning | Default Action (`Balanced`) |
| --- | --- | --- | --- |
| **Low risk** | `0–34` | No strong phishing indicators observed (does **not** prove legitimacy). | Informational badge (if `All analyzed links` is enabled) |
| **Suspicious** | `35–69` | Moderate structural, encoding, or context anomalies. | Amber warning badge; verify destination before interacting |
| **High risk** | `70–100` | Strong combined heuristic evidence (e.g., brand + lure + obfuscation). | Red warning badge; **Strict** mode requires confirmation interstitial |
| **Verified Threat** | *Signed DB* | Exact URL, hostname, domain, or path match in signed threat store. | **Blocked** via `declarativeNetRequest` / interstitial (no override) |

### Protection Modes
- **Monitor:** Displays advisories without intercepting navigation or blocking verified threats.
- **Balanced** *(Default)*: Displays heuristic warnings at `>= 35` (adjusted by sensitivity) and blocks independently verified threats.
- **Strict:** Lowers warning threshold (`25` base), blocks verified threats, and prompts for confirmation on same-tab high-risk (`>= 70`) links.

> **Coverage Boundaries:** Browser-level `declarativeNetRequest` session rules protect top-level HTTP(S) `main_frame` navigations (including address bar, bookmarks, modified clicks, and redirects) for **verified** threats. Strict heuristic confirmation applies to supported unmodified same-tab link activations. Subframes, closed shadow roots, and non-HTTP schemes are outside full navigation coverage.

---

## Installation

### Option A — Install from Source (Recommended for This Repository)

PhishGuard Lite requires **no build step** and **no `npm install`**.

```bash
git clone https://github.com/Akilan100/phish_guard.git
cd phish_guard
```

1. Open **`chrome://extensions`** in Google Chrome (verified on **Chrome 156 Linux**; Brave and Microsoft Edge use the same Chromium unpacked-extension flow but remain unverified).
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `phish_guard` root folder (the directory containing `manifest.json`).
4. Click the **Extensions** puzzle icon in the toolbar and pin **PhishGuard Lite**.
5. Open the popup to confirm the footer displays **`Version 2.0.0-rc.1`**.

### Option B — Install from Release Archive

If installing from the beta release ZIP (`phishguard-lite-2.0.0-rc.1.zip`):
1. Verify the archive SHA-256 against `RELEASE-SHA256SUMS`.
2. Extract the archive to a local folder containing `manifest.json` at its root.
3. Follow steps 1–5 above using **Load unpacked**.

<details>
<summary>Troubleshooting Common Setup Issues</summary>

- **Manifest error on load:** Ensure you selected the folder directly containing `manifest.json`, not a parent folder.
- **Badges not appearing:** Verify **Enable link protection** is checked, **Badge display** is set to **All analyzed links**, and refresh the target page (internal `chrome://*` pages do not run content scripts).
- **Database unavailable:** Expected on a fresh install until you import a signed threat package or configure a trusted HTTPS publisher.
- **AI provider unavailable:** AI is disabled by default (`Offline explanations`). Grant origin permission and save settings before clicking **Explain with AI**.

</details>

---

## Configuration

All preferences are normalized and persisted locally via `src/core/settings.js` (`chrome.storage.local`):

| Section | Setting | Default | Notes |
| --- | --- | --- | --- |
| **General** | Enable link protection | `true` | Master toggle for hover/focus/navigation policy |
| **Detection** | Hover / Keyboard / Contextual | `true` / `true` / `true` | Controls mouseover, `focusin`, and link-label comparison |
| **Protection** | Protection mode | `balanced` | `monitor`, `balanced`, or `strict` |
| **Protection** | Warning sensitivity | `standard` | `reduced` (+10), `standard` (0), `increased` (-10) |
| **Protection** | Badge display | `all` | `all` (all analyzed links) or `warnings` (warnings only) |
| **Appearance** | Theme | `dark` | `system`, `light`, or `dark` |
| **Exceptions** | Temporary site exceptions | `[]` | Exact hostname only; `1h`, `24h`, or `7d` (max 50 entries) |
| **Threat Intel** | Update mode | `offline` | `offline`, `manual`, or `automatic` (`60`/`360`/`1440` min) |
| **AI** | Provider | `deterministic` | `deterministic`, `browser`, `local`, or `external` |
| **Privacy** | Reset all extension data | — | Clears preferences, counters, threat DB, trust JWK, AI config, and origin grants |

---

## Threat Intelligence

The shipped extension starts with an **empty** threat database and **no preconfigured update publisher**.

- **Cryptographic Verification:** Updates require an operator-supplied **ECDSA P-256 public JWK**. The worker verifies the manifest signature over `(sequence, validity window, SHA-256 data digest)` before accepting any entries.
- **Rollback & Recovery:** Rejects lower sequence numbers, bounds package sizes, schedules alarm cleanup on entry expiry, and retains the last-known-good signed copy for recovery.
- **Privacy-Safe Fetches:** Optional HTTPS downloads use `GET` with `credentials: "omit"`, `referrerPolicy: "no-referrer"`, `redirect: "error"`, and transmit zero browsing or scan data.
- **Production Status:** Signing and update verification have been tested on **signed synthetic loopback fixtures**. Production publisher hosting, managed signing keys, and live public feed rights (e.g., PhishTank / OpenPhish licensing review) must be configured by the release owner before public rollout.

---

## AI Integration

PhishGuard Lite always renders deterministic explanations first. Optional AI integration is **disabled by default** and **cannot** alter scores, classifications, or blocking decisions.

### Supported Providers (`src/ai/ai.js`)
1. **Offline explanations (`deterministic`)** *(Default)* — Zero network calls; uses the local evidence library.
2. **Chrome on-device model (`browser`)** — Uses Chrome's built-in Prompt API when a model is already available (`availability() === "available"`).
3. **Local inference server (`local`)** — Connects to user-approved loopback endpoints (`http://localhost/.../chat/completions` or `http://127.0.0.1/.../chat/completions`, such as Ollama or a local OpenAI-compatible server).
4. **External HTTPS provider (`external`)** — Requires an explicit `https://` `/chat/completions` endpoint (no ports, no embedded credentials), origin permission grant, and explicit consent checkbox.

### Privacy & Prompt-Injection Safeguards
- **Minimized Payload:** Sends only `{ s, classification, ids, verified, uncertain }`—**never** URLs, hostnames, page labels, cookies, or threat metadata.
- **Constrained Output:** The model must return JSON selecting at most **2** signal IDs from the supplied list (`{"ids":[...]}`). The extension validates the IDs and renders its own local wording.
- **Session-Only Tokens:** Optional API bearer tokens are stored in `chrome.storage.session` and cleared on browser restart or via **Remove session token**.

---

## Benchmarks

### Accuracy Evaluation (Independent Domain-Disjoint Cohort)

Evaluated on **15,026 URLs** across **13,928 domain groups** (`5,853` legitimate, `9,173` phishing) from previously unseen PhreshPhish shards (`FINAL-ACCURACY-REPORT.md`).

<div align="center">
  <img src="assets/readme/accuracy-comparison.svg" alt="Accuracy comparison chart across PhishGuard Lite versions" width="100%">
</div>

| Engine | Warning TP / FP | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Original** | 435 / 8 | 41.79% | 98.19% | 4.74% | 9.05% | 0.14% | 0.6345 |
| **Step 01** | 526 / 17 | 42.34% | 96.87% | 5.73% | 10.83% | 0.29% | 0.6488 |
| **Step 02B** | 1,389 / 8 | 48.14% | 99.43% | 15.14% | 26.28% | 0.14% | 0.6565 |
| **Step 03** | 1,373 / 8 | 48.04% | 99.42% | 14.97% | 26.02% | 0.14% | 0.6564 |
| **Step 04** | 1,384 / 9 | 48.10% | 99.35% | 15.09% | 26.20% | 0.15% | 0.6571 |
| **Release (`2.0.0-rc.1`)** | **1,384 / 9** | **48.10%** | **99.35%** | **15.09%** | **26.20%** | **0.15%** | **0.6571** |

> *Note:* At the high-risk threshold (`>= 70`), `Release` achieved `0.39%` recall with `0.00%` FPR (`0` false positives across 5,853 legitimate URLs). Phishing prevalence in this corpus is ~61%, so precision is specific to this cohort. Verified threat-database matching was evaluated separately on signed synthetic fixtures.

### Performance Evaluation

Measured on **Node v26.12.1 (Linux x86-64)** across **40,160 timed calls** (`FINAL-PERFORMANCE-REPORT.md`).

<div align="center">
  <img src="assets/readme/performance-comparison.svg" alt="Performance comparison chart across PhishGuard Lite versions" width="100%">
</div>

| Metric | Measured Result |
| --- | --- |
| **Scorer Latency (Median / P95 / P99)** | `9.84 µs` / `18.71 µs` / `28.51 µs` |
| **Scorer Throughput** | `88,666 URLs/sec` |
| **Chrome 156 Hover-to-DOM (Median / P95)** | `0.50 ms` / `0.60 ms` |
| **Scanner Analysis (P95)** | `19.99 µs` |
| **Signed Threat Import + DNR Sync** | `13.42 ms` (`1.75 MiB` worker JS heap on 1-entry fixture) |

---

## Security & Privacy

### Manifest V3 Permissions (`manifest.json`)

| Permission | Type | Purpose |
| --- | --- | --- |
| `storage` | Required | Stores local preferences, exceptions, counters, signed threat DB, and session-only AI tokens. |
| `alarms` | Required | Schedules automatic threat-update checks and expired entry/rule cleanup. |
| `declarativeNetRequest` | Required | Registers main-frame session blocking rules for independently verified threats. |
| `https://*/*` | Optional | Requested at runtime only if the user configures an HTTPS threat publisher or external AI endpoint. |
| `http://localhost/*`, `http://127.0.0.1/*` | Optional | Requested at runtime only for local loopback AI inference servers. |

The packaged extension makes **zero external network requests** by default. See `FINAL-SECURITY-AUDIT.md` in the release evidence for the full security review and residual risk analysis.

---

## Technology Stack

- **Runtime:** Vanilla JavaScript (ES2022+), HTML5, CSS3, Chrome Manifest V3 APIs (`storage`, `alarms`, `declarativeNetRequest`), Web Crypto API (ECDSA P-256 & SHA-256), Shadow DOM, Public Suffix List (`MPL-2.0`), Chrome Prompt API *(optional)*.
- **Testing & Tooling:** Node.js (`node:assert/strict`, `node:vm`), headless Chrome 156 integration fixtures, Git.

---

## Directory Structure

```text
phish_guard/
├── manifest.json               # MV3 extension manifest (v2.0.0 / 2.0.0-rc.1)
├── LICENSE-PSL                 # Mozilla Public License 2.0 for bundled PSL snapshot
├── NOTICE                      # Third-party PSL snapshot attribution
├── AGENTS.md                   # Repository invariants & scorer contracts
├── CHROME_TESTING.md           # Manual & headless Chrome verification guide
├── icons/                      # Extension icons (16, 32, 48, 128 px)
├── assets/readme/              # Documentation banners, diagrams, charts & screenshots
├── src/
│   ├── ai/                     # Optional AI config, minimization & service worker broker
│   ├── background/             # MV3 service worker, signed threat store & navigation rules
│   ├── content/                # Heuristic scorer, PSL resolver & Shadow DOM tooltip
│   ├── core/                   # Settings/policy, PSL data, threat matcher & URL scanner
│   └── ui/                     # Popup, options, warning interstitial & shared styles
└── tests/
    └── test.js                 # Core unit & mock-DOM regression test suite
```

---

## Development & Testing

Run the repository's zero-dependency test suite from the project root:

```bash
node tests/test.js
# Output: All checks passed.
```

In the full release verification (`2.0.0-rc.1`), **314 named extension tests**, **5 inherited benchmark checks**, and the **legacy runner** passed with **0 failures** and **0 skips**, alongside headless Chrome 156 fixture verification.

---

## Known Limitations

- **Heuristic Recall vs. FPR Tradeoff:** The URL-only heuristic prioritizes ultra-low false positives (`0.15%` warning FPR, `0.00%` high-risk FPR) and therefore catches `15.09%` of unseen phishing URLs without a populated threat database.
- **Empty Default Threat Database:** Production signing keys, hosted update feeds, and third-party feed redistribution rights must be provisioned by the release owner.
- **Browser Scope:** Verified on **Chrome 156 (Linux)**; Brave, Microsoft Edge, Firefox, subframes, and closed shadow roots are not yet verified.
- **AI Availability:** Local Chrome Prompt API timed out in headless testing; AI UI behavior was verified using mocked provider fixtures.

---

## Roadmap

- **Steps 01–06** *(Completed)*: PSL integration, domain-disjoint benchmarking, calibrated 32-signal scoring, Shadow DOM tooltip isolation, and deterministic explanations.
- **Steps 07–12** *(Completed — `2.0.0-rc.1`)*: Popup & manual scanner, settings/themes, ECDSA P-256 signed threat store, DNR main-frame blocking, optional AI triage, and release audit.
- **Pending Owner Infrastructure:** First-party license selection, hosted privacy/support pages, production threat-feed signing keys, and Chrome Web Store review.
- **Future Exploration:** Edge/Brave verification, expanded offline heuristics, QR/credential-form analysis, and multi-language explanations.

---

## Contributing

Contributions should keep protection decisions deterministic, separate heuristic signals from verified threat feeds, and use synthetic or loopback fixtures (never commit private keys, credentials, or raw phishing datasets).

---

## License & Author

- **License:** A first-party distribution license is pending selection by the repository owner. The bundled Public Suffix List snapshot (`src/core/psl.js`) is licensed under **MPL-2.0**—see [`LICENSE-PSL`](LICENSE-PSL) and [`NOTICE`](NOTICE).
- **Benchmark Dataset Attribution:** Independent evaluation used unseen shards from [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish).
- **Author:** **Akilan S** ([`Akilan100/phish_guard`](https://github.com/Akilan100/phish_guard)).

---

<div align="center">
  <img src="assets/readme/footer.svg" alt="PhishGuard Lite v2.0.0-rc.1" width="100%">
</div>
