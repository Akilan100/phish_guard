<div align="center">

<img src="assets/readme/hero.svg" alt="PHISHGUARD LITE — Know before you click. Privacy-first browser security." width="100%">

<br><br>

<img src="assets/readme/badge-version.svg" alt="Version 2.0.0-rc.1">
<img src="assets/readme/badge-mv3.svg" alt="Manifest V3">
<img src="assets/readme/badge-offline.svg" alt="Offline Core 100% Local">
<img src="assets/readme/badge-deps.svg" alt="Runtime Deps Zero">
<img src="assets/readme/badge-tests.svg" alt="Tests 314+ Verified">

<br><br>

[Features](#features) &nbsp;|&nbsp; [Demo](#demo) &nbsp;|&nbsp; [Installation](#installation) &nbsp;|&nbsp; [Architecture](#architecture) &nbsp;|&nbsp; [Docs](#docs)

</div>

---

PhishGuard Lite is a privacy-first browser extension that detects suspicious links, explains security risks, and blocks verified phishing threats.

Your links are analyzed locally, without mandatory cloud services.

---

## Demo

<div align="center">
  <img src="assets/readme/demo.gif" alt="PhishGuard Lite product workflow: hover badges, manual scan, evidence breakdown, and verified threat blocking" width="760">
  <br>
  <sub>Captured in Chrome 156 using controlled local loopback fixtures and synthetic URLs.</sub>
</div>

<br>

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/readme/low-risk.webp" alt="Low-risk hover badge" width="100%">
      <br><b>Low Risk (0/100)</b> — Clean destination
    </td>
    <td align="center" width="50%">
      <img src="assets/readme/high-risk.webp" alt="High-risk hover badge" width="100%">
      <br><b>High Risk (100/100)</b> — Brand &amp; tunnel signals
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="assets/readme/scanner.webp" alt="Manual URL scanner" width="100%">
      <br><b>Manual Scanner</b> — Inspect pasted URLs
    </td>
    <td align="center" width="50%">
      <img src="assets/readme/blocked.webp" alt="Verified threat navigation warning" width="100%">
      <br><b>Threat Blocked</b> — Verified local DB match
    </td>
  </tr>
</table>

<details>
<summary>More Extension Screenshots (Popup, Evidence, Settings, Threat Intel &amp; Optional AI)</summary>
<br>
<table>
  <tr>
    <td align="center" width="50%"><img src="assets/readme/popup.webp" alt="Popup" width="100%"><br><sub>Popup &amp; Protection Mode</sub></td>
    <td align="center" width="50%"><img src="assets/readme/detailed-risk.webp" alt="Detailed evidence" width="100%"><br><sub>Signal Score Breakdown</sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="assets/readme/suspicious.webp" alt="Suspicious hover badge" width="100%"><br><sub>Suspicious Hover Badge (35/100)</sub></td>
    <td align="center" width="50%"><img src="assets/readme/threat-intel.webp" alt="Threat intelligence" width="100%"><br><sub>Signed Threat Intelligence</sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="assets/readme/ai-analysis.webp" alt="Optional AI summary" width="100%"><br><sub>Optional AI Summary (Mocked Fixture)</sub></td>
    <td align="center" width="50%"><img src="assets/readme/settings.webp" alt="Settings dark mode" width="100%"><br><sub>Settings (Dark Theme)</sub></td>
  </tr>
  <tr>
    <td align="center" colspan="2"><img src="assets/readme/settings-light.webp" alt="Settings light mode" width="65%"><br><sub>Settings (Light Theme)</sub></td>
  </tr>
</table>
</details>

---

## Features

<table>
  <tr>
    <td width="50%"><img src="assets/readme/feature-detection.svg" alt="Real-time Detection: Inspect links before clicking." width="100%"></td>
    <td width="50%"><img src="assets/readme/feature-analysis.svg" alt="Smart Risk Analysis: Identify suspicious URL patterns." width="100%"></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/readme/feature-blocking.svg" alt="Threat Blocking: Block verified malicious destinations with a signed DB." width="100%"></td>
    <td width="50%"><img src="assets/readme/feature-ai.svg" alt="AI Explanations: Optional summaries of detected risk signals." width="100%"></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/readme/feature-offline.svg" alt="Offline Protection: Analyse links locally." width="100%"></td>
    <td width="50%"><img src="assets/readme/feature-privacy.svg" alt="Privacy First: No mandatory cloud services or browsing telemetry." width="100%"></td>
  </tr>
</table>

*Threat blocking requires an operator-imported signed threat database. AI explanations are optional and disabled by default.*

---

## Installation

**No `npm install`. No build step.**

```bash
git clone https://github.com/Akilan100/phish_guard.git
cd phish_guard
```

1. Open `chrome://extensions` in Google Chrome.
2. Enable **Developer mode**.
3. Click **Load unpacked**.
4. Select the `phish_guard` project folder.

See the [Installation & Troubleshooting Guide](docs/INSTALLATION.md) for release archive verification and setup help.

---

## Architecture

<div align="center">
  <img src="assets/readme/architecture.svg" alt="Architecture: Link Input to Detection, Risk Analysis, Protection, and Explanation" width="100%">
</div>

<br>

Every hovered, focused, or manually scanned link passes through the local Manifest V3 engine before a policy decision or explanation is rendered. See [System Architecture](docs/ARCHITECTURE.md) for component boundaries and cryptographic details.

---

## Performance

<div align="center">
  <img src="assets/readme/metrics.svg" alt="Verified benchmarks: 32 signals, 15,026 URLs, 0.50 ms hover-to-DOM, 18.71 us p95 scorer, 0.15% FPR, 15.09% recall" width="100%">
</div>

<br>

Measured on **15,026 unseen PhreshPhish URLs** (accuracy) and **40,160 calls on Node v26.12.1 / Chrome 156 Linux** (latency).

> **Recall Limitation:** The heuristic engine prioritizes ultra-low false positives (`0.15%` warning FPR, `0.00%` high-risk FPR), which limits URL-only phishing recall to `15.09%` without a populated threat database. Full tables and methodology are in [Benchmarks](docs/BENCHMARKS.md).

---

## Privacy & Limitations

Core link analysis runs locally with zero default network requests and zero browsing telemetry. Before deploying or testing, note these release boundaries:

- **Empty Threat Database:** The shipped extension starts with an empty threat store; production publisher configuration is pending.
- **Unverified External AI:** Live external AI providers and Chrome Prompt API models remain unverified end-to-end.
- **Unverified Browsers:** Verified on Chrome 156 (Linux); Brave and Microsoft Edge compatibility remain unverified.
- **No Legitimacy Guarantee:** A `Low risk` heuristic score does not guarantee a website is legitimate.
- **Pending License:** First-party project licensing remains pending selection by the repository owner.

---

## Docs

| Document | Scope |
| --- | --- |
| [Architecture](docs/ARCHITECTURE.md) | Components, MV3 boundaries, and navigation coverage |
| [Detection Engine](docs/DETECTION-ENGINE.md) | 32 signal weights, PSL rules, and scoring thresholds |
| [Installation](docs/INSTALLATION.md) | Source/archive setup, browser notes, and troubleshooting |
| [Configuration](docs/CONFIGURATION.md) | Protection modes, exceptions, themes, and reset |
| [Threat Intelligence](docs/THREAT-INTELLIGENCE.md) | ECDSA P-256 verification, rollback, and DNR sync |
| [AI Integration](docs/AI-INTEGRATION.md) | Supported providers, payload minimization, and limits |
| [Benchmarks](docs/BENCHMARKS.md) | Comparative accuracy tables, charts, and latency data |
| [Security & Privacy](docs/SECURITY.md) | Manifest permissions, safeguards, and attribution |
| [Development](docs/DEVELOPMENT.md) | Automated tests, directory layout, and contributing |

---

**Author:** Akilan S ([`Akilan100/phish_guard`](https://github.com/Akilan100/phish_guard)) · **Public Suffix List:** MPL-2.0 ([`LICENSE-PSL`](LICENSE-PSL), [`NOTICE`](NOTICE)) · **Static Hero Fallback:** [`hero-static.svg`](assets/readme/hero-static.svg)

<div align="center">
  <img src="assets/readme/footer.svg" alt="PHISHGUARD LITE v2.0.0-rc.1" width="100%">
</div>
