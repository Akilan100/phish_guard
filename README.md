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

- **Checks links locally** before you click — no cloud required.
- **Explains why a link looks risky** in plain words.
- **Blocks known threats** when a signed threat list is loaded.

---

## Demo

<div align="center">
  <img src="assets/readme/demo.gif" alt="PhishGuard Lite demo" width="720">
  <br>
  <sub>Captured in Chrome 156 using local test links.</sub>
</div>

<br>

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/readme/low-risk.webp" alt="Low-risk hover badge" width="360">
      <br><b>Low Risk (0/100)</b> — Safe link
    </td>
    <td align="center" width="50%">
      <img src="assets/readme/high-risk.webp" alt="High-risk hover badge" width="360">
      <br><b>High Risk (100/100)</b> — Suspicious link
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="assets/readme/scanner.webp" alt="Manual URL scanner" width="360">
      <br><b>Manual Scan</b> — Check any URL
    </td>
    <td align="center" width="50%">
      <img src="assets/readme/blocked.webp" alt="Verified threat warning" width="360">
      <br><b>Blocked</b> — Known threat page
    </td>
  </tr>
</table>

<details>
<summary>More Screenshots (Popup, Evidence, Settings, Threat List &amp; AI)</summary>
<br>
<table>
  <tr>
    <td align="center" width="50%"><img src="assets/readme/popup.webp" alt="Popup" width="360"><br><sub>Popup</sub></td>
    <td align="center" width="50%"><img src="assets/readme/detailed-risk.webp" alt="Score breakdown" width="360"><br><sub>Score Breakdown</sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="assets/readme/suspicious.webp" alt="Suspicious hover badge" width="360"><br><sub>Suspicious (35/100)</sub></td>
    <td align="center" width="50%"><img src="assets/readme/threat-intel.webp" alt="Threat list" width="360"><br><sub>Signed Threat List</sub></td>
  </tr>
  <tr>
    <td align="center" width="50%"><img src="assets/readme/ai-analysis.webp" alt="AI summary" width="360"><br><sub>Optional AI Summary</sub></td>
    <td align="center" width="50%"><img src="assets/readme/settings.webp" alt="Dark settings" width="360"><br><sub>Settings (Dark)</sub></td>
  </tr>
  <tr>
    <td align="center" colspan="2"><img src="assets/readme/settings-light.webp" alt="Light settings" width="480"><br><sub>Settings (Light)</sub></td>
  </tr>
</table>
</details>

---

## Features

<table>
  <tr>
    <td width="50%"><img src="assets/readme/feature-detection.svg" alt="Real-time Detection" width="360"></td>
    <td width="50%"><img src="assets/readme/feature-analysis.svg" alt="Smart Risk Analysis" width="360"></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/readme/feature-blocking.svg" alt="Threat Blocking" width="360"></td>
    <td width="50%"><img src="assets/readme/feature-ai.svg" alt="AI Explanations" width="360"></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/readme/feature-offline.svg" alt="Offline Protection" width="360"></td>
    <td width="50%"><img src="assets/readme/feature-privacy.svg" alt="Privacy First" width="360"></td>
  </tr>
</table>

- **Threat blocking:** needs a signed threat list.
- **AI explanations:** optional, off by default.

---

## Installation

**No `npm install`. No build step.**

```bash
git clone https://github.com/Akilan100/phish_guard.git
cd phish_guard
```

1. Open `chrome://extensions` in Chrome.
2. Turn on **Developer mode**.
3. Click **Load unpacked**.
4. Pick the `phish_guard` folder.

- [Full setup &amp; troubleshooting](docs/INSTALLATION.md)

---

## Architecture

<div align="center">
  <img src="assets/readme/architecture.svg" alt="Link Input to Detection, Risk Analysis, Protection, and Explanation" width="100%">
</div>

- Runs locally inside Chrome (Manifest V3) — [Architecture details](docs/ARCHITECTURE.md)

---

## Performance

<div align="center">
  <img src="assets/readme/metrics.svg" alt="32 signals, 15,026 URLs, 0.50 ms hover, 18.71 us scorer, 0.15% FPR, 15.09% recall" width="100%">
</div>

- Tested on **15,026 URLs** and **40,160 calls** (Chrome 156 Linux).
- **Recall limit:** URL checks keep false alarms near zero (`0.15%`), so heuristic recall is `15.09%` without a threat list — [Benchmarks](docs/BENCHMARKS.md).

---

## Limits

- **Empty threat list:** Ships empty; feed setup is pending.
- **External AI:** Optional; live providers are not tested end-to-end.
- **Browsers:** Tested on Chrome 156 (Linux); Brave and Edge are not tested.
- **No guarantee:** `Low risk` does not prove a site is safe.
- **License:** Project license is not chosen yet.

---

## Docs

| Guide | What it covers |
| --- | --- |
| [Architecture](docs/ARCHITECTURE.md) | Extension parts and flow |
| [Detection Engine](docs/DETECTION-ENGINE.md) | 32 signals and risk scores |
| [Installation](docs/INSTALLATION.md) | Setup and troubleshooting |
| [Configuration](docs/CONFIGURATION.md) | Modes, exceptions, themes |
| [Threat Intelligence](docs/THREAT-INTELLIGENCE.md) | Signed threat list and blocking |
| [AI Integration](docs/AI-INTEGRATION.md) | Optional AI providers and limits |
| [Benchmarks](docs/BENCHMARKS.md) | Speed and accuracy tables |
| [Security &amp; Privacy](docs/SECURITY.md) | Permissions and PSL attribution |
| [Development](docs/DEVELOPMENT.md) | Tests and folder layout |

---

**Author:** Akilan S ([`Akilan100/phish_guard`](https://github.com/Akilan100/phish_guard)) · **PSL:** MPL-2.0 ([`LICENSE-PSL`](LICENSE-PSL), [`NOTICE`](NOTICE)) · **Static Hero:** [`hero-static.svg`](assets/readme/hero-static.svg)

<div align="center">
  <img src="assets/readme/footer.svg" alt="PHISHGUARD LITE v2.0.0-rc.1" width="100%">
</div>
