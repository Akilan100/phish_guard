# Installation Guide

PhishGuard Lite (`v2.0.0-rc.1`) is a zero-dependency Manifest V3 extension. It requires **no `npm install`** and **no build step**.

## Option A — Install from Source

```bash
git clone https://github.com/Akilan100/phish_guard.git
cd phish_guard
```

1. Open `chrome://extensions` in Google Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `phish_guard` root folder (the directory containing `manifest.json`).
4. Click the **Extensions** puzzle icon in the toolbar and pin **PhishGuard Lite**.
5. Open the popup and confirm the footer displays **Version 2.0.0-rc.1**.

## Option B — Install from Release Archive

If installing from the beta release archive (`phishguard-lite-2.0.0-rc.1.zip`):
1. Verify the archive SHA-256 checksum against `RELEASE-SHA256SUMS`.
2. Extract the archive to a local folder containing `manifest.json` at its root.
3. Follow steps 1–5 above using **Load unpacked**.

## Browser Compatibility

- **Google Chrome (Linux, v156):** Verified.
- **Brave / Microsoft Edge:** Use the same Chromium unpacked-extension flow (`brave://extensions` / `edge://extensions`), but compatibility has **not** been formally verified.
- **Firefox / Safari:** Not supported / not verified.

## Troubleshooting

| Issue | Resolution |
| --- | --- |
| **Manifest error on load** | Ensure you selected the folder directly containing `manifest.json`, not a parent directory. |
| **Hover badges not appearing** | Confirm **Enable link protection** is on, **Badge display** is set to **All analyzed links**, and refresh the page. Internal `chrome://*` pages do not allow content scripts. |
| **Database unavailable** | Expected on a fresh install. The shipped extension starts with an empty threat store until you import a signed package or configure an HTTPS publisher. |
| **AI provider unavailable** | AI explanations are disabled by default (`Offline explanations`). Grant origin permission and save settings before clicking **Explain with AI**. |
| **Strict blocking not firing** | Confirm protection mode is set to **Strict** for high-risk heuristic confirmation, or **Balanced**/**Strict** for verified signed threat blocking. |
