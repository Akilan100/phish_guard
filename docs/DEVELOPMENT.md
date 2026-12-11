# Development & Testing

PhishGuard Lite uses vanilla ES2022+ JavaScript with zero runtime or build dependencies.

## Running Automated Tests

From the repository root:

```bash
node tests/test.js
# Output: All checks passed.
```

In the `v2.0.0-rc.1` release verification, **314 named extension tests**, **5 inherited benchmark checks**, and the **legacy runner** passed with **0 failures** and **0 skips**, alongside headless Chrome 156 integration fixtures.

## Directory Structure

```text
phish_guard/
├── manifest.json               # MV3 extension manifest (v2.0.0 / 2.0.0-rc.1)
├── LICENSE-PSL                 # Mozilla Public License 2.0 for bundled PSL snapshot
├── NOTICE                      # Third-party PSL snapshot attribution
├── assets/readme/              # README banners, feature cards, diagrams, charts & screenshots
├── docs/                       # Detailed technical documentation
├── icons/                      # Extension icons (16, 32, 48, 128 px)
├── src/
│   ├── ai/                     # Optional AI config, minimization & service worker broker
│   ├── background/             # MV3 service worker, signed threat store & navigation rules
│   ├── content/                # Heuristic scorer, PSL resolver & Shadow DOM tooltip
│   ├── core/                   # Settings/policy, PSL data, threat matcher & URL scanner
│   └── ui/                     # Popup, options, warning interstitial & shared styles
└── tests/
    └── test.js                 # Core unit & mock-DOM regression test suite
```

## Contribution Guidelines

- Keep all protection decisions deterministic.
- Keep heuristic signals strictly separated from verified threat feeds.
- Test with synthetic or loopback URLs—never commit private keys, API tokens, or raw phishing datasets.
