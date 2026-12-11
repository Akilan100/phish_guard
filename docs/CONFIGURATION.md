# Configuration Guide

All preferences are normalized and persisted locally via `src/core/settings.js` using `chrome.storage.local`.

## User-Facing Settings

| Section | Setting | Default | Description & Security Impact |
| --- | --- | --- | --- |
| **General** | Enable link protection | `true` | Master toggle for hover/focus inspection and navigation policy. |
| **Detection** | Analyze hovered links | `true` | Enables mouseover inspection on `a[href]` elements. |
| **Detection** | Analyze keyboard-focused links | `true` | Enables `focusin` inspection for keyboard navigation. |
| **Detection** | Contextual link-label analysis | `true` | Compares visible anchor text against the resolved destination host/brand. |
| **Protection** | Protection mode | `balanced` | `monitor` (advisory only), `balanced` (blocks verified threats, warns on heuristics), `strict` (adds confirmation on high-risk `>= 70` links). |
| **Protection** | Warning sensitivity | `standard` | Adjusts warning threshold: `reduced` (`+10`), `standard` (`0`), `increased` (`-10`). |
| **Protection** | Badge display | `all` | `all` (shows Low, Suspicious, High) or `warnings` (hides Low-risk badges). |
| **Appearance** | Theme | `dark` | `system`, `light`, or `dark`. |
| **Exceptions** | Temporary site exceptions | `[]` | Suppresses hover/focus heuristic badges for an exact hostname (`1h`, `24h`, or `7d`; max 50 entries). **Does not** bypass verified threat blocks. |
| **Threat Intel** | Update mode | `offline` | `offline`, `manual`, or `automatic` (`60`, `360`, or `1440` min). |
| **AI** | Provider | `deterministic` | `deterministic` (offline), `browser` (Chrome Prompt API), `local` (loopback), or `external` (HTTPS). |
| **Privacy** | Reset all extension data | — | Clears preferences, counters, threat DB, trusted JWK, AI config, and optional origin grants. |
