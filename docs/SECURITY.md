# Security & Privacy

## Privacy Guarantees

- **Offline Core:** All URL parsing, PSL domain resolution, heuristic scoring, and deterministic explanations run locally inside the browser.
- **Zero Default Network Traffic:** The packaged extension makes zero external network requests out of the box.
- **No Browsing Telemetry:** Hovered, focused, and scanned URLs are never logged to external servers.
- **Text-Only Rendering:** The `#pg-lite` Shadow DOM tooltip and extension pages assign URL-derived text via `textContent` to prevent markup injection.

## Manifest V3 Permissions (`manifest.json`)

| Permission | Type | Purpose |
| --- | --- | --- |
| `storage` | Required | Stores local preferences, exceptions, counters, signed threat DB, and session-only AI tokens. |
| `alarms` | Required | Schedules automatic threat-update checks and expired entry/rule cleanup. |
| `declarativeNetRequest` | Required | Registers main-frame session blocking rules for independently verified threats. |
| `https://*/*` | Optional | Requested at runtime only if the user configures an HTTPS threat publisher or external AI endpoint. |
| `http://localhost/*`, `http://127.0.0.1/*` | Optional | Requested at runtime only for local loopback AI inference servers. |

## Cryptographic & Runtime Safeguards

- **Signed Threat Updates:** Verified with ECDSA P-256 public JWKs and SHA-256 manifest digests before ingestion.
- **Input Bounding:** URLs are bounded to `131,072` characters and queries to `65,536` characters; nested redirect parsing is bounded to depth 2.
- **AI Data Minimization:** Optional AI providers receive only `{ s, classification, ids, verified, uncertain }` (never URLs or hostnames).

## Licensing & Attribution

- **First-Party License:** Pending selection by the repository owner.
- **Public Suffix List (`src/core/psl.js`):** Licensed under **MPL-2.0** (see [`../LICENSE-PSL`](../LICENSE-PSL) and [`../NOTICE`](../NOTICE)).
