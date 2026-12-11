# System Architecture

PhishGuard Lite (`v2.0.0-rc.1`) executes all core URL inspection, Public Suffix List (PSL) resolution, risk scoring, and navigation policy enforcement locally inside the browser.

## Component Overview

| Component | Source Files | Responsibility |
| --- | --- | --- |
| **Content Script & UI** | `src/content/content.js`, `src/content/content.css` | Observes hover, keyboard focus (`focusin`), and same-tab click events; extracts signals; renders the `#pg-lite` Shadow DOM tooltip with text-only DOM assignment (`textContent`). |
| **Shared Core Modules** | `src/core/psl.js`, `src/core/settings.js`, `src/core/threats.js`, `src/core/scanner.js` | Bundles the MPL-2.0 PSL snapshot, normalizes preferences and temporary host exceptions, evaluates threat scopes, and prepares manual scan inputs. |
| **MV3 Service Worker** | `src/background/worker.js`, `src/background/threat-store.js`, `src/background/navigation.js` | Verifies ECDSA P-256 signed threat packages, manages anti-rollback and last-known-good (LKG) recovery, syncs `declarativeNetRequest` session rules, and stores tab-bound warning references. |
| **Extension Pages** | `src/ui/popup.*`, `src/ui/options.*`, `src/ui/warning.*`, `src/ui/threat-ui.js`, `src/ui/ui.css` | Provides the popup manual scanner, settings/trust management UI, and navigation warning interstitial. |
| **Optional AI Layer** | `src/ai/ai.js`, `src/ai/ai-service.js`, `src/ai/ai-popup.js`, `src/ai/ai-options.js` | Minimizes evidence payloads (stripping URLs and hostnames) and validates AI-selected signal IDs against `PhishGuardEngine.signalIds`. |

## Execution & Trust Boundaries

1. **Content Script (Isolated World):** Uses `composedPath()` to inspect links inside open shadow roots. Hostile page CSS and scripts cannot read or style inside the `#pg-lite` shadow root.
2. **Shared Deterministic Core (Offline):** Both the content script and extension pages run the same scoring engine (`PhishGuardEngine`). Heuristic scores are never modified by external services.
3. **MV3 Background Service Worker:** Manages `chrome.storage.local` (preferences, counters, signed threat DB, trusted JWK), `chrome.storage.session` (volatile AI bearer token and tab-bound warning refs), and `declarativeNetRequest` session rules.
4. **Optional External Network (Disabled by Default):**
   - **Signed HTTPS Threat Publisher:** Only contacted when configured by the operator with an explicit origin permission grant. Uses `GET` with `credentials: "omit"`, `referrerPolicy: "no-referrer"`, `redirect: "error"`.
   - **Optional AI Endpoint:** Only contacted on explicit user click after consent and origin grant. Receives only `{ s, classification, ids, verified, uncertain }`—never URLs or hostnames.

## Navigation Coverage

- **Verified Threats:** Enforced via `declarativeNetRequest` main-frame session rules across top-level HTTP(S) navigations (address bar, bookmarks, modified clicks, redirects) in `Balanced` and `Strict` modes.
- **Strict Heuristic Confirmation:** Enforced on supported unmodified same-tab link activations when score `>= 70`.
- **Out of Scope:** Subframes, closed shadow roots, and non-HTTP schemes.
