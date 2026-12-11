# Detection Engine — Technical Deep Dive

The shared heuristic engine (`src/content/content.js`) is used by hover/focus badges, the popup manual scanner, and the navigation policy.

## Input Bounds & Scheme Handling

- **Max URL length:** `131,072` characters (`MAX_URL_LENGTH`)
- **Max query length:** `65,536` characters (`MAX_QUERY_LENGTH`)
- **Unsupported schemes** (e.g., `mailto:`): Return `null` (no badge).
- **Dangerous schemes** (`javascript:`, `data:`, `vbscript:`): Trigger `dangerous_scheme` (`85`).
- **Parse failures:** Trigger `parse_error` (`80`).

## Public Suffix List (PSL) & Domain Analysis

Using the bundled PSL snapshot (`src/core/psl.js`), the engine separates:
- **ICANN suffixes** (e.g., `.co.uk`, `.com.au`)
- **Private/shared hosting rules** (e.g., `github.io`, `ngrok-free.app`)

This prevents multi-label country TLDs from being misclassified as deep subdomains while allowing shared hosting and tunnel hosts to be evaluated accurately.

## Correlated Group Caps & 32 Signal Weights

To prevent weak signals from stacking into false positives on legitimate URLs, related signals are bounded by group caps in `DEFAULT_CONFIG`:

| Group / Category | Cap | Signals & Base Weights |
| --- | --- | --- |
| **Encoding & Obfuscation** | `encodingCap: 55` | `encoded_host` (35), `encoded_path` (25), `hidden_format` (25), `unusual_ip` (20) |
| **Brand & Script** | `brandScriptCap: 54` | `brand_domain` (48), `lookalike_domain` (40), `brand_subdomain` (35; capped at `26` if uncorroborated), `mixed_script` (25), `punycode_or_unicode` (4) |
| **Structure** | `structureCap: 35` | `many_subdomains` (19, `+16` depth boost at `>=3`), `hyphenated` (17), `very_long` (8, only if other scoring evidence exists) |
| **Link Context** | `linkContextCap: 48` | `link_host_mismatch` (40), `link_brand_mismatch` (30), `link_hidden_format` (13) |
| **Tunnel + HTTP** | `tunnelHttpCap: 34` | `tunnel_host` (30), `insecure_http` (15) |
| **Uncapped / Direct** | — | `dangerous_scheme` (85), `parse_error` (80), `ip_host` (53; `0` if `private_ip`), `userinfo_spoof` (45), `oversized_url` (35 floor), `incomplete_redirect_scan` (35 floor), `credential_brand_path` (29), `external_redirect` (27), `auth_lure` (24), `suspicious_tld` (22), `shortener` (20), `oversized_query` (15, 35 floor), `nested_redirect` (12) |
| **Shared Hosting** | Boosted | `shared_hosting` (`0` base; `+24` with lure or `+26` with structure/HTTP on PSL private rules) |

## Risk Classification & Protection Modes

| Classification | Score Range | Meaning | Default Action (`Balanced`) |
| --- | --- | --- | --- |
| **Low risk** | `0–34` | No strong phishing indicators observed (does **not** prove legitimacy). | Informational badge (if `All analyzed links` is enabled) |
| **Suspicious** | `35–69` | Moderate structural, encoding, or context anomalies. | Amber warning badge; verify destination before interacting |
| **High risk** | `70–100` | Strong combined heuristic evidence. | Red warning badge; `Strict` mode requires confirmation interstitial |
| **Verified Threat** | *Signed DB* | Exact URL, hostname, domain, or path match in signed threat store. | **Blocked** via `declarativeNetRequest` / interstitial (no override) |

> **Important:** A heuristic score of `100` reflects maximum combined heuristic evidence, **not** 100% certainty. Conversely, `0` (`Low risk`) does not guarantee a site is safe.
