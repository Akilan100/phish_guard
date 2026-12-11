# Threat Intelligence & Signed Update System

PhishGuard Lite ships with an **empty** threat database and **no preconfigured update publisher**.

## Verification & Integrity

- **Cryptographic Signature:** Every threat package requires an operator-supplied **ECDSA P-256 public JWK**.
- **Manifest Digest:** The background worker (`src/background/threat-store.js`) verifies the ECDSA signature over `(sequence, validity window, SHA-256 data digest)` before accepting any entries.
- **Anti-Rollback & Recovery:** Lower sequence numbers are rejected, package sizes are bounded, `chrome.alarms` schedules automatic cleanup on entry expiry, and the last-known-good (LKG) signed copy is retained for recovery.

## Matching Scopes

`src/core/threats.js` evaluates entries across:
- Exact URL
- Hostname
- Registrable domain (PSL)
- Path prefix scope

Verified matches sync into Chrome's `declarativeNetRequest` main-frame session rules (`src/background/navigation.js`).

## Update Modes

- **Offline (Default):** Zero network requests. Operators can import signed local JSON packages via Settings.
- **Manual / Automatic HTTPS:** Fetches from a user-configured HTTPS publisher using `GET` with `credentials: "omit"`, `referrerPolicy: "no-referrer"`, and `redirect: "error"`. No browsing or scan data is transmitted.

## Production Readiness Status

Signing and update verification have been tested on **signed synthetic loopback fixtures**. Production publisher hosting, managed signing keys, and third-party feed redistribution rights (e.g., PhishTank / OpenPhish licensing) must be provisioned by the release owner before public deployment.
