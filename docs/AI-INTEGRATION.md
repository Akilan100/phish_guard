# Optional AI Integration

PhishGuard Lite always renders deterministic explanations first. Optional AI integration is **disabled by default** and **cannot** alter heuristic scores, risk classifications, or blocking decisions.

## Supported Providers (`src/ai/ai.js`)

1. **Offline explanations (`deterministic`)** *(Default)* — Zero network calls; uses the built-in evidence library.
2. **Chrome on-device model (`browser`)** — Uses Chrome's built-in Prompt API when a model is already ready (`availability() === "available"`).
3. **Local inference server (`local`)** — Connects to user-approved loopback endpoints (`http://localhost/.../chat/completions` or `http://127.0.0.1/.../chat/completions`, such as Ollama or a local OpenAI-compatible server).
4. **External HTTPS provider (`external`)** — Requires an explicit `https://` `/chat/completions` endpoint (no custom ports, no embedded credentials), optional origin permission grant, and explicit consent checkbox.

## Privacy & Prompt-Injection Safeguards

- **Minimized Payload:** Sends only `{ s, classification, ids, verified, uncertain }`—**never** URLs, hostnames, page labels, cookies, or threat metadata.
- **Constrained Output:** The model must return JSON selecting at most **2** signal IDs from the supplied list (`{"ids":[...]}`). The extension validates the IDs against `PhishGuardEngine.signalIds` and renders its own local wording.
- **Session-Only Credentials:** Optional API bearer tokens are stored in `chrome.storage.session` (cleared on browser restart or via **Remove session token**).

## Verification Status

Live external AI providers and live Chrome Prompt API models were **not** verified end-to-end in release testing (the local Chrome Prompt API timed out in headless testing). AI UI flows were verified using mocked provider fixtures.
