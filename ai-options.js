"use strict";
(() => {
  const el = id => document.getElementById(id);
  const status = message => { el("ai-config-status").textContent = message; };
  async function send(type, fields) {
    const reply = await chrome.runtime.sendMessage({ type, ...fields });
    if (!reply?.ok) throw Error(reply?.error || "AI settings are unavailable.");
    return reply.value;
  }
  function render(state) {
    el("ai-provider").value = state.provider;
    el("ai-endpoint").value = state.endpoint || "";
    el("ai-model").value = state.model;
    el("ai-consent").checked = state.consent;
    el("ai-token").value = "";
    status(state.provider === "browser"
      ? "Chrome checks availability on this device. A model download may be required."
      : state.provider === "deterministic" ? "Offline explanations are active." : "Provider configured for explicit requests.");
  }
  el("ai-config").addEventListener("submit", async event => {
    event.preventDefault();
    try {
      const provider = el("ai-provider").value;
      const config = pgAI.config({ provider, endpoint: el("ai-endpoint").value.trim(), model: el("ai-model").value.trim(),
        consent: el("ai-consent").checked });
      if (config.provider !== provider) throw Error("Enter a supported endpoint and model, and confirm consent if required.");
      if (config.endpoint) {
        const url = new URL(config.endpoint);
        if (!await chrome.permissions.request({ origins: [url.protocol + "//" + url.hostname + "/*"] })) throw Error("Provider origin access was declined.");
      }
      render(await send("ai-save", { config, token: el("ai-token").value }));
    } catch (error) { status(error.message); }
  });
  el("ai-clear").addEventListener("click", async () => {
    try { render(await send("ai-save", { config: await send("ai-state"), clear: true })); status("Session token removed."); }
    catch (error) { status(error.message); }
  });
  send("ai-state").then(render).catch(error => status(error.message));
})();
