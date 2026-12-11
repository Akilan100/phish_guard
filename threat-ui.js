"use strict";
(() => {
  const el = id => document.getElementById(id);
  const notice = message => { el("update-message").textContent = message; };
  async function send(type, input) {
    const response = await chrome.runtime.sendMessage({ type, ...input });
    if (!response?.ok) throw Error(response?.error || "Update service is unavailable.");
    return response.value;
  }
  function render(data, populate = true) {
    if (populate) {
      el("update-mode").value = data.mode;
      el("update-endpoint").value = data.endpoint || "";
      el("update-interval").value = String(data.interval);
    }
    el("download-update").disabled = data.mode === "offline";
    const status = [data.version ? "Version " + data.version + " · " + data.entries + " verified entries" : "Database unavailable."];
    if (data.trustedKey) status.push("Trusted public key configured.");
    if (data.lastSuccess) status.push("Last installation " + new Date(data.lastSuccess).toLocaleString() + ".");
    if (data.recovered) status.push("Using prior valid data.");
    if (data.error) status.push("The last download failed.");
    el("threat-status").textContent = status.join(" ");
  }
  el("update-config").addEventListener("submit", async event => {
    event.preventDefault();
    try {
      const raw = el("update-endpoint").value.trim();
      const endpoint = raw ? pgThreats.endpoint(raw) : null;
      if (raw && !endpoint) throw Error("Enter a direct HTTPS endpoint without query, fragment, credentials or nondefault port.");
      const input = el("update-key").value.trim();
      const key = input ? pgThreats.normalizeKey(JSON.parse(input)) : undefined;
      if (input && !key) throw Error("Enter a public P-256 JWK.");
      const mode = el("update-mode").value;
      if (endpoint && !await chrome.permissions.request({ origins: [new URL(endpoint).origin + "/*"] })) throw Error("Update origin access was declined.");
      render(await send("threat-configure", { config: { mode, endpoint, key, interval: Number(el("update-interval").value) } }));
      el("update-key").value = "";
      notice("Update settings saved.");
    } catch (error) { notice(error instanceof SyntaxError ? "The public key or update file has invalid JSON." : error.message); }
  });
  el("update-file").addEventListener("change", async event => {
    try {
      const file = event.target.files[0];
      if (!file) return;
      if (file.size > pgThreats.MAX_BYTES * 2) throw Error("Update file exceeds the size limit.");
      render(await send("threat-import", { bundle: JSON.parse(await file.text()) }), false);
      notice("Signed update installed.");
    } catch (error) { notice(error instanceof SyntaxError ? "Invalid update file JSON." : error.message); }
    finally { event.target.value = ""; }
  });
  el("download-update").addEventListener("click", async () => {
    try { render(await send("threat-download"), false); notice("Update check finished."); }
    catch (error) {
      notice(error.message);
      send("threat-status").then(data => render(data, false)).catch(() => {});
    }
  });
  el("reset-update").addEventListener("click", async () => {
    if (!window.confirm("Remove the local threat database, trusted key and update preferences?")) return;
    try { render(await send("threat-reset")); notice("Threat intelligence reset."); }
    catch (error) { notice(error.message); }
  });
  send("threat-status").then(render).catch(() => notice("Update service is unavailable."));
})();
