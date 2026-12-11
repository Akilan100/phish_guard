"use strict";
(() => {
  const el = id => document.getElementById(id);
  el("return").addEventListener("click", () => location.replace("about:blank"));
  const handle = location.hash.slice(1);
  if (!/^[0-9a-f-]{36}$/.test(handle)) return;
  chrome.runtime.sendMessage({ type: "warning-data", handle }).then(reply => {
    if (!reply?.ok) {
      el("warning-status").textContent = "Warning details expired. Return to safety.";
      return;
    }
    const details = reply.value;
    el("warning-heading").textContent = details.verified ? "Verified threat blocked" : "High-risk navigation";
    el("warning-host").textContent = details.hostname || "Unknown hostname";
    el("warning-reason").textContent = details.reason;
    el("warning-status").textContent = details.verified
      ? "Verified local threat match · " + details.source
      : "Heuristic analysis · " + details.score + "/100";
    el("warning-details").textContent = details.verified
      ? "The installed threat database matches this destination. Use an independently verified address."
      : "Review the destination before continuing. The link score reflects local evidence.";
    el("continue").hidden = !details.overridable;
  }).catch(() => { el("warning-status").textContent = "Warning details unavailable. Return to safety."; });
  el("continue").addEventListener("click", async () => {
    el("continue").disabled = true;
    try {
      const reply = await chrome.runtime.sendMessage({ type: "warning-continue", handle });
      if (!reply?.ok) el("warning-status").textContent = reply?.error || "Navigation is unavailable.";
    } catch { el("warning-status").textContent = "Navigation is unavailable."; }
  });
})();
