"use strict";
(() => {
  const el = id => document.getElementById(id);
  let config = pgAI.defaultConfig;
  let current;
  let pending;
  let modelReady = false;
  let modelTimeout;
  const recent = new Map();
  let started = [];
  const label = { deterministic: "Offline explanations", browser: "Chrome on-device model", local: "Local inference server",
    external: "External provider" };
  function controls() {
    const active = config.provider !== "deterministic" && (config.provider !== "browser" || modelReady);
    el("explain-ai").disabled = !current || !active || !!pending;
    el("cancel-ai").hidden = !pending;
  }
  function cancel() {
    const task = pending;
    pending = null;
    if (task) {
      if (task.controller) task.controller.abort();
      else chrome.runtime.sendMessage({ type: "ai-cancel", id: task.id }).catch(() => {});
    }
    clearTimeout(modelTimeout);
    controls();
  }

  async function availability() {
    const reply = await chrome.runtime.sendMessage({ type: "ai-state" });
    config = reply?.value || pgAI.defaultConfig;
    modelReady = config.provider === "browser" && typeof LanguageModel !== "undefined" &&
      await Promise.race([LanguageModel.availability(), new Promise(resolve => setTimeout(resolve, 1500))]) === "available";
    el("ai-availability").textContent = config.provider === "browser" && !modelReady
      ? "On-device model unavailable or requires download. Offline explanations available."
      : config.provider === "deterministic" ? "Offline explanations active." : label[config.provider] + " · Explicit requests only";
    controls();
  }
  document.addEventListener("pg-new-scan", () => {
    current = null;
    cancel();
    el("ai-status").textContent = "";
    el("ai-explanation").textContent = "";
  });
  document.addEventListener("pg-analysis-ready", event => { current = event.detail; controls(); });
  el("cancel-ai").addEventListener("click", () => {
    cancel();
    el("ai-status").textContent = "Explanation canceled. Offline guidance is shown.";
  });
  el("explain-ai").addEventListener("click", async event => {
    if (!event.isTrusted || !current || pending) return;
    const { analysis, verified } = current;
    const evidence = pgAI.minimize({ ...analysis, verified }, PhishGuardEngine.signalIds);
    const task = { id: crypto.randomUUID(), controller: config.provider === "browser" ? new AbortController() : null };
    pending = task;
    el("ai-status").textContent = "Preparing explanation · " + label[config.provider];
    controls();
    try {
      let ids;
      if (task.controller) {
        const now = Date.now(), fingerprint = JSON.stringify(evidence);
        const stored = recent.get(fingerprint);
        if (stored && stored.until > now) ids = stored.ids;
        else {
          started = started.filter(time => now - time < 60000);
          if (started.length >= 6) throw Error("Rate limit reached.");
          started.push(now);
          modelTimeout = setTimeout(() => task.controller.abort(), 8000);
          ids = await pgAI.browserProvider(LanguageModel, evidence, task.controller.signal);
          if (recent.size >= 24) recent.delete(recent.keys().next().value);
          recent.set(fingerprint, { ids, until: now + 300000 });
        }
      } else {
        const response = await chrome.runtime.sendMessage({ type: "ai-explain", id: task.id, evidence });
        if (!response?.ok) throw Error("Provider unavailable.");
        ids = response.value.ids;
      }
      if (pending !== task) return;
      el("ai-explanation").textContent = pgAI.summarize(analysis, ids, verified);
      el("ai-status").textContent = "Evidence summary · " + label[config.provider];
    } catch {
      if (pending === task) el("ai-status").textContent = "AI explanation unavailable. Offline guidance is shown.";
    } finally {
      if (pending === task) cancel();
    }
  });
  availability().catch(() => { el("ai-availability").textContent = "Offline explanations available."; });
})();
