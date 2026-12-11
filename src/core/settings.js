const pgSettings = (() => {
  const KEY = "phishguard.preferences";
  const COUNTERS = "phishguard.counters";
  const PROTECTION_COUNTERS = "phishguard.protection-counters";
  const defaults = Object.freeze({
    version: 1, enabled: true, hover: true, keyboard: true, contextual: true,
    mode: "balanced", sensitivity: "standard", display: "all", theme: "dark",
    exceptions: Object.freeze([]),
  });

  function hostname(value) {
    if (typeof value !== "string" || value.length > 254) return null;
    const input = value.trim().replace(/\.$/, "");
    if (!input || /[\s/?#@\\*%]/u.test(input) || (input.includes(":") && !/^\[[0-9a-f:.]+\]$/i.test(input))) return null;
    try {
      const host = new URL("https://" + input).hostname.replace(/\.$/, "");
      if (host.startsWith("[")) return host;
      return host.length <= 253 && host.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ? host : null;
    } catch { return null; }
  }

  function normalize(input, now = Date.now()) {
    const value = input && typeof input === "object" && !Array.isArray(input) ? input : {};
    if (value.version !== undefined && value.version !== 0 && value.version !== 1) return { ...defaults, exceptions: [] };
    const result = { ...defaults, exceptions: [] };
    if (value.version === 0 && typeof value.protectionEnabled === "boolean") result.enabled = value.protectionEnabled;
    for (const key of ["enabled", "hover", "keyboard", "contextual"]) {
      if (typeof value[key] === "boolean") result[key] = value[key];
    }
    for (const [key, allowed] of Object.entries({
      mode: ["monitor", "balanced", "strict"], sensitivity: ["reduced", "standard", "increased"],
      display: ["all", "warnings"], theme: ["system", "light", "dark"],
    })) {
      if (allowed.includes(value[key])) result[key] = value[key];
    }
    const entries = new Map();
    for (const item of Array.isArray(value.exceptions) ? value.exceptions.slice(0, 50) : []) {
      const host = hostname(item?.host);
      if (host && Number.isSafeInteger(item.expires) && item.expires > now &&
          item.expires <= now + 7 * 86400000 && !entries.has(host)) entries.set(host, { host, expires: item.expires });
    }
    result.exceptions = [...entries.values()];
    return result;
  }

  function decision(prefs, analysis, { channel = "manual", now = Date.now() } = {}) {
    const interactive = channel === "hover" || channel === "keyboard";
    const exception = interactive && prefs.exceptions.some(item => item.host === analysis?.hostname && item.expires > now);
    const mode = prefs.mode;
    if (!analysis || (interactive && (!prefs.enabled || !prefs[channel] || exception))) {
      return { action: "allow", visible: false, exception, mode };
    }
    const adjusted = { reduced: 10, standard: 0, increased: -10 }[prefs.sensitivity];
    const warns = mode !== "monitor" && (analysis.s >= 70 || analysis.s >= (mode === "strict" ? 25 : 35) + adjusted);
    return { action: warns ? "warn" : "inform", visible: !interactive || warns || prefs.display === "all", exception, mode };
  }

  function navigation(prefs, analysis, threat, now = Date.now()) {
    const mode = prefs.mode;
    const exception = Boolean(prefs.exceptions.some(item => item.host === analysis?.hostname && item.expires > now));
    const verified = threat?.status === "verified";
    const result = { mode, exception, verified, score: analysis?.s ?? null, evidence: analysis?.r ?? [] };
    if (!prefs.enabled || !analysis) return { ...result, action: "allow", reason: "disabled_or_unavailable" };
    if (mode === "monitor") return { ...result, action: "inform", reason: "monitor" };
    if (verified) return { ...result, action: "block", reason: "verified_threat" };
    if (exception) return { ...result, action: "allow", reason: "temporary_heuristic_exception" };
    if (mode === "strict" && analysis.s >= 70) return { ...result, action: "confirm", reason: "high_risk" };
    const advisory = decision(prefs, analysis);
    return { ...result, action: advisory.action, reason: "heuristic_advisory" };
  }

  async function load(area = chrome.storage.local) {
    const current = (await area.get(KEY))[KEY];
    const prefs = normalize(current);
    return { prefs, migrated: JSON.stringify(current) !== JSON.stringify(prefs) };
  }
  async function save(prefs, area = chrome.storage.local) {
    const clean = normalize(prefs);
    await area.set({ [KEY]: clean });
    return clean;
  }
  async function reset(area = chrome.storage.local) {
    await area.remove([KEY, COUNTERS, PROTECTION_COUNTERS]);
    return normalize(null);
  }

  function counters(value) {
    const counts = {};
    for (const key of ["scans", "suspicious", "high"]) {
      counts[key] = Number.isSafeInteger(value?.[key]) && value[key] >= 0 ? value[key] : 0;
    }
    counts.suspicious = Math.min(counts.suspicious, counts.scans);
    counts.high = Math.min(counts.high, counts.scans - counts.suspicious);
    return counts;
  }

  return { KEY, COUNTERS, PROTECTION_COUNTERS, defaults, normalize, hostname, decision, navigation, load, save, reset, counters };
})();
if (typeof module !== "undefined") module.exports = pgSettings;
