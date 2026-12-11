const pgNavigation = (() => {
  const RULE_ID_LIMIT = 2147483647;
  const idFor = name => {
    let hash = 2166136261;
    for (const char of name) hash = Math.imul(hash ^ char.charCodeAt(0), 16777619);
    return ((hash >>> 0) % RULE_ID_LIMIT) + 1;
  };
  const literal = value => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  function pattern(entry) {
    const authority = "(?:[^/?#@]*@)?";
    if (entry.scope === "url") {
      const url = new URL(entry.url);
      return "^" + literal(url.protocol + "//") + authority + literal(url.hostname) + (url.hostname.startsWith("[") ? "" : "\\.?") +
        literal((url.port ? ":" + url.port : "") + url.pathname + url.search) + "$";
    }
    const subdomains = entry.scope === "domain" ? "(?:[a-zA-Z0-9_-]+\\.)*" : "";
    const origin = "^https?://" + authority + subdomains + literal(entry.host) + (entry.host.startsWith("[") ? "" : "\\.?") + "(?::[0-9]+)?";
    if (entry.scope !== "path") return origin + "/";
    return origin + literal(entry.path) + (entry.path.endsWith("/") ? "" : "(?:[/?]|$)");
  }

  function generate(entries, prefs, now = Date.now()) {
    if (!prefs.enabled || prefs.mode === "monitor") return [];
    const used = new Set();
    const rules = [];
    for (const entry of entries) {
      if (entry.expiresAt <= now || entry.status !== "verified") continue;
      let id = idFor(entry.id);
      while (used.has(id)) id = id % RULE_ID_LIMIT + 1;
      used.add(id);
      rules.push({ id, priority: 1, action: { type: "block" }, condition: {
        regexFilter: pattern(entry), isUrlFilterCaseSensitive: true, resourceTypes: ["main_frame"],
      } });
    }
    return rules;
  }

  return { generate, pattern };
})();
if (typeof module !== "undefined") module.exports = pgNavigation;
