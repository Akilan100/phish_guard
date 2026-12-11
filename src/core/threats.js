const pgThreats = (() => {
  const MAX_BYTES = 1024 * 1024, MAX_ENTRIES = 800, DAY = 86400000;
  const configKey = "phishguard.threat-config", stateKey = "phishguard.threat-state";
  const encode = text => new TextEncoder().encode(text);
  const hex = bytes => Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
  const validTime = value => Number.isSafeInteger(value) && value > 0;
  const textToken = value => typeof value === "string" && /^[a-zA-Z0-9][a-zA-Z0-9 _.:-]{0,79}$/.test(value);
  const signatureInput = value => encode(JSON.stringify(["phishguard-threats-v1", value.version,
    value.issuedAt, value.expiresAt, value.sha256]));
  async function digest(text) { return hex(await crypto.subtle.digest("SHA-256", encode(text))); }

  function webURL(raw, forMatch = false) {
    if (typeof raw !== "string" || raw.length > 8192) return null;
    try {
      const url = new URL(raw);
      if (!["http:", "https:"].includes(url.protocol) || (!forMatch && (url.username || url.password))) return null;
      if (forMatch) {
        url.username = "";
        url.password = "";
      }
      url.hash = "";
      url.hostname = url.hostname.replace(/\.$/, "");
      return url;
    } catch { return null; }
  }

  function endpoint(value) {
    const url = webURL(value);
    if (!url || url.protocol !== "https:" || url.search || value.includes("#") || url.port) return null;
    return url.href;
  }

  function normalizeKey(input) {
    if (!input || input.kty !== "EC" || input.crv !== "P-256" ||
        typeof input.x !== "string" || typeof input.y !== "string" || Object.hasOwn(input, "d") ||
        !/^[A-Za-z0-9_-]{43}$/.test(input.x) || !/^[A-Za-z0-9_-]{43}$/.test(input.y)) return null;
    return { kty: "EC", crv: "P-256", x: input.x, y: input.y };
  }

  function entry(item, engine, now, manifestExpiry) {
    if (!item || !textToken(item.id) || !textToken(item.source) || item.status !== "verified" ||
        !validTime(item.collectedAt) || !validTime(item.confirmedAt) || !validTime(item.expiresAt) ||
        item.collectedAt > item.confirmedAt || item.confirmedAt > now + 300000 ||
        item.confirmedAt >= item.expiresAt || item.expiresAt > manifestExpiry) throw Error("Invalid threat entry.");
    if (!["url", "host", "domain", "path"].includes(item.scope)) throw Error("Invalid threat scope.");
    const result = { id: item.id, source: item.source, status: item.status, scope: item.scope,
      collectedAt: item.collectedAt, confirmedAt: item.confirmedAt, expiresAt: item.expiresAt };
    if (item.scope === "url") {
      const url = webURL(item.url);
      if (!url || url.href.length > 512 || item.url.includes("#")) throw Error("Invalid exact URL.");
      result.url = url.href;
    } else {
      const host = (typeof pgSettings !== "undefined" ? pgSettings : require("./settings.js")).hostname(item.host);
      if (!host || (item.scope === "domain" && (engine.isIP(host) || engine.registrableDomain(host) !== host))) {
        throw Error("Invalid threat hostname.");
      }
      result.host = host;
      if (item.scope === "path") {
        if (typeof item.path !== "string" || !/^\/[\x21-\x7E]{0,255}$/.test(item.path) ||
            item.path === "/" || /[?#\\]/.test(item.path) ||
            new URL("https://example.invalid" + item.path).pathname !== item.path) throw Error("Invalid threat path.");
        result.path = item.path;
      }
    }
    return result;
  }

  function prepare(entries, engine, now, expiry) {
    if (!Array.isArray(entries) || entries.length > MAX_ENTRIES) throw Error("Invalid dataset size.");
    const ids = new Set(), rules = new Map();
    for (const item of entries) {
      const candidate = entry(item, engine, now, expiry);
      if (candidate.expiresAt <= now) continue;
      if (ids.has(candidate.id)) throw Error("Duplicate threat identifier.");
      ids.add(candidate.id);
      const scope = JSON.stringify([candidate.scope, candidate.url, candidate.host, candidate.path]);
      const previous = rules.get(scope);
      if (previous) {
        if (previous.source !== candidate.source) throw Error("Conflicting threat sources for one scope.");
        continue;
      }
      rules.set(scope, candidate);
    }
    return [...rules.values()].sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  }

  async function validate(bundle, key, engine, now = Date.now()) {
    const data = bundle?.manifest;
    if (!bundle || Object.keys(bundle).some(key => !["manifest", "payload", "signature"].includes(key)) ||
        !data || Object.keys(data).some(key => !["version", "issuedAt", "expiresAt", "sha256"].includes(key)) || !validTime(data.version) || !validTime(data.issuedAt) || !validTime(data.expiresAt) ||
        data.issuedAt > now + 300000 || data.expiresAt <= now || data.expiresAt <= data.issuedAt ||
        data.expiresAt - data.issuedAt > 7 * DAY || typeof data.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(data.sha256) ||
        typeof bundle.payload !== "string" || bundle.payload.length > MAX_BYTES || encode(bundle.payload).length > MAX_BYTES ||
        typeof bundle.signature !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(bundle.signature)) throw Error("Invalid or expired update.");
    const cleanKey = normalizeKey(key);
    if (!cleanKey) throw Error("Trusted verification key unavailable.");
    const publicKey = await crypto.subtle.importKey("jwk", cleanKey, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey,
        Uint8Array.from(atob(bundle.signature), c => c.charCodeAt(0)), signatureInput(data))) throw Error("Invalid update signature.");
    if (await digest(bundle.payload) !== data.sha256) throw Error("Update integrity check failed.");
    const entries = prepare(JSON.parse(bundle.payload), engine, now, data.expiresAt);
    return { version: data.version, expiresAt: data.expiresAt, entries };
  }

  function matcher(entries) {
    const urls = new Map(), hosts = new Map(), domains = new Map(), paths = new Map();
    for (const rule of entries) {
      if (rule.scope === "url") urls.set(rule.url, rule);
      else if (rule.scope === "host") hosts.set(rule.host, rule);
      else if (rule.scope === "domain") domains.set(rule.host, rule);
      else {
        if (!paths.has(rule.host)) paths.set(rule.host, []);
        paths.get(rule.host).push(rule);
      }
    }
    return (raw, now = Date.now()) => {
      const url = webURL(raw, true);
      if (!url) return null;
      const hostname = url.hostname;
      const valid = item => item && item.expiresAt > now;
      const exact = urls.get(url.href);
      if (valid(exact)) return exact;
      const pathMatch = paths.get(hostname)?.find(item => valid(item) &&
        (url.pathname === item.path || url.pathname.startsWith(item.path.endsWith("/") ? item.path : item.path + "/")));
      if (pathMatch) return pathMatch;
      const byHost = hosts.get(hostname);
      if (valid(byHost)) return byHost;
      const labels = hostname.split(".");
      for (let start = 0; start < labels.length - 1; start++) {
        const byDomain = domains.get(labels.slice(start).join("."));
        if (valid(byDomain)) return byDomain;
      }
      return null;
    };
  }

  function publicMatch(match) {
    return match ? { id: match.id, source: match.source, scope: match.scope, status: "verified" } : null;
  }

  return { MAX_BYTES, MAX_ENTRIES, configKey, stateKey, digest, signatureInput, endpoint, normalizeKey,
    webURL, prepare, validate, matcher, publicMatch };
})();
if (typeof module !== "undefined") module.exports = pgThreats;
