const pgAI = (() => {
  const key = "phishguard.ai-settings";
  const credentialKey = "phishguard.ai-session-token";
  const defaultConfig = Object.freeze({ provider: "deterministic", endpoint: null, model: "", consent: false });

  function endpoint(raw, provider) {
    if (typeof raw !== "string" || raw.length > 512) return null;
    try {
      const url = new URL(raw);
      if (url.username || url.password || url.search || url.hash || !url.pathname.endsWith("/chat/completions")) return null;
      const loopback = ["localhost", "127.0.0.1"].includes(url.hostname);
      if (provider === "local" && loopback && ["http:", "https:"].includes(url.protocol)) return url.href;
      if (provider === "external" && !loopback && url.protocol === "https:" && !url.port) return url.href;
      return null;
    } catch { return null; }
  }

  function config(raw) {
    const provider = raw?.provider;
    if (provider === "browser") return { ...defaultConfig, provider };
    if (!["local", "external"].includes(provider)) return { ...defaultConfig };
    const target = endpoint(raw.endpoint, provider);
    const model = typeof raw.model === "string" && /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,119}$/.test(raw.model) ? raw.model : "";
    if (!target || !model || (provider === "external" && raw.consent !== true)) return { ...defaultConfig };
    return { provider, endpoint: target, model, consent: raw.consent === true };
  }

  function minimize(item, allowed) {
    const s = Number.isInteger(item?.s) && item.s >= 0 && item.s <= 100 ? item.s : null;
    if (s === null) throw Error("Invalid explanation evidence.");
    const classification = s >= 70 ? "high" : s >= 35 ? "suspicious" : "low";
    const source = Array.isArray(item.ids) ? item.ids : Array.isArray(item.evidence) ? item.evidence.map(x => x?.id) : [];
    const signals = [...new Set(source.slice(0, 12).filter(id => allowed.includes(id)))].slice(0, 8);
    return { s, classification, ids: signals, verified: item.verified === true, uncertain: item.destinationStatus === "unknown" || item.uncertain === true };
  }

  const prompt = input => "Select up to two observed signals worth highlighting. " +
    'Return only a JSON object matching {"ids":["observed_signal_id"]}. Select only IDs supplied in the record. ' +
    "Return an empty ids array when none are present. Evidence record: " + JSON.stringify(input);

  function selection(raw, evidence) {
    if (typeof raw !== "string" || raw.length > 1024) throw Error("Provider output exceeds the expected format.");
    const parsed = JSON.parse(raw);
    if (!parsed || Object.keys(parsed).length !== 1 || !Array.isArray(parsed.ids) ||
        parsed.ids.length > 2 || new Set(parsed.ids).size !== parsed.ids.length ||
        parsed.ids.some(id => !evidence.ids.includes(id)) || (evidence.ids.length && !parsed.ids.length)) {
      throw Error("Provider output did not match the supplied evidence.");
    }
    return parsed.ids;
  }

  async function browserProvider(model, evidence, signal) {
    if (!model || await model.availability() !== "available") throw Error("Chrome’s on-device model is unavailable or needs a model download.");
    const session = await model.create({ signal });
    try { return selection(await session.prompt(prompt(evidence), { signal }), evidence); }
    finally { session.destroy(); }
  }

  async function endpointProvider(fetcher, settings, secret, evidence, signal) {
    const headers = { "content-type": "application/json" };
    if (secret) headers.Authorization = "Bearer " + secret;
    const response = await fetcher(settings.endpoint, {
      method: "POST", credentials: "omit", redirect: "error", referrerPolicy: "no-referrer", cache: "no-store",
      headers, signal,
      body: JSON.stringify({ model: settings.model, messages: [{ role: "user", content: prompt(evidence) }],
        max_tokens: 100, stream: false }),
    });
    if (!response.ok || !response.body || !/^application\/json(?:\s*;|$)/i.test(response.headers.get("content-type") || "")) {
      throw Error("AI provider did not return a supported result.");
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let bytes = 0, data = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > 16384) { await reader.cancel(); throw Error("AI provider response exceeded the limit."); }
      data += decoder.decode(value, { stream: true });
    }
    const result = JSON.parse(data + decoder.decode());
    return selection(result?.choices?.[0]?.message?.content, evidence);
  }

  function summarize(analysis, ids, verified) {
    const selected = ids.map(id => analysis.evidence.find(item => item.id === id)?.observation).filter(Boolean);
    return [verified ? "This destination matched verified local threat intelligence." : "",
      ...selected, analysis.summary, analysis.recommendation].filter(Boolean).join(" ");
  }

  return { key, credentialKey, defaultConfig, endpoint, config, minimize, prompt, selection, browserProvider, endpointProvider, summarize };
})();
if (typeof module !== "undefined") module.exports = pgAI;
