const pgAIService = (() => {
  const running = new Map(), cache = new Map();
  let lastRequests = [];
  let configGeneration = 0;
  const permission = endpoint => {
    const url = new URL(endpoint);
    return url.protocol + "//" + url.hostname + "/*";
  };
  async function state() {
    return pgAI.config((await chrome.storage.local.get(pgAI.key))[pgAI.key]);
  }
  async function save(input, token, clear) {
    const next = pgAI.config(input);
    if (next.provider !== input?.provider) throw Error("Complete valid provider settings and explicitly enable external use.");
    if (next.endpoint && !await chrome.permissions.contains({ origins: [permission(next.endpoint)] })) throw Error("Grant the provider origin first.");
    if (token && (typeof token !== "string" || !/^[\x21-\x7e]{1,512}$/.test(token))) throw Error("Invalid provider token.");
    const old = await state();
    configGeneration++;
    for (const task of running.values()) task.controller.abort();
    cache.clear();
    if (clear || !next.endpoint || old.endpoint !== next.endpoint || token) await chrome.storage.session.remove(pgAI.credentialKey);
    if (token && next.endpoint) await chrome.storage.session.set({ [pgAI.credentialKey]: token });
    await chrome.storage.local.set({ [pgAI.key]: next });
    if (old.endpoint && (!next.endpoint || permission(old.endpoint) !== permission(next.endpoint))) {
      const threats = await threatStore.configuration();
      if (!threats.endpoint || permission(old.endpoint) !== permission(threats.endpoint)) {
        await chrome.permissions.remove({ origins: [permission(old.endpoint)] });
      }
    }
    return next;
  }
  async function explain(request) {
    if (typeof request.id !== "string" || !/^[a-f0-9-]{36}$/.test(request.id)) throw Error("Invalid explanation request.");
    const generation = configGeneration;
    const settings = await state();
    if (!settings.endpoint || !await chrome.permissions.contains({ origins: [permission(settings.endpoint)] })) {
      throw Error("Provider is unavailable. The offline explanation is still available.");
    }
    const evidence = pgAI.minimize(request.evidence, PhishGuardEngine.signalIds);
    const fingerprint = JSON.stringify([settings.endpoint, settings.model, evidence]);
    const now = Date.now();
    const prior = cache.get(fingerprint);
    if (prior && prior.until > now) return { ids: prior.ids, provider: settings.provider };
    if ([...running.values()].some(item => item.fingerprint === fingerprint)) throw Error("An explanation is already being prepared.");
    lastRequests = lastRequests.filter(timestamp => now - timestamp < 60000);
    if (lastRequests.length >= 6 || running.size >= 2) throw Error("Explanation rate limit reached.");
    lastRequests.push(now);
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(8000)]);
    running.set(request.id, { controller, fingerprint });
    try {
      const token = (await chrome.storage.session.get(pgAI.credentialKey))[pgAI.credentialKey];
      if (generation !== configGeneration) throw Error("AI settings changed.");
      const ids = await pgAI.endpointProvider(fetch, settings, token, evidence, signal);
      if (cache.size >= 24) cache.delete(cache.keys().next().value);
      cache.set(fingerprint, { ids, until: now + 300000 });
      return { ids, provider: settings.provider };
    } catch { throw Error("The AI provider could not return a verified explanation. Offline guidance is shown."); }
    finally { running.delete(request.id); }
  }
  return { state, save, explain, cancel: id => { running.get(id)?.controller.abort(); return true; } };
})();
