const pgThreatStore = (() => {
  function create(api, engine, area, now = Date.now) {
    let cache;
    async function configuration() {
      const current = (await area.get(api.configKey))[api.configKey] || {};
      return { key: api.normalizeKey(current.key), endpoint: api.endpoint(current.endpoint),
        mode: ["manual", "automatic"].includes(current.mode) ? current.mode : "offline",
        interval: [60, 360, 1440].includes(current.interval) ? current.interval : 360,
        lastAttempt: Number.isSafeInteger(current.lastAttempt) ? current.lastAttempt : 0,
        failures: Number.isSafeInteger(current.failures) ? Math.min(10, Math.max(0, current.failures)) : 0,
        error: current.error === true };
    }
    async function configure(input) {
      const previous = await configuration();
      const key = input.key ? api.normalizeKey(input.key) : previous.key;
      if (input.key && !key) throw Error("Enter a valid public P-256 verification key.");
      if (previous.key && JSON.stringify(key) !== JSON.stringify(previous.key)) throw Error("Reset update trust before changing keys.");
      const target = input.endpoint ? api.endpoint(input.endpoint) : null;
      if (input.endpoint && !target) throw Error("Use a direct HTTPS endpoint without credentials, a port, a query or a fragment.");
      const mode = input.mode;
      if (!["offline", "manual", "automatic"].includes(mode)) throw Error("Invalid update mode.");
      const interval = Number(input.interval);
      if (![60, 360, 1440].includes(interval)) throw Error("Invalid update interval.");
      if (mode !== "offline" && (!key || !target)) throw Error("Set a trusted public key and an HTTPS update endpoint first.");
      if (key) await crypto.subtle.importKey("jwk", key, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      await area.set({ [api.configKey]: { key, endpoint: target, mode, interval, lastAttempt: 0, failures: 0, error: false } });
      cache = undefined;
    }
    async function recover() {
      if (cache && cache.expiresAt > now()) return cache;
      const config = await configuration();
      const state = (await area.get(api.stateKey))[api.stateKey] || {};
      for (const [index, bundle] of [state.active, state.previous].entries()) {
        if (!bundle) continue;
        try {
          const data = await api.validate(bundle, config.key, engine, now());
          cache = { ...data, match: api.matcher(data.entries), recovered: index === 1, installedAt: state.installedAt || 0 };
          return cache;
        } catch { /* Attempt to recover the prior signed package. */ }
      }
      cache = undefined;
      return null;
    }
    async function install(bundle) {
      const config = await configuration();
      if (!config.key) throw Error("Configure a trusted verification key first.");
      const next = await api.validate(bundle, config.key, engine, now());
      const state = (await area.get(api.stateKey))[api.stateKey] || {};
      const maximum = Math.max(Number.isSafeInteger(state.maximum) ? state.maximum : 0,
        (await recover())?.version ?? 0);
      if (next.version <= maximum) throw Error("Update version is not newer than the installed trust history.");
      const valid = cache;
      const previous = valid ? (valid.recovered ? state.previous : state.active) : null;
      await area.set({ [api.stateKey]: { ...state, maximum: next.version, active: bundle, previous, installedAt: now() } });
      cache = { ...next, match: api.matcher(next.entries), recovered: false, installedAt: now() };
      return cache;
    }
    async function reset() {
      await area.remove([api.configKey, api.stateKey]);
      cache = undefined;
    }
    async function status() {
      const config = await configuration();
      const data = await recover();
      return { trustedKey: !!config.key, mode: config.mode, endpoint: config.endpoint, interval: config.interval,
        version: data?.version ?? null, expiresAt: data?.expiresAt ?? null, lastSuccess: data?.installedAt ?? null,
        recovered: data?.recovered ?? false, error: config.error, entries: data?.entries.filter(x => x.expiresAt > now()).length ?? 0 };
    }
    async function download(fetcher, granted, force) {
      const config = await configuration();
      if (config.mode === "offline" || (!force && config.mode !== "automatic") || !config.endpoint ||
          !await granted(config.endpoint)) throw Error("Network updates are unavailable in the current configuration.");
      const intervalMs = Math.max(config.interval * 60000, (2 ** config.failures) * 60000);
      if ((!force && now() - config.lastAttempt < intervalMs) || (force && config.lastAttempt && now() - config.lastAttempt < 10000)) return null;
      const attempt = { ...config, lastAttempt: now() };
      await area.set({ [api.configKey]: attempt });
      try {
        const response = await fetcher(config.endpoint, { method: "GET", credentials: "omit", referrerPolicy: "no-referrer",
          redirect: "error", cache: "no-store", signal: AbortSignal.timeout(10000) });
        if (!response.ok || !/^(?:application\/json)(?:\s*;|$)/i.test(response.headers.get("content-type") || "") ||
            !response.body) throw Error("The update server did not return a JSON package.");
        const reader = response.body.getReader();
        const decoder = new TextDecoder("utf-8", { fatal: true });
        let text = "", bytes = 0;
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          bytes += value.byteLength;
          if (bytes > api.MAX_BYTES * 2) { await reader.cancel(); throw Error("Update response is too large."); }
          text += decoder.decode(value, { stream: true });
        }
        text += decoder.decode();
        const bundle = JSON.parse(text);
        const active = await recover();
        if (active && bundle?.manifest?.version === active.version) await api.validate(bundle, config.key, engine, now());
        else await install(bundle);
        await area.set({ [api.configKey]: { ...attempt, error: false, failures: 0 } });
        return true;
      } catch {
        await area.set({ [api.configKey]: { ...attempt, error: true, failures: Math.min(10, config.failures + 1) } });
        throw Error("Threat update failed; the last valid local database remains available.");
      }
    }

    return { configure, configuration, recover, install, reset, status, download };
  }
  return { create };
})();
if (typeof module !== "undefined") module.exports = pgThreatStore;
