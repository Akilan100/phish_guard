"use strict";
importScripts("../core/settings.js", "../core/psl.js", "../content/content.js", "../core/threats.js", "threat-store.js", "navigation.js", "../ai/ai.js", "../ai/ai-service.js");

const threatStore = pgThreatStore.create(pgThreats, PhishGuardEngine, chrome.storage.local);
const alarmName = "phishguard-threat-updates";
let pending = Promise.resolve();
function enqueue(task) {
  const result = pending.then(task);
  pending = result.catch(() => {});
  return result;
}
const originPattern = endpoint => {
  const url = new URL(endpoint);
  return url.protocol + "//" + url.hostname + "/*";
};
const hasPermission = endpoint => chrome.permissions.contains({ origins: [originPattern(endpoint)] });

async function schedule() {
  const config = await threatStore.configuration();
  if (config.mode !== "automatic") { await chrome.alarms.clear(alarmName); return; }
  if (!await chrome.alarms.get(alarmName)) {
    await chrome.alarms.create(alarmName, { delayInMinutes: 1, periodInMinutes: 15 });
  }
}
const expiryAlarm = "phishguard-rule-expiry";
const pendingNavigation = new Map();
const statsKey = pgSettings.PROTECTION_COUNTERS;
let installedRules = { count: 0, error: false };

async function increment(key) {
  const record = (await chrome.storage.local.get(statsKey))[statsKey] || {};
  const value = Number.isSafeInteger(record[key]) && record[key] >= 0 ? record[key] : 0;
  await chrome.storage.local.set({ [statsKey]: { ...record, [key]: Math.min(value + 1, Number.MAX_SAFE_INTEGER) } });
}

async function synchronize() {
  const prefs = (await pgSettings.load()).prefs;
  const db = await threatStore.recover();
  const now = Date.now();
  const target = pgNavigation.generate(db?.entries || [], prefs, now);
  const existing = await chrome.declarativeNetRequest.getSessionRules();
  const key = rule => JSON.stringify([rule.priority, rule.action.type, rule.condition.regexFilter,
    rule.condition.isUrlFilterCaseSensitive, rule.condition.resourceTypes]);
  const wanted = new Map(target.map(rule => [rule.id, key(rule)]));
  const original = new Map(existing.map(rule => [rule.id, key(rule)]));
  const removeRuleIds = existing.filter(rule => wanted.get(rule.id) !== key(rule)).map(rule => rule.id);
  const addRules = target.filter(rule => original.get(rule.id) !== key(rule));
  try {
    for (const rule of addRules) {
      const info = await chrome.declarativeNetRequest.isRegexSupported({
        regex: rule.condition.regexFilter, isCaseSensitive: true,
      });
      if (!info.isSupported) throw Error("Browser rejected a scoped rule.");
    }
    if (removeRuleIds.length || addRules.length) await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds, addRules });
    installedRules = { count: target.length, error: false };
  } catch {
    await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: existing.map(rule => rule.id) }).catch(() => {});
    installedRules = { count: 0, error: true };
  }
  const eligible = db?.entries.filter(item => item.expiresAt > now) || [];
  const cutoff = Math.min(db?.expiresAt ?? Infinity, ...eligible.map(item => item.expiresAt));
  if (target.length && cutoff < Infinity) await chrome.alarms.create(expiryAlarm, { when: cutoff });
  else await chrome.alarms.clear(expiryAlarm);
  return installedRules;
}

async function navigationData() {
  const local = await threatStore.recover();
  return { entries: local?.entries ?? [], expiresAt: local?.expiresAt ?? 0 };
}

async function issueNavigation(request, sender) {
  if (typeof request.url !== "string" || request.url.length > 8192) throw Error("Destination unavailable.");
  if (typeof request.base !== "string" || request.base.length > 8192 ||
      typeof request.text !== "string" || request.text.length > 512) throw Error("Destination unavailable.");
  const raw = request.url;
  const resolved = new URL(raw, request.base).href;
  const preferences = (await pgSettings.load()).prefs;
  const analysis = PhishGuardEngine.analyzeRisk(raw, request.base, request.text);
  const threat = (await threatStore.recover())?.match(resolved);
  const choice = pgSettings.navigation(preferences, analysis, threat);
  if (choice.action !== "block" && choice.action !== "confirm") return { action: choice.action };
  const handle = crypto.randomUUID();
  for (const [key, item] of pendingNavigation) if (item.until < Date.now()) pendingNavigation.delete(key);
  for (const [key, item] of pendingNavigation) if (item.tab === sender.tab.id) pendingNavigation.delete(key);
  if (pendingNavigation.size >= 32) pendingNavigation.delete(pendingNavigation.keys().next().value);
  const destination = pgThreats.webURL(resolved);
  pendingNavigation.set(handle, {
    tab: sender.tab.id, until: Date.now() + 120000, hostname: analysis.hostname,
    score: analysis.s, reason: analysis.evidence[0]?.observation || analysis.summary,
    verified: choice.verified, source: threat?.source || "",
    url: !choice.verified && destination && !destination.search ? destination.href : null,
  });
  await increment(choice.verified ? "verifiedLinkWarnings" : "heuristicConfirmations");
  await chrome.tabs.update(sender.tab.id, { url: chrome.runtime.getURL("src/ui/warning.html") + "#" + handle });
  return { action: choice.action, handled: true };
}

async function warning(request, sender, proceed = false) {
  const item = pendingNavigation.get(request.handle);
  if (!item || item.tab !== sender.tab?.id || item.until < Date.now()) throw Error("Warning details expired.");
  if (!proceed) return { hostname: item.hostname, score: item.score, reason: item.reason, verified: item.verified,
    source: item.source, overridable: Boolean(item.url && !item.verified) };
  if (!item.url || item.verified) throw Error("Verified threats cannot be bypassed from this page.");
  if ((await threatStore.recover())?.match(item.url)) throw Error("This destination now matches verified threat data.");
  pendingNavigation.delete(request.handle);
  await increment("overrides");
  await chrome.tabs.update(item.tab, { url: item.url });
  return true;
}

async function message(request, sender) {
  switch (request.type) {
    case "threat-status": {
      const stats = (await chrome.storage.local.get(statsKey))[statsKey] || {};
      return { ...await threatStore.status(), rules: installedRules, stats };
    }
    case "navigation-data": return navigationData();
    case "navigation-check": return issueNavigation(request, sender);
    case "warning-data": return warning(request, sender);
    case "warning-continue": return warning(request, sender, true);
    case "threat-match": {
      const database = await threatStore.recover();
      return { version: database?.version ?? null, match: pgThreats.publicMatch(database?.match(request.url)) };
    }
    case "threat-configure": {
      const previous = await threatStore.configuration();
      if (request.config?.endpoint && (!pgThreats.endpoint(request.config.endpoint) || !await hasPermission(request.config.endpoint))) {
        throw Error("Grant access to the configured update origin first.");
      }
      await threatStore.configure(request.config);
      const current = await threatStore.configuration();
      const ai = await pgAIService.state();
      if (previous.endpoint && (!ai.endpoint || originPattern(previous.endpoint) !== originPattern(ai.endpoint)) &&
          (!current.endpoint || originPattern(previous.endpoint) !== originPattern(current.endpoint))) {
        await chrome.permissions.remove({ origins: [originPattern(previous.endpoint)] });
      }
      await schedule();
      return threatStore.status();
    }
    case "threat-import":
      await threatStore.install(request.bundle);
      await increment("intelligenceUpdates");
      await synchronize();
      return threatStore.status();
    case "threat-download":
      if (await threatStore.download(fetch, hasPermission, true)) await synchronize();
      return threatStore.status();
    case "factory-reset": {
      const previous = await threatStore.configuration();
      await threatStore.reset();
      await pgAIService.save(pgAI.defaultConfig, "", true);
      await pgSettings.reset();
      pendingNavigation.clear();
      await schedule();
      await synchronize();
      if (previous.endpoint) await chrome.permissions.remove({ origins: [originPattern(previous.endpoint)] });
      return true;
    }
    case "threat-reset": {
      const config = await threatStore.configuration();
      await threatStore.reset();
      await schedule();
      await synchronize();
      const ai = await pgAIService.state();
      if (config.endpoint && (!ai.endpoint || originPattern(config.endpoint) !== originPattern(ai.endpoint))) {
        await chrome.permissions.remove({ origins: [originPattern(config.endpoint)] });
      }
      return threatStore.status();
    }
    default: throw Error("Unsupported extension message.");
  }
}
chrome.runtime.onMessage.addListener((request, sender, respond) => {
  if (sender.id !== chrome.runtime.id || !request || typeof request.type !== "string") return false;
  const options = sender.url === chrome.runtime.getURL("src/ui/options.html");
  const popup = sender.url === chrome.runtime.getURL("src/ui/popup.html");
  const warningPage = typeof sender.url === "string" && sender.url.split("#")[0] === chrome.runtime.getURL("src/ui/warning.html");
  const content = sender.tab && sender.frameId === 0 && /^https?:/.test(sender.url || "");
  if ((options || popup) && request.type.startsWith("ai-")) {
    let task;
    if (request.type === "ai-state") task = pgAIService.state();
    if (options && request.type === "ai-save") task = enqueue(() => pgAIService.save(request.config, request.token, request.clear));
    if (popup && request.type === "ai-explain") task = pgAIService.explain(request);
    if (popup && request.type === "ai-cancel") task = Promise.resolve(pgAIService.cancel(request.id));
    if (!task) return false;
    task.then(value => respond({ ok: true, value }), error => respond({ ok: false, error: error.message.slice(0, 180) }));
    return true;
  }
  const allowed = options && ["threat-status", "threat-configure", "threat-import", "threat-download", "threat-reset", "threat-match", "factory-reset"].includes(request.type) ||
    popup && ["threat-status", "threat-match"].includes(request.type) ||
    warningPage && ["warning-data", "warning-continue"].includes(request.type) ||
    content && ["navigation-data", "navigation-check"].includes(request.type);
  if (!allowed) return false;
  enqueue(() => message(request, sender)).then(value => respond({ ok: true, value }), error => {
    respond({ ok: false, error: error instanceof Error ? error.message.slice(0, 180) : "Threat operation failed." });
  });
  return true;
});
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === expiryAlarm) void enqueue(synchronize).catch(() => {});
  if (alarm.name === alarmName) void enqueue(async () => {
    if (await threatStore.download(fetch, hasPermission, false)) await synchronize();
  }).catch(() => {});
});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[pgSettings.KEY]) void enqueue(synchronize).catch(() => {});
});
function initialize() {
  void enqueue(async () => { await schedule(); await synchronize(); }).catch(() => {});
}
chrome.runtime.onStartup.addListener(initialize);
chrome.runtime.onInstalled.addListener(initialize);
initialize();
