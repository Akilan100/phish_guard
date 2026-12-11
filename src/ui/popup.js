"use strict";
(() => {
  const el = id => document.getElementById(id);
  let preferences = pgSettings.defaults;
  let scanNumber = 0;

  function renderSettings() {
    document.documentElement.dataset.theme = preferences.theme;
    el("mode").value = preferences.mode;
    el("mode").disabled = false;
    el("status").textContent = (preferences.enabled ? "Link protection on" : "Link protection off") + " · Offline";
  }

  async function record(result) {
    const key = pgSettings.COUNTERS;
    const update = async () => {
      const counts = pgSettings.counters((await chrome.storage.local.get(key))[key]);
      if (result && counts.scans < Number.MAX_SAFE_INTEGER) {
        counts.scans++;
        if (result.classification === "suspicious") counts.suspicious++;
        if (result.classification === "high") counts.high++;
        await chrome.storage.local.set({ [key]: counts });
      }
      el("counts").textContent = counts.scans
        ? `${counts.scans} manual scans · ${counts.suspicious} suspicious · ${counts.high} high risk`
        : "No manual scans recorded.";
    };
    try { await navigator.locks.request(key, update); }
    catch { el("counts").textContent = "Local scan counts are unavailable."; }
  }

  el("version").textContent = "Version " + (chrome.runtime.getManifest().version_name || chrome.runtime.getManifest().version);
  el("settings").addEventListener("click", () => chrome.runtime.openOptionsPage());
  el("mode").addEventListener("change", async () => {
    try {
      const mode = el("mode").value;
      await navigator.locks.request(pgSettings.KEY, async () => {
        const { prefs } = await pgSettings.load();
        preferences = await pgSettings.save({ ...prefs, mode });
      });
      renderSettings();
    } catch { el("status").textContent = "Protection mode could not be saved."; }
  });

  el("scanner").addEventListener("submit", event => {
    event.preventDefault();
    const number = ++scanNumber;
    document.dispatchEvent(new CustomEvent("pg-new-scan"));
    const result = pgScanner.scan(el("url").value, globalThis.PhishGuardEngine);
    if (result.error) {
      el("result").hidden = true;
      el("result-status").textContent = result.error;
      return;
    }
    const { analysis } = result;
    el("result").hidden = false;
    el("result").dataset.risk = analysis.classification;
    el("result-status").textContent = "Offline analysis complete.";
    el("score-meter").value = analysis.s;
    el("risk").textContent = `${analysis.label} · ${analysis.s}/100`;
    el("destination").textContent = "Hostname: " + (analysis.hostname || "unknown");
    el("domain").textContent = "Registrable domain: " + (result.domain || "unavailable");
    el("interpretation").textContent = result.assumed ? "Assumed HTTPS · " + (result.interpreted || "unresolved destination") : "";
    el("limitation").textContent = analysis.summary;
    el("threat-result").textContent = "Checking local threat data…";
    chrome.runtime.sendMessage({ type: "threat-match", url: result.lookup }).then(reply => {
      if (scanNumber !== number) return;
      const state = reply?.value;
      el("threat-result").textContent = state?.match
        ? "Verified local threat match · " + state.match.source
        : state?.version ? "No match in the installed threat data." : "Known threat data is unavailable.";
      document.dispatchEvent(new CustomEvent("pg-analysis-ready", { detail: { analysis, verified: !!state?.match } }));
    }).catch(() => {
      if (scanNumber === number) {
        el("threat-result").textContent = "Known threat data is unavailable.";
        document.dispatchEvent(new CustomEvent("pg-analysis-ready", { detail: { analysis, verified: false } }));
      }
    });
    el("advice").textContent = analysis.recommendation;
    el("evidence").replaceChildren(...analysis.evidence.map(item => {
      const li = document.createElement("li");
      li.textContent = `${item.title} (${item.contribution} points). ${item.observation} ${item.limitation}`;
      return li;
    }));
    void record(analysis);
  });

  pgSettings.load().then(({ prefs }) => { preferences = prefs; renderSettings(); })
    .catch(() => { el("status").textContent = "Saved preferences are unavailable."; });
  chrome.runtime.sendMessage({ type: "threat-status" }).then(reply => {
    const state = reply?.value;
    if (state?.version) {
      el("threat-version").textContent = "Version " + state.version + " · " + state.entries + " verified local entries";
      const ready = state.rules?.error ? "Browser blocking could not synchronize." : (state.rules?.count || 0) + " browser blocking rules active.";
      el("threat-version").append(" " + ready);
    }
    if (state?.stats && Object.keys(state.stats).length) {
      const { verifiedLinkWarnings = 0, heuristicConfirmations = 0, overrides = 0 } = state.stats;
      el("protection-counts").textContent = `${verifiedLinkWarnings} verified link warnings · ${heuristicConfirmations} confirmations · ${overrides} overrides`;
    }
  }).catch(() => {});
  void record();
})();
