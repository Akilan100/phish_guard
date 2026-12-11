"use strict";
(() => {
  const el = id => document.getElementById(id);
  const form = el("preferences");
  el("settings-version").textContent = "PhishGuard Lite " + (chrome.runtime.getManifest().version_name || chrome.runtime.getManifest().version);
  const status = message => { el("settings-status").textContent = message; };
  const keys = ["enabled", "hover", "keyboard", "contextual", "mode", "sensitivity", "display", "theme"];

  function render(prefs, populate = true) {
    if (populate) {
      for (const key of keys) {
        const input = form.elements.namedItem(key);
        if (input.type === "checkbox") input.checked = prefs[key];
        else input.value = prefs[key];
      }
    }
    for (const group of form.querySelectorAll("fieldset")) group.disabled = false;
    document.documentElement.dataset.theme = prefs.theme;
    el("exceptions").replaceChildren(...prefs.exceptions.map(({ host, expires }) => {
      const item = document.createElement("li");
      const remove = document.createElement("button");
      remove.type = "button";
      remove.textContent = "Remove";
      remove.setAttribute("aria-label", "Remove " + host);
      item.append(host + " · Expires " + new Date(expires).toLocaleString() + " ", remove);
      remove.addEventListener("click", () => change(settings => {
        settings.exceptions = settings.exceptions.filter(entry => entry.host !== host);
      }, "Exception removed.", false));
      return item;
    }));
  }

  async function change(updater, message, populate = true) {
    try {
      await navigator.locks.request(pgSettings.KEY, async () => {
        const { prefs } = await pgSettings.load();
        updater(prefs);
        render(await pgSettings.save(prefs), populate);
      });
      status(message);
    } catch (error) { status(error instanceof RangeError ? error.message : "Preferences could not be saved."); }
  }

  form.addEventListener("submit", event => {
    event.preventDefault();
    void change(prefs => {
      for (const key of keys) {
        const input = form.elements.namedItem(key);
        prefs[key] = input.type === "checkbox" ? input.checked : input.value;
      }
    }, "Preferences saved.");
  });
  el("exception").addEventListener("submit", event => {
    event.preventDefault();
    const host = pgSettings.hostname(el("host").value);
    if (!host) { status("Enter one exact hostname without a URL, port, or wildcard."); return; }
    void change(prefs => {
      prefs.exceptions = prefs.exceptions.filter(item => item.host !== host);
      if (prefs.exceptions.length >= 50) throw new RangeError("Remove an exception before adding another.");
      prefs.exceptions.push({ host, expires: Date.now() + Number(el("duration").value) * 3600000 });
    }, "Exception saved.", false);
  });
  el("reset").addEventListener("click", async () => {
    if (!window.confirm("Reset all extension data, including settings, counters, the threat database, trusted key and AI configuration?")) return;
    try {
      await navigator.locks.request(pgSettings.KEY, () => navigator.locks.request(pgSettings.COUNTERS, async () => {
        const reply = await chrome.runtime.sendMessage({ type: "factory-reset" });
        if (!reply?.ok) throw Error("Reset failed.");
      }));
      location.reload();
    }
    catch { status("Settings could not be reset."); }
  });
  navigator.locks.request(pgSettings.KEY, async () => {
    const { prefs, migrated } = await pgSettings.load();
    render(migrated ? await pgSettings.save(prefs) : prefs);
  }).catch(() => status("Preferences could not be loaded."));
})();
