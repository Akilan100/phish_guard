(() => {
  const TUNNELS = [
    "trycloudflare.com",
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "localtunnel.me",
    "loca.lt",
    "serveo.net",
    "pagekite.me",
    "bore.pub",
  ];
  const SUSPICIOUS_TLDS = new Set([
    "zip", "mov", "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "icu", "cam",
  ]);
  const DANGEROUS_SCHEMES = /^\s*(javascript|data|vbscript):/i;
  const BRANDS = [
    "paypal", "microsoft", "apple", "google", "amazon",
    "facebook", "netflix", "instagram", "chase", "wellsfargo", "bankofamerica",
  ];

  function isIP(h) {
    if (h.startsWith("[") && h.endsWith("]")) return true;
    if (/^0x[0-9a-f]+$/i.test(h) || /^\d+$/.test(h)) return true;
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(h)) return false;
    return h.split(".").every((o) => Number(o) <= 255);
  }

  function score(url) {
    if (DANGEROUS_SCHEMES.test(url)) return { s: 85, r: ["dangerous_scheme"] };
    try {
      const u = new URL(url);
      if (u.protocol !== "http:" && u.protocol !== "https:") return null;
      const host = u.hostname.toLowerCase().replace(/\.$/, "");
      const labels = host.replace(/^www\./, "").split(".");
      const tld = labels[labels.length - 1] || "";
      const regLen = /\.(co|com|org|net|gov|edu|ac)\.[a-z]{2}$/.test(host) ? 3 : 2;
      const sub = labels.slice(0, Math.max(0, labels.length - regLen)).join(".");
      let s = 0;
      const r = [];

      if (u.username || u.password) { s += 45; r.push("userinfo_spoof"); }
      if (TUNNELS.some((t) => host === t || host.endsWith("." + t))) { s += 60; r.push("tunnel_host"); }
      if (isIP(host)) { s += 45; r.push("ip_host"); }
      if (/xn--/.test(host) || /[^\x00-\x7F]/.test(host)) { s += 40; r.push("punycode_or_unicode"); }
      if (u.protocol === "http:") { s += 15; r.push("insecure_http"); }
      if (SUSPICIOUS_TLDS.has(tld)) { s += 20; r.push("suspicious_tld"); }
      if (/(paypa1|paypai|micr0soft|micros0ft|rnicrosoft|app1e|g00gle|goog1e|amaz0n|faceb00k|netf1ix|1nstagram)/.test(host)) { s += 40; r.push("lookalike_domain"); }
      if (sub && BRANDS.some((b) => sub.includes(b))) { s += 45; r.push("brand_subdomain"); }
      if (/(login|signin|verify|secure|account|update)/.test(host) && (host.includes("-") || SUSPICIOUS_TLDS.has(tld))) {
        s += 20; r.push("auth_lure");
      }
      if (labels.length - regLen >= 2) { s += 20; r.push("many_subdomains"); }
      if (host.split("-").length > 3) { s += 12; r.push("hyphenated"); }
      if (url.length > 90) { s += 12; r.push("very_long"); }

      return { s: Math.max(0, Math.min(100, s)), r };
    } catch {
      return { s: 80, r: ["parse_error"] };
    }
  }

  if (typeof document === "undefined") {
    if (typeof module !== "undefined") module.exports = { score, isIP };
    return;
  }

  function linkFrom(evOrTarget) {
    if (evOrTarget && typeof evOrTarget.composedPath === "function") {
      for (const n of evOrTarget.composedPath()) {
        if (n instanceof Element && n.matches("a[href]")) return n;
      }
      return null;
    }
    return evOrTarget instanceof Element ? evOrTarget.closest("a[href]") : null;
  }

  function ensure() {
    let e = document.getElementById("pg-lite");
    if (e) return e;
    e = document.createElement("div");
    e.id = "pg-lite";
    e.className = "pg-bubble pg-ok";
    e.innerHTML = "<b class='title'>Checking…</b><div class='sub'></div><div class='u'></div>";
    document.documentElement.appendChild(e);
    return e;
  }

  function place(el, x, y) {
    const pad = 8;
    const rect = el.getBoundingClientRect();
    const left = Math.max(pad, Math.min(x + 12, window.innerWidth - rect.width - pad));
    const top = Math.max(pad, Math.min(y + 12, window.innerHeight - rect.height - pad));
    el.style.left = left + "px";
    el.style.top = top + "px";
  }

  function show(a, x, y) {
    const href = a.href;
    const res = score(href);
    if (!res) return;
    const el = ensure();
    el.className = "pg-bubble " + (res.s >= 70 ? "pg-bad" : res.s >= 35 ? "pg-mid" : "pg-ok");
    el.querySelector(".title").textContent = (res.s >= 70 ? "Phishing" : res.s >= 35 ? "Suspicious" : "Safe") + " — " + res.s + "%";
    el.querySelector(".sub").textContent = res.r.join(", ");
    el.querySelector(".u").textContent = href.length > 160 ? href.slice(0, 157) + "…" : href;
    el.style.display = "block";
    place(el, x, y);
  }

  function hide() {
    const el = document.getElementById("pg-lite");
    if (el) el.style.display = "none";
  }

  document.addEventListener("mouseover", (ev) => { const a = linkFrom(ev); if (a) show(a, ev.clientX, ev.clientY); }, true);
  document.addEventListener("mouseout", (ev) => { const a = linkFrom(ev); if (a && linkFrom(ev.relatedTarget) !== a) hide(); }, true);
  document.addEventListener("mousemove", (ev) => { const el = document.getElementById("pg-lite"); if (el && el.style.display !== "none") place(el, ev.clientX, ev.clientY); });
  document.addEventListener("focusin", (ev) => { const a = linkFrom(ev); if (!a) return; const r = a.getBoundingClientRect(); show(a, r.left, r.bottom); }, true);
  document.addEventListener("focusout", (ev) => { const a = linkFrom(ev); if (a && linkFrom(ev.relatedTarget) !== a) hide(); }, true);
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") hide(); }, true);
  window.addEventListener("scroll", hide, true);
})();
