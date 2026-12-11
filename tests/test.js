const assert = require("node:assert/strict");
const { score, isIP } = require("../src/content/content.js");

// Tunnel boundary & modern hosts
assert.ok(score("https://foo.ngrok-free.app/login").r.includes("tunnel_host"));
assert.ok(!score("https://myngrok.io/").r.includes("tunnel_host"));

// IP validation (IPv4 octets, IPv6, hex, decimal)
assert.equal(isIP("192.168.1.1"), true);
assert.equal(isIP("999.999.999.999"), false);
assert.equal(isIP("[::1]"), true);
assert.equal(isIP("0x7f000001"), true);

// Userinfo spoofing, dangerous schemes, HTTP, lookalike & auth lures
assert.ok(score("https://paypal.com@evil.com").s >= 35);
assert.ok(score("javascript:alert(1)").s >= 70);
assert.ok(score("http://example.com").r.includes("insecure_http"));
assert.ok(score("https://paypa1.com").s >= 35);
assert.ok(score("https://login-microsoft.xyz").s >= 35);

// Legitimate domains stay Safe (0) & ccTLD subdomain handling
assert.equal(score("https://www.bbc.co.uk/news").s, 0);
assert.equal(score("http://mail.bbc.co.uk").s, 15);
assert.ok(score("https://a.b.bbc.co.uk").r.includes("many_subdomains"));
assert.equal(score("https://login.microsoft.com").s, 0);
assert.equal(score("mailto:user@example.com"), null);

// Brand-in-subdomain, whitespace scheme, expanded lookalikes
assert.ok(score("https://paypal.com.evil.com").r.includes("brand_subdomain"));
assert.ok(score("https://paypal.com.evil.com").s >= 35);
assert.ok(score("  javascript:alert(1)").s >= 70);
assert.ok(score("https://rnicrosoft.com").s >= 35);

// DOM & Shadow DOM event lifecycle checks
const fs = require("node:fs");
const vm = require("node:vm");
class MockElement {
  constructor(tag, href) {
    this.tagName = tag;
    this.href = href || "";
    this.style = {};
    this.isConnected = true;
    this.children = { "pg-lite": null };
    this._parts = { ".title": { textContent: "" }, ".sub": { textContent: "" }, ".u": { textContent: "" } };
  }
  attachShadow() { return { append: (...nodes) => { nodes.forEach(n => { if (n.className) this._parts["." + n.className] = n; }); } }; }
  matches(sel) { return sel === "a[href]" && this.tagName === "A" && Boolean(this.href); }
  closest(sel) { return this.matches(sel) ? this : null; }
  querySelector(sel) { return this._parts[sel] || null; }
  getBoundingClientRect() { return { left: 10, bottom: 20, width: 200, height: 50 }; }
}
const listeners = {};
let bubble = null;
const mockDoc = {
  documentElement: { appendChild(el) { bubble = el; } },
  getElementById(id) { return id === "pg-lite" ? bubble : null; },
  createElement(tag) { return new MockElement(tag.toUpperCase()); },
  addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
};
const mockWin = {
  innerWidth: 1024, innerHeight: 768,
  addEventListener(type, fn) { (listeners["win:" + type] ||= []).push(fn); },
};
const { icann: pgIcannSuffixes, privateRules: pgPrivateSuffixes } = require("../src/core/psl.js");
const pgSettings = require("../src/core/settings.js");
vm.runInNewContext(fs.readFileSync(require.resolve("../src/content/content.js"), "utf8"), {
  document: mockDoc, window: mockWin, Element: MockElement, URL, Set, Math, Number,
  CSSStyleSheet: class { replaceSync() {} },
  pgIcannSuffixes, pgPrivateSuffixes, pgSettings,
});
const shadowLink = new MockElement("A", "https://paypal.com.evil.com/login");
listeners.mouseover[0]({ composedPath: () => [shadowLink], clientX: 50, clientY: 60 });
assert.equal(bubble.style.display, "block");
assert.ok(bubble.className.includes("pg-mid"));
assert.ok(bubble._parts[".title"].textContent.startsWith("Suspicious"));
listeners.keydown[0]({ key: "Escape" });
assert.equal(bubble.style.display, "none");
listeners.focusin[0]({ composedPath: () => [shadowLink] });
assert.equal(bubble.style.display, "block");
listeners["win:scroll"][0]();
assert.equal(bubble.style.display, "none");

console.log("All checks passed.");
