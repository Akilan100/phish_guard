const assert = require("node:assert/strict");
const { score, isIP } = require("./content.js");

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

// Legitimate domains stay Safe (0)
assert.equal(score("https://www.bbc.co.uk/news").s, 0);
assert.equal(score("https://login.microsoft.com").s, 0);
assert.equal(score("mailto:user@example.com"), null);

console.log("All checks passed.");
