(() => {
  const suffixes = typeof module === "undefined"
    ? { icann: pgIcannSuffixes, privateRules: pgPrivateSuffixes }
    : require("../core/psl.js");
  function registrableDomain(host) {
    if (typeof host !== "string" || !host || host.length > 254 || /[\s/@?#\\:]/.test(host)) return null;
    if (/[^\x00-\x7f]/.test(host)) {
      try { host = new URL("https://" + host).hostname; } catch { return null; }
    }
    const labels = host.toLowerCase().replace(/\.$/, "").split(".");
    if (labels.includes("")) return null;
    const { suffix } = suffixBoundary(labels);
    return labels.length > suffix ? labels.slice(-suffix - 1).join(".") : null;
  }

  function suffixBoundary(labels) {
    const { icann, privateRules } = suffixes;
    let suffix = 1;
    let shared = false;
    for (let i = 0; i < labels.length; i++) {
      const tail = labels.slice(i).join(".");
      if (icann.has("!" + tail)) return { suffix: labels.length - i - 1, shared: false };
      if (privateRules.has("!" + tail)) return { suffix: labels.length - i - 1, shared: true };
      const wildcard = i && (icann.has("*." + tail) || privateRules.has("*." + tail));
      if (!wildcard && !icann.has(tail) && !privateRules.has(tail)) continue;
      const length = labels.length - i + (wildcard ? 1 : 0);
      if (length < suffix) continue;
      const privateMatch = privateRules.has(wildcard ? "*." + tail : tail);
      if (length > suffix || privateMatch) {
        suffix = length;
        shared = privateMatch;
      }
    }
    return { suffix, shared };
  }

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
  // Each entry pairs label tokens with verified ownership boundaries, not TLDs.
  const BRANDS = [
    ..."microsoft paypal github netflix facebook instagram whatsapp phonepe paytm chase wellsfargo bankofamerica".split(" ").map(name => [[name], [name + ".com"]]),
    [["apple", "appleid", "appleaccount"], ["apple.com"]],
    [["google"], ["google.com", "google.co.in", "google.co.uk", "google.com.hk", "google.ca", "google.com.au", "google.co.jp", "google.de", "google.fr", "google.it", "google.es", "google.com.br", "google.com.tw", "google.com.sg", "google.co.nz"]],
    [["amazon"], ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.ca", "amazon.com.au", "amazon.co.jp", "amazon.de", "amazon.fr", "amazon.it", "amazon.es", "amazon.nl", "amazon.com.br", "amazon.com.mx"]],
    [["sbi", "onlinesbi"], ["sbi.bank.in", "sbi.co.in", "bank.sbi", "onlinesbi.sbi", "onlinesbi.com"]],
    [["hdfcbank", "hdfc"], ["hdfc.bank.in", "hdfcbank.com"]],
    [["icicibank", "icici"], ["icici.bank.in", "icicibank.com"]],
  ];
  const within = (host, domain) => host === domain || host.endsWith("." + domain);
  const hiddenFormat = /[\u061c\u200b\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/u;
  const lure = /^(?:login|signin|verify|secure|account|update|support|banking|kyc|payment)$/;
  const glyph = {0:"o",1:"l",3:"e",4:"a",5:"s",7:"t", а:"a", е:"e", о:"o", р:"p", с:"c", у:"y", х:"x", і:"i", ӏ:"l", ѕ:"s", ј:"j", һ:"h", η:"n", ο:"o", ρ:"p", α:"a", ι:"i", κ:"k", ν:"v", ԁ:"d", ԝ:"w", ϲ:"c", ս:"u"};
  const scripts = [/\p{Script=Latin}/u, /\p{Script=Cyrillic}/u, /\p{Script=Greek}/u, /\p{Script=Devanagari}/u, /\p{Script=Arabic}/u];

  // RFC 3492 section 6.2, only for bounded A-labels already accepted by URL.
  function unicodeLabel(label) {
    if (!label.startsWith("xn--")) return label;
    const input = label.slice(4), dash = input.lastIndexOf("-");
    const out = Array.from(input.slice(0, Math.max(0, dash)), c => c.charCodeAt(0));
    let pos = dash + 1, i = 0, n = 128, bias = 72;
    while (pos < input.length) {
      const previous = i;
      for (let k = 36, weight = 1; ; k += 36) {
        const c = input.charCodeAt(pos++), digit = c >= 97 ? c - 97 : c - 22;
        const t = Math.max(1, Math.min(26, k - bias));
        if (!(digit >= 0 && digit < 36)) throw Error("Invalid A-label");
        i += digit * weight;
        if (digit < t) break;
        weight *= 36 - t;
      }
      const size = out.length + 1;
      let delta = Math.floor((i - previous) / (previous ? 2 : 700));
      delta += Math.floor(delta / size);
      bias = 0;
      while (delta > 455) { delta = Math.floor(delta / 35); bias += 36; }
      bias += Math.floor(36 * delta / (delta + 38));
      n += Math.floor(i / size);
      i %= size;
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }

  function oneEdit(a, b) {
    if (Math.abs(a.length - b.length) > 1) return false;
    if (a.length < b.length) return oneEdit(b, a);
    let i = 0;
    while (i < b.length && a[i] === b[i]) i++;
    if (a.length === b.length && i === b.length) return false;
    if (a.length !== b.length) return a.slice(i + 1) === b.slice(i);
    return a.slice(i + 1) === b.slice(i + 1) || (a[i] === b[i+1] && a[i+1] === b[i] && a.slice(i+2) === b.slice(i+2));
  }

  function brandSignals(labels, host) {
    if (!labels.length) return {};
    const tokensByLabel = labels.map(label => {
      const tokens = label.split("-");
      return {
        tokens: tokens.map(token => ({
          raw: token,
          folded: token.normalize("NFKD").replace(/\p{M}/gu, "").replace(/./gu, c => glyph[c] || c).replace(/rn/g, "m"),
        })),
        explicitLure: tokens.some(token => lure.test(token)),
      };
    });
    let direct;
    let lookalike;
    let officialSuffixInHost = false;
    for (const [names, domains] of BRANDS) {
      let directMatch;
      let fuzzyMatch = false;
      for (const [index, { tokens, explicitLure }] of tokensByLabel.entries()) {
        for (const { raw, folded } of tokens) {
          for (const name of names) {
            if (raw === name || (raw.startsWith(name) && lure.test(raw.slice(name.length))) ||
                (raw.endsWith(name) && lure.test(raw.slice(0, -name.length)))) {
              directMatch = index === labels.length - 1 ? "brand_domain" : directMatch || "brand_subdomain";
            } else if (!direct && !directMatch && !fuzzyMatch &&
                (folded === name || ((name.length >= 6 || explicitLure) && oneEdit(folded, name)))) {
              fuzzyMatch = true;
            }
          }
        }
      }
      if ((!directMatch && !fuzzyMatch) || domains.some(domain => within(host, domain))) continue;
      if (directMatch) {
        if (direct !== "brand_domain") direct = directMatch;
        officialSuffixInHost ||= domains.some(domain => host.includes("." + domain + ".") || host.startsWith(domain + "."));
      } else if (fuzzyMatch) {
        lookalike = "lookalike_domain";
      }
    }
    return { brand: direct || lookalike, officialSuffixInHost };
  }

  function isIP(h) {
    if (typeof h !== "string" || !/^(?:[\da-fx.]+|\[[\da-f:.]+\])$/i.test(h)) return false;
    try { return /^(?:\d+\.\d+\.\d+\.\d+|\[.*\])$/.test(new URL("http://" + h).hostname); }
    catch { return false; }
  }

  function privateIP(host) {
    const mapped = /^\[::ffff:([a-f\d]+):([a-f\d]+)\]$/.exec(host);
    if (mapped) {
      const hi = parseInt(mapped[1], 16), lo = parseInt(mapped[2], 16);
      host = [hi >> 8, hi & 255, lo >> 8, lo & 255].join(".");
    }
    if (host.startsWith("[")) return /^\[(?:::1?\]|f[cd][a-f\d]{2}:|fe[89ab][a-f\d]:)/.test(host);
    const [a, b] = host.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }

  const SHORTENERS = new Set("bit.ly t.co tinyurl.com ow.ly is.gd buff.ly rebrand.ly cutt.ly shorturl.at goo.gl".split(" "));
  const isParsedIP = host => host.startsWith("[") || /^(?:\d+\.){3}\d+$/.test(host);
  const site = host => isParsedIP(host) ? host : registrableDomain(host) || host;
  const MAX_URL_LENGTH = 131072;
  const redirectKey = /^(?:url|next|target|dest(?:ination)?|redirect(?:_?(?:url|uri|to))?|continue|return(?:_?url|_?to)?)$/i;
  const credentialToken = /^(?:login|log-in|signin|sign-in|password|credential|credentials|webscr|verify-account|account-verification)$/;

  function redirectSignals(url, host) {
    const evidence = { external: false, nested: false, incomplete: false };
    if (!url.search) return evidence;
    const originSite = site(host);
    const pending = [[url, 0]];
    let remaining = 16;
    for (const [source, depth] of pending) {
      if (source.search.length > 65536) continue;
      for (const [key, value] of source.searchParams) {
        if (!redirectKey.test(key)) continue;
        if (remaining-- <= 0) {
          evidence.incomplete = true;
          return evidence;
        }
        if (value.length > 4096) {
          evidence.incomplete = true;
          continue;
        }
        let target = value.trim();
        try {
          if (/^(?:https?%3a|%2f%2f)/i.test(target)) target = decodeURIComponent(target);
          if (!target) continue;
          const dest = new URL(target, source);
          if (dest.protocol !== "https:" && dest.protocol !== "http:") continue;
          if (site(dest.hostname.replace(/\.$/, "")) !== originSite) {
            evidence.external = true;
            if (depth) {
              evidence.nested = true;
              return evidence;
            }
          }
          if (dest.search && dest.href !== source.href) {
            if (depth < 2) pending.push([dest, depth + 1]);
            else if ([...dest.searchParams.keys()].some(key => redirectKey.test(key))) evidence.incomplete = true;
          }
        } catch { /* The value does not encode a usable destination. */ }
      }
    }
    return evidence;
  }

  function credentialPath(path, host) {
    if (path.length > 4096) return false;
    let decoded;
    try { decoded = decodeURIComponent(path).toLowerCase(); } catch { return false; }
    const segments = decoded.split(/[\/._-]+/);
    const hasCredential = segments.some(segment => credentialToken.test(segment)) ||
      /(?:^|[\/._-])(?:log-in|sign-in|verify-account|account-verification)(?:$|[\/._-])/.test(decoded);
    if (!hasCredential) return false;
    // Only a whole path token can imply an identity claim. Official brands suppress their own claim.
    return BRANDS.some(([names, domains]) => names.some(name => segments.includes(name)) &&
      !domains.some(domain => within(host, domain)));
  }

  function contextSignals(host, text) {
    if (typeof text !== "string" || text.length > 512) return [];
    const claim = text.trim();
    const cleaned = claim.replace(new RegExp(hiddenFormat.source, "gu"), "");
    const signals = [];
    if (/^(?:https?:\/\/)?(?:[\p{L}\p{N}-]+\.)+[\p{L}][\p{L}\p{N}-]*(?::\d{1,5})?(?:[/?#][^\s]*)?$/iu.test(cleaned)) {
      try {
        const target = new URL(/^https?:/i.test(cleaned) ? cleaned : "https://" + cleaned);
        const claimHost = target.hostname.replace(/\.$/, "");
        if (site(claimHost) !== site(host)) signals.push("link_host_mismatch");
        if (hiddenFormat.test(claim)) signals.push("link_hidden_format");
      } catch { /* The label is not a valid hostname claim. */ }
      return signals;
    }
    const token = cleaned.toLowerCase().replace(/\s+/g, "");
    const owner = BRANDS.find(([names]) => names.includes(token));
    // Common words alone provide ambiguous intent. A literal host still counts as a claim.
    if (owner && !["apple", "chase"].includes(token)) {
      if (!owner[1].some(domain => within(host, domain))) signals.push("link_brand_mismatch");
      if (hiddenFormat.test(claim)) signals.push("link_hidden_format");
    }
    return signals;
  }

  const WEIGHTS = Object.freeze({
    dangerous_scheme: 85, parse_error: 80, oversized_url: 35, incomplete_redirect_scan: 35,
    userinfo_spoof: 45, tunnel_host: 30, hidden_format: 25, shortener: 20,
    ip_host: 53, private_ip: 0, unusual_ip: 20, encoded_host: 35, encoded_path: 25,
    oversized_query: 15, external_redirect: 27, nested_redirect: 12,
    credential_brand_path: 29, link_host_mismatch: 40, link_brand_mismatch: 30, link_hidden_format: 13, punycode_or_unicode: 4,
    mixed_script: 25, insecure_http: 15, suspicious_tld: 22, brand_domain: 48,
    brand_subdomain: 35, lookalike_domain: 40, auth_lure: 24,
    many_subdomains: 19, hyphenated: 17, very_long: 8, shared_hosting: 0,
  });
  const DEFAULT_CONFIG = Object.freeze({
    weights: WEIGHTS, structureCap: 35, encodingCap: 55, brandScriptCap: 54,
    depthBoost: 16, embeddedBrandBoost: 15, hostedStructureBoost: 26, hostedLureBoost: 24,
    tunnelHttpCap: 34, uncorroboratedBrandSubdomain: 26, linkContextCap: 48,
  });

  function extractSignals(url, base, linkText) {
    let u;
    try {
      if (typeof url !== "string") throw new TypeError();
      if (url.length > MAX_URL_LENGTH || (typeof base === "string" && base.length > MAX_URL_LENGTH)) {
        return { reasons: ["oversized_url"] };
      }
      u = new URL(url, base);
    } catch {
      return { reasons: ["parse_error"] };
    }
    if (DANGEROUS_SCHEMES.test(u.protocol)) return { reasons: ["dangerous_scheme"] };
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;

    const host = u.hostname.toLowerCase().replace(/\.$/, "");
    const labels = host.split(".");
    if (host.length > 253 || labels.some(label => !label || label.length > 63)) {
      return { reasons: ["parse_error"] };
    }
    const ip = isParsedIP(host);
    const { suffix, shared } = ip ? { suffix: labels.length, shared: false } : suffixBoundary(labels);
    const hasOwner = labels.length > suffix;
    const depth = hasOwner ? labels.length - suffix - 1 : 0;
    const owner = hasOwner ? labels.slice(0, depth + 1).map(unicodeLabel) : [];
    const { brand, officialSuffixInHost } = brandSignals(owner, host);
    const ownerDepth = depth - Number(labels[0] === "www");
    const ownerHasHyphen = labels.slice(0, depth + Number(hasOwner)).some(label => !label.startsWith("xn--") && label.includes("-"));
    const hasLure = owner.some(label => label.split("-").some(token => lure.test(token)));
    const hyphens = owner.some(label => label.split("-").length > 3);
    const sharedHosting = shared && hasOwner;
    const rawAuthority = /^(?:https?:)?\/\/([^/?#\\]*)/i.exec(url.trim());
    const rawHost = rawAuthority?.[1].split("@").at(-1).replace(/:\d*$/, "").replace(/\.$/, "");
    const reasons = [];
    if (u.username || u.password) reasons.push("userinfo_spoof");
    if (TUNNELS.some(tunnel => within(host, tunnel))) reasons.push("tunnel_host");
    if (hiddenFormat.test(url)) reasons.push("hidden_format");
    if (SHORTENERS.has(host.replace(/^www\./, ""))) reasons.push("shortener");
    if (ip) {
      reasons.push("ip_host");
      if (privateIP(host)) reasons.push("private_ip");
      if (rawHost && !host.startsWith("[") && rawHost !== host) reasons.push("unusual_ip");
    }
    if (rawHost?.includes("%")) reasons.push("encoded_host");
    if (/%(?:25(?:2f|5c|40|3a)|2f%2f|5c%5c)/i.test(u.pathname)) reasons.push("encoded_path");
    if (u.search.length > 65536) reasons.push("oversized_query");
    else {
      const redirect = redirectSignals(u, host);
      if (redirect.external) reasons.push("external_redirect");
      if (redirect.nested) reasons.push("nested_redirect");
      if (redirect.incomplete) reasons.push("incomplete_redirect_scan");
    }
    if (credentialPath(u.pathname, host)) reasons.push("credential_brand_path");
    if (labels.some(label => label.startsWith("xn--"))) reasons.push("punycode_or_unicode");
    if (owner.some(label => scripts.filter(script => script.test(label)).length > 1)) reasons.push("mixed_script");
    if (u.protocol === "http:") reasons.push("insecure_http");
    if (SUSPICIOUS_TLDS.has(labels.at(-1))) reasons.push("suspicious_tld");
    if (brand) reasons.push(brand);
    if (hasLure && (brand || ownerHasHyphen || reasons.some(reason => reason === "suspicious_tld" || reason === "external_redirect" || reason === "encoded_host"))) reasons.push("auth_lure");
    if (ownerDepth >= 2) reasons.push("many_subdomains");
    if (hyphens) reasons.push("hyphenated");
    if (sharedHosting) reasons.push("shared_hosting");
    const hasScoringEvidence = reasons.some(reason => reason !== "shared_hosting" && reason !== "private_ip" &&
      (reason !== "ip_host" || !reasons.includes("private_ip")));
    if (hasScoringEvidence && u.href.length > 90) {
      reasons.push("very_long");
    }
    reasons.push(...contextSignals(host, linkText));
    return { reasons, hostname: host, ownerDepth, suffix, hasLure, hyphens, officialSuffixInHost };
  }

  function scoreEvidence(evidence, config, includeContributions = false) {
    if (!evidence) return null;
    const { weights } = config;
    const { reasons, ownerDepth, suffix, hasLure, hyphens, officialSuffixInHost } = evidence;
    const has = reason => reasons.includes(reason);
    const weight = reason => has(reason) ? weights[reason] : 0;
    const contributions = includeContributions ? new Map() : null;
    let score = 0;
    function add(reason, points) {
      score += points;
      if (contributions && points) contributions.set(reason, (contributions.get(reason) || 0) + points);
    }
    function group(cap, entries) {
      for (const [reason, points] of entries) {
        const applied = Math.min(cap, points);
        add(reason, applied);
        cap -= applied;
      }
    }

    const corroboratedBrand = officialSuffixInHost || has("auth_lure") || has("userinfo_spoof") ||
      has("external_redirect") || has("tunnel_host") || has("encoded_host");
    const brandSubdomain = corroboratedBrand ? weight("brand_subdomain")
      : Math.min(config.uncorroboratedBrandSubdomain, weight("brand_subdomain"));

    for (const reason of ["dangerous_scheme", "parse_error", "userinfo_spoof", "shortener", "oversized_query",
      "external_redirect", "nested_redirect", "credential_brand_path", "suspicious_tld", "auth_lure"]) {
      add(reason, weight(reason));
    }
    add("ip_host", has("private_ip") ? 0 : weight("ip_host"));
    group(config.encodingCap, [
      ["encoded_host", weight("encoded_host")], ["unusual_ip", weight("unusual_ip")],
      ["encoded_path", weight("encoded_path")], ["hidden_format", weight("hidden_format")],
    ]);
    group(config.brandScriptCap, [
      ["brand_domain", weight("brand_domain")], ["brand_subdomain", brandSubdomain],
      ["lookalike_domain", weight("lookalike_domain")], ["mixed_script", weight("mixed_script")],
      ["punycode_or_unicode", weight("punycode_or_unicode")],
    ]);
    group(config.structureCap, [
      ["many_subdomains", weight("many_subdomains") + (ownerDepth >= 3 ? config.depthBoost : 0)],
      ["hyphenated", weight("hyphenated")], ["very_long", weight("very_long")],
    ]);
    const hosting = has("shared_hosting") && !has("tunnel_host")
      ? Math.max(hasLure ? config.hostedLureBoost : 0,
        ownerDepth > 0 || hyphens || (suffix > 2 && has("insecure_http")) ? config.hostedStructureBoost : 0)
      : 0;
    add("shared_hosting", hosting);
    if (officialSuffixInHost) add(has("brand_domain") ? "brand_domain" : "brand_subdomain", config.embeddedBrandBoost);
    group(config.linkContextCap, [
      ["link_host_mismatch", weight("link_host_mismatch")], ["link_brand_mismatch", weight("link_brand_mismatch")],
      ["link_hidden_format", weight("link_hidden_format")],
    ]);
    group(has("tunnel_host") ? config.tunnelHttpCap : Infinity, [
      ["tunnel_host", weight("tunnel_host")], ["insecure_http", weight("insecure_http")],
    ]);

    const floors = [
      ["oversized_url", weight("oversized_url")],
      ["incomplete_redirect_scan", weight("incomplete_redirect_scan")],
      ["oversized_query", has("oversized_query") ? 35 : 0],
    ];
    const [floorReason, floor] = floors.reduce((max, item) => item[1] > max[1] ? item : max);
    if (score < floor) add(floorReason, floor - score);
    const result = { s: Math.min(100, score), r: [...reasons] };
    if (!contributions) return result;

    let remaining = result.s;
    result.contributions = Object.fromEntries(
      [...contributions].sort((a, b) => b[1] - a[1]).map(([reason, points]) => {
        const applied = Math.min(remaining, points);
        remaining -= applied;
        return [reason, applied];
      })
    );
    return result;
  }

  function calculateScore(evidence, config = DEFAULT_CONFIG) {
    return scoreEvidence(evidence, config);
  }

  const EVIDENCE_DETAILS = Object.freeze({
    dangerous_scheme: ["Active content link", "destination", "This link uses a scheme that can run code or open embedded content.", "The link offers no ordinary web hostname."],
    parse_error: ["Destination could not be parsed", "destination", "The link could not be read as a valid destination.", "Destination details are unavailable."],
    oversized_url: ["Link exceeds the analysis limit", "destination", "The link is too large for full inspection.", "The destination remains unknown."],
    incomplete_redirect_scan: ["Redirect inspection was limited", "destination", "The link exceeds a redirect size, depth, or count limit.", "Additional destinations may be present."],
    userinfo_spoof: ["Embedded account information", "encoding", "The URL contains embedded username or password information that can obscure the hostname.", "Review the hostname shown below."],
    tunnel_host: ["Development tunnel", "hosting", "The hostname belongs to a temporary hosting service.", "Developers also use these services for legitimate work."],
    hidden_format: ["Hidden formatting characters", "encoding", "The link contains characters that can change how its text appears.", "Some languages also use formatting characters for legitimate text."],
    shortener: ["Shortened link", "destination", "The visible hostname is a URL shortener.", "The final destination remains unknown."],
    ip_host: ["Numeric host", "hosting", "The URL uses a numeric network address.", "Addresses alone give little information about ownership."],
    private_ip: ["Local network address", "hosting", "The address is reserved for local or private-network use.", "The network administrator controls this destination."],
    unusual_ip: ["Unusual address spelling", "encoding", "The URL used an alternate numeric spelling of the displayed address.", "The browser normalizes the spelling when it reads the address."],
    encoded_host: ["Encoded hostname", "encoding", "The original URL used percent encoding inside the hostname.", "The displayed hostname uses the browser’s canonical spelling."],
    encoded_path: ["Encoded separators", "encoding", "The path contains separators that have been encoded or encoded twice.", "Some services also encode paths for normal routing."],
    oversized_query: ["Query exceeds the analysis limit", "destination", "The link contains a query too large to inspect fully.", "Redirect information may be present in the unexamined query."],
    external_redirect: ["Cross-site destination in link", "destination", "A URL parameter points to a different website.", "The receiving server determines whether it uses the parameter."],
    nested_redirect: ["Nested destination in link", "destination", "A destination parameter contains another cross-site destination.", "The final navigation depends on the participating servers."],
    credential_brand_path: ["Brand and sign-in terms in path", "identity", "The path combines a known brand with a sign-in or credential term on another hostname.", "Integrations and documentation may use similar wording."],
    link_host_mismatch: ["Displayed and actual sites differ", "link text", "The visible link label names a different site from the link destination.", "The comparison uses registrable site or hosting tenant boundaries."],
    link_brand_mismatch: ["Brand label points elsewhere", "link text", "The visible label names a known brand and points outside its recorded domains.", "The brand domain mapping covers selected official sites."],
    link_hidden_format: ["Formatting in the link label", "link text", "An explicit site or identity label contains hidden formatting characters.", "Formatting can change how the label appears."],
    punycode_or_unicode: ["Internationalized hostname", "identity", "The hostname contains an internationalized label.", "Internationalized names are widely used by legitimate sites."],
    mixed_script: ["Scripts mixed in one label", "identity", "A hostname label mixes writing systems that can resemble each other.", "Legitimate names sometimes use multiple scripts."],
    insecure_http: ["Unencrypted HTTP", "transport", "The connection uses HTTP, which leaves traffic unencrypted.", "HTTP alone offers limited evidence about site intent."],
    suspicious_tld: ["Suffix used in risk scoring", "hosting", "The hostname uses a suffix that contributes a weak risk signal.", "Sites using the same suffix can have different owners and purposes."],
    brand_domain: ["Brand name on another domain", "identity", "A hostname label uses a known brand outside its recorded official domains.", "The mapping covers selected official domains."],
    brand_subdomain: ["Brand name in a subdomain", "identity", "A subdomain contains a known brand outside its recorded official domains.", "The registrable domain identifies the actual destination."],
    lookalike_domain: ["Lookalike hostname", "identity", "A hostname token resembles a known brand through spelling or visually similar characters.", "Similar words can also occur in unrelated names."],
    auth_lure: ["Sign-in language in hostname", "identity", "A hostname contains an authentication term alongside other URL evidence.", "Sign-in terms are common in legitimate services."],
    many_subdomains: ["Deep hostname structure", "structure", "The hostname has multiple labels before its registrable site.", "Organizations also use deep hierarchies for legitimate services."],
    hyphenated: ["Many hyphens in a hostname label", "structure", "A label contains several hyphen separators.", "Hyphenation offers weak evidence on its own."],
    very_long: ["Long link", "structure", "The URL is long and has other risk observations.", "Long links are common in normal browsing."],
    shared_hosting: ["Shared hosting", "hosting", "The hostname belongs to a shared hosting or tenant namespace.", "Many independent legitimate sites use the same provider."],
  });

  const RISK_LEVELS = Object.freeze({
    high: { label: "High risk", css: "pg-bad", action: "Avoid entering passwords, payment details, or codes. Open the service from its official address." },
    suspicious: { label: "Suspicious", css: "pg-mid", action: "Verify the destination before entering sensitive information." },
    low: { label: "Low risk", css: "pg-ok", action: "Continue with normal caution." },
  });
  const UNKNOWN_SIGNALS = new Set(["shortener", "parse_error", "dangerous_scheme", "oversized_url",
    "oversized_query", "incomplete_redirect_scan"]);

  function explainEvidence(evidence) {
    const result = scoreEvidence(evidence, DEFAULT_CONFIG, true);
    if (!result) return null;
    const { s, r, contributions } = result;
    const classification = s >= 70 ? "high" : s >= 35 ? "suspicious" : "low";
    const { label, action } = RISK_LEVELS[classification];
    const hostname = evidence.hostname ?? null;
    const destinationStatus = !hostname || r.some(reason => UNKNOWN_SIGNALS.has(reason)) ? "unknown" : "visible";
    const evidenceItems = r.map(id => {
      const [title, category, observation, limitation] = EVIDENCE_DETAILS[id];
      const contribution = contributions[id] || 0;
      const severity = contribution >= 35 ? "high" : contribution >= 15 ? "moderate" : contribution ? "low" : "context";
      const recommendedAction = UNKNOWN_SIGNALS.has(id) ? "Confirm the destination independently before opening the link." : action;
      return { id, title, category, severity, observation, contribution, limitation, recommendedAction };
    }).sort((a, b) => b.contribution - a.contribution);
    const summary = destinationStatus === "unknown"
      ? "The final destination is unknown."
      : s === 0 ? "No suspicious indicators detected."
        : "Risk estimate based on the link evidence.";
    const recommendation = destinationStatus === "unknown" && classification === "low"
      ? "Confirm the destination independently before opening the link." : action;
    return { s, r, hostname, classification, label, destinationStatus, summary, evidence: evidenceItems, recommendation };
  }

  function analyzeRisk(url, base, linkText) {
    return explainEvidence(extractSignals(url, base, linkText));
  }

  function score(url, base) {
    return calculateScore(extractSignals(url, base));
  }

  function scoreWithContext(url, base, linkText) {
    return calculateScore(extractSignals(url, base, linkText));
  }

  const engine = Object.freeze({ score, scoreWithContext, analyzeRisk, isIP, registrableDomain,
    extractSignals, calculateScore, DEFAULT_CONFIG, signalIds: Object.freeze(Object.keys(EVIDENCE_DETAILS)) });
  if (typeof location !== "undefined" && location.protocol === "chrome-extension:") {
    globalThis.PhishGuardEngine = engine;
    return;
  }
  if (typeof document === "undefined") {
    if (typeof module !== "undefined") module.exports = engine;
    return;
  }

  let preferences = pgSettings.defaults;
  let preferencesReady = typeof chrome === "undefined" || !chrome.storage?.local;
  if (!preferencesReady) {
    pgSettings.load().then(({ prefs }) => { preferences = prefs; }).catch(() => {}).finally(() => {
      preferencesReady = true;
    });
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local" || !changes[pgSettings.KEY]) return;
      preferences = pgSettings.normalize(changes[pgSettings.KEY].newValue);
      hide();
    });
  }

  let knownThreats = () => null;
  let threatExpiry = 0;
  let threatRead = 0;
  function loadThreats() {
    const read = ++threatRead;
    chrome.runtime.sendMessage({ type: "navigation-data" }).then(reply => {
      if (read !== threatRead || !reply?.ok) return;
      knownThreats = pgThreats.matcher(reply.value.entries);
      threatExpiry = reply.value.expiresAt;
    }).catch(() => {});
  }
  if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage && typeof pgThreats !== "undefined") {
    loadThreats();
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local" || !(changes[pgThreats.stateKey] || changes[pgThreats.configKey])) return;
      knownThreats = () => null;
      threatExpiry = 0;
      loadThreats();
    });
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

  const badgeStyle = `
    .title, .sub, .u, .action, .local {
      display: block;
      color: inherit;
      text-align: left;
      unicode-bidi: isolate;
    }
    .title { color: var(--pg-tone); font-weight: 750; }
    .sub { opacity: .9; font-size: 12px; white-space: pre-line; }
    .action { opacity: .95; font-size: 11px; margin-top: 7px; }
    .u { opacity: .9; font-size: 12px; margin: 3px 0 6px; }
    .local { margin-top: 6px; opacity: .8; font-size: 10px; }
  `;
  let badge;
  let active;
  let frame = 0;
  let routeTimer = 0;
  const recent = new Map();
  const observer = typeof MutationObserver === "function" ? new MutationObserver(handleMutations) : null;

  function ensure() {
    if (badge?.host.isConnected) return badge;
    const host = document.createElement("div");
    host.id = "pg-lite";
    host.className = "pg-bubble pg-ok";
    const shadow = host.attachShadow({ mode: "open" });
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(badgeStyle);
    shadow.adoptedStyleSheets = [sheet];

    const title = document.createElement("b");
    const reasons = document.createElement("div");
    const destination = document.createElement("div");
    const action = document.createElement("div");
    const status = document.createElement("div");
    title.className = "title";
    reasons.className = "sub";
    destination.className = "u";
    destination.dir = "ltr";
    action.className = "action";
    status.className = "local";
    status.textContent = "Local analysis";
    shadow.append(title, destination, reasons, action, status);
    document.documentElement.appendChild(host);
    badge = { host, title, reasons, destination, action };
    return badge;
  }

  function place() {
    if (!active || !badge) return;
    const { x, y, width, height } = active;
    const pad = 8;
    const left = Math.max(pad, Math.min(x + 12, window.innerWidth - width - pad));
    const top = Math.max(pad, Math.min(y + 12, window.innerHeight - height - pad));
    badge.host.style.left = left + "px";
    badge.host.style.top = top + "px";
  }

  function linkText(anchor) {
    if (!document.createTreeWalker || !anchor.firstChild) return "";
    const walker = document.createTreeWalker(anchor, 5); // Elements and text.
    let text = "";
    for (let seen = 0; seen < 64; seen++) {
      const node = walker.nextNode();
      if (!node) return text;
      if (node.nodeType === 1) {
        if (node.hidden || /^(?:SCRIPT|STYLE|TEMPLATE)$/.test(node.tagName)) return "";
        const style = window.getComputedStyle(node);
        if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") return "";
      }
      if (node.nodeType !== 3) continue;
      if (node.length > 512 - text.length) return "";
      text += node.data;
    }
    return "";
  }

  function inspect(raw, base, text) {
    const cacheable = typeof raw === "string" && raw.length <= 2048 && (base?.length ?? 0) <= 1024 &&
      !/[?@]/.test(raw) && !/[?@]/.test(base ?? "");
    const key = cacheable ? JSON.stringify([raw, base, text]) : null;
    if (key !== null && recent.has(key)) {
      const cached = recent.get(key);
      recent.delete(key);
      recent.set(key, cached);
      return cached;
    }
    const outcome = analyzeRisk(raw, base, text);
    if (key !== null) {
      recent.set(key, outcome);
      if (recent.size > 64) recent.delete(recent.keys().next().value);
    }
    return outcome;
  }

  function rawHref(anchor) {
    return anchor.getAttribute ? anchor.getAttribute("href") : anchor.href;
  }

  function handleMutations(records) {
    if (!active) return;
    const { anchor, base, raw } = active;
    if (!anchor.isConnected || !badge?.host.isConnected || base !== anchor.baseURI || raw !== rawHref(anchor) ||
        records.some(({ target }) => anchor.contains(target))) {
      refresh();
    }
  }

  function refresh() {
    if (!active) return;
    const { anchor } = active;
    if (anchor.isConnected === false || !anchor.matches("a[href]")) {
      hide();
      return;
    }
    const raw = rawHref(anchor);
    const base = anchor.baseURI;
    const text = preferences.contextual ? linkText(anchor) : "";
    if (badge?.host.isConnected && raw === active.raw && base === active.base && text === active.text) return;
    const outcome = inspect(raw, base, text);
    const policy = pgSettings.decision(preferences, outcome, { channel: active.mode === "pointer" ? "hover" : "keyboard" });
    if (!policy.visible) {
      hide();
      return;
    }
    Object.assign(active, { raw, base, text });
    const { host, title, reasons, destination, action } = ensure();
    host.className = "pg-bubble " + RISK_LEVELS[outcome.classification].css;
    host.setAttribute?.("data-theme", preferences.theme);
    title.textContent = outcome.label + " — " + outcome.s + "/100";
    const observations = outcome.evidence.filter(item => item.contribution > 0).slice(0, 2);
    const lines = observations.map(item => item.observation);
    if (!lines.length || outcome.destinationStatus === "unknown") lines.push(outcome.summary);
    reasons.textContent = lines.join("\n");
    destination.textContent = outcome.hostname || "Unknown hostname";
    action.textContent = policy.action === "warn" && outcome.classification === "low"
      ? "Verify the destination before entering sensitive information."
      : outcome.recommendation;
    host.style.display = "block";
    const { width, height } = host.getBoundingClientRect();
    Object.assign(active, { width, height });
    place();
  }

  function show(anchor, mode, x, y) {
    if (!preferencesReady || !preferences.enabled || !preferences[mode === "pointer" ? "hover" : "keyboard"]) return;
    if (active?.anchor === anchor) {
      Object.assign(active, { mode, x, y });
      refresh();
      place();
      return;
    }
    active = { anchor, mode, x, y };
    observer?.disconnect();
    refresh();
    if (!observer || !active) return;
    if (!routeTimer) {
      routeTimer = window.setInterval(() => {
        if (active && active.anchor.baseURI !== active.base) refresh();
      }, 200);
    }
    observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["href"] });
    for (let root = anchor.getRootNode(); root.host; root = root.host.getRootNode()) {
      observer.observe(root, { childList: true, subtree: true });
    }
    observer.observe(anchor, { childList: true, subtree: true, characterData: true, attributes: true,
      attributeFilter: ["href", "hidden", "class", "style"] });
  }

  function hide() {
    active = undefined;
    observer?.disconnect();
    if (routeTimer) window.clearInterval(routeTimer);
    routeTimer = 0;
    if (frame) window.cancelAnimationFrame(frame);
    frame = 0;
    if (badge?.host.isConnected) badge.host.style.display = "none";
  }

  function leave(ev, mode) {
    if (active?.mode === mode && linkFrom(ev) === active.anchor && linkFrom(ev.relatedTarget) !== active.anchor) hide();
  }

  function checkNavigation(event) {
    if (!preferencesReady || !preferences.enabled || preferences.mode === "monitor" ||
        !event.isTrusted || event.defaultPrevented || event.button !== 0 || event.altKey ||
        event.ctrlKey || event.metaKey || event.shiftKey || typeof pgThreats === "undefined") return;
    const anchor = linkFrom(event);
    if (!anchor || anchor.hasAttribute("download") || (anchor.target && anchor.target !== "_self")) return;
    const raw = rawHref(anchor);
    const base = anchor.baseURI;
    if (typeof raw !== "string" || raw.length > 8192 || base.length > 8192) return;
    const target = anchor.href;
    if (!/^https?:/i.test(target)) return;
    const threat = Date.now() < threatExpiry ? knownThreats(target) : null;
    if (!threat && preferences.mode !== "strict") return;
    const text = preferences.contextual ? linkText(anchor) : "";
    const assessment = analyzeRisk(raw, base, text);
    const decision = pgSettings.navigation(preferences, assessment, threat);
    if (decision.action !== "block" && decision.action !== "confirm") return;
    event.preventDefault();
    event.stopImmediatePropagation();
    chrome.runtime.sendMessage({ type: "navigation-check", url: raw, base, text }).then(reply => {
      if (reply?.ok && !reply.value.handled && !["block", "confirm"].includes(reply.value.action)) location.assign(target);
    }).catch(() => {});
  }

  document.addEventListener("click", checkNavigation, true);
  document.addEventListener("mouseover", ev => {
    const anchor = linkFrom(ev);
    if (anchor) show(anchor, "pointer", ev.clientX, ev.clientY);
  }, true);
  document.addEventListener("mouseout", ev => leave(ev, "pointer"), true);
  document.addEventListener("mousemove", ev => {
    if (active?.mode !== "pointer") return;
    active.x = ev.clientX;
    active.y = ev.clientY;
    if (!frame) frame = window.requestAnimationFrame(() => {
      frame = 0;
      if (active && (active.anchor.baseURI !== active.base || rawHref(active.anchor) !== active.raw)) refresh();
      place();
    });
  });
  document.addEventListener("focusin", ev => {
    const anchor = linkFrom(ev);
    if (!anchor) return;
    const { left, bottom } = anchor.getBoundingClientRect();
    show(anchor, "keyboard", left, bottom);
  }, true);
  document.addEventListener("focusout", ev => leave(ev, "keyboard"), true);
  document.addEventListener("keydown", ev => { if (ev.key === "Escape") hide(); }, true);
  window.addEventListener("scroll", hide, true);
  window.addEventListener("resize", hide);
  window.addEventListener("popstate", refresh);
  window.navigation?.addEventListener("currententrychange", () => queueMicrotask(refresh));
})();
