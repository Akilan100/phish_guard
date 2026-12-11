const pgScanner = (() => {
  function scan(input, engine) {
    if (typeof input !== "string") return { error: "Enter a URL." };
    if (input.length > 131072) return { error: "This URL exceeds the inspection limit." };
    let target = input.trim();
    if (!target) return { error: "Enter a URL." };
    if (/^[0-9a-f:]+$/i.test(target) && (target.match(/:/g) || []).length >= 2) target = "[" + target + "]";
    const addressWithPort = /^(?:localhost|[^:/?#]+\.[^:/?#]+):\d+(?:[/?#]|$)/i.test(target);
    const assumed = addressWithPort || !/^[a-z][a-z0-9+.-]*:/i.test(target);
    if (assumed) target = target.startsWith("//") ? "https:" + target : "https://" + target;
    const analysis = engine.analyzeRisk(target);
    if (!analysis) return { error: "This URL scheme is outside the scanner’s scope." };
    let protocol = "";
    try { protocol = new URL(target).protocol; } catch { /* The engine reports parse errors. */ }
    const host = analysis.hostname;
    const domain = host && !engine.isIP(host) ? engine.registrableDomain(host) : null;
    const outcome = { analysis, domain, assumed, interpreted: host ? protocol + "//" + host : null };
    // Internal worker lookup uses the entered destination without making it part of the display payload.
    Object.defineProperty(outcome, "lookup", { value: target.length <= 8192 ? target : undefined });
    return outcome;
  }
  return { scan };
})();
if (typeof module !== "undefined") module.exports = pgScanner;
