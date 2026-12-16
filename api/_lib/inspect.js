// Shared inspection logic for /api/check and /api/batch.
// Files prefixed with "_" inside /api are not exposed as endpoints by Vercel.

const BROWSER_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export function validateTarget(raw) {
  let target;
  try {
    target = new URL(String(raw));
  } catch {
    return { ok: false, error: "Invalid URL" };
  }
  if (target.protocol !== "http:" && target.protocol !== "https:") {
    return { ok: false, error: "Only http/https URLs are supported" };
  }
  if (isBlockedHost(target.hostname)) {
    return { ok: false, error: "Target host not allowed" };
  }
  return { ok: true, target };
}

// Modest SSRF guard: refuse loopback/private/link-local/CGNAT literals and
// obvious internal hostnames. (Does not resolve DNS; good enough for a
// public header checker running on serverless.)
function isBlockedHost(hostname) {
  const h = hostname.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) {
    return true;
  }
  if (h.includes(":")) {
    // IPv6 literal
    return h === "::" || h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80");
  }
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  return false;
}

export async function inspectUrl(url, timeoutMs = 7000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": BROWSER_UA,
        Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
      },
    });

    // Headers are all we need; drop the body without downloading it.
    try {
      await response.body?.cancel();
    } catch {}

    const httpStatus = response.status;
    const xfo = (response.headers.get("x-frame-options") || "").toLowerCase();
    const csp = (response.headers.get("content-security-policy") || "").toLowerCase();

    let canEmbed = true;
    let reason = "allowed";

    // HARD BLOCK RULES ONLY (no guesswork)
    if (xfo.includes("deny")) {
      canEmbed = false;
      reason = "xfo=deny";
    } else if (xfo.includes("sameorigin")) {
      canEmbed = false;
      reason = "xfo=sameorigin";
    }

    // CSP frame-ancestors: a third-party embedder is blocked unless the
    // directive allows everyone (a bare "*"). 'none', 'self', and explicit
    // allow-lists all block arbitrary embedding.
    if (canEmbed && csp.includes("frame-ancestors")) {
      const m = csp.match(/frame-ancestors([^;]*)/);
      const fa = m ? m[1].trim() : "";
      const allowAll = /(^|\s)\*(\s|$)/.test(fa); // a standalone "*", not "*.example.com"
      if (!allowAll) {
        canEmbed = false;
        reason = fa.includes("'none'") ? "csp=none" : "csp=frame-ancestors";
      }
    }

    // Confidence: a blocking header is proof at any HTTP status; "allowed"
    // is only proven by a real 2xx/3xx answer. An error page (403 challenge,
    // 5xx) without blocking headers proves nothing — consumers keeping state
    // should not flip a paper back to embeddable on a "low" verdict.
    const confidence = !canEmbed ? "high" : httpStatus >= 200 && httpStatus < 400 ? "high" : "low";

    return {
      success: true,
      url,
      finalUrl: response.url,
      httpStatus,
      canEmbed,
      reason,
      confidence,
      headers: {
        xFrameOptions: xfo || null,
        contentSecurityPolicy: csp || null,
      },
    };
  } catch (err) {
    // Safe fallback (don't block UI on network errors) — but confidence
    // "none" tells stateful consumers to ignore this verdict entirely.
    return {
      success: false,
      url,
      finalUrl: null,
      httpStatus: 0,
      canEmbed: true,
      reason: "request_failed",
      confidence: "none",
      error: String((err && err.message) || err),
    };
  } finally {
    clearTimeout(timer);
  }
}
