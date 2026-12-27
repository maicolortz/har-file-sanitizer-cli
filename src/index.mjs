const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-session-id",
  "x-amz-security-token",
]);

const SENSITIVE_KEY_RX = /^(?:password|passwd|pwd|secret|client_secret|access_token|refresh_token|id_token|token|api_?key|auth|signature|sig|ssn|card_number|cvv|session_?id|private_key)$/i;
const EMAIL_RX = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const BEARER_RX = /\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*/gi;
const JWT_RX = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g;

export const DEMO_HAR = {
  log: {
    version: "1.2",
    creator: { name: "DemoDevTools", version: "1.0" },
    entries: [
      {
        startedDateTime: "2026-12-27T07:10:00.000Z",
        time: 142,
        request: {
          method: "POST",
          url: "https://api.example.invalid/v1/checkout?api_key=demo_key_948271&region=us-east",
          httpVersion: "HTTP/2.0",
          headers: [
            { name: "Host", value: "api.example.invalid" },
            { name: "Content-Type", value: "application/json" },
            { name: "Authorization", value: "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzQwMSJ9.demoSig98" },
            { name: "Cookie", value: "session_id=sess_alpha_7721; theme=dark" },
            { name: "X-Api-Key", value: "demo_header_key_6610" },
          ],
          queryString: [
            { name: "api_key", value: "demo_key_948271" },
            { name: "region", value: "us-east" },
          ],
          cookies: [{ name: "session_id", value: "sess_alpha_7721" }],
          postData: {
            mimeType: "application/json",
            text: JSON.stringify({
              email: "buyer.ops@example.invalid",
              password: "example_pass_value_88",
              plan: "starter",
            }),
          },
        },
        response: {
          status: 200,
          statusText: "OK",
          headers: [
            { name: "Content-Type", value: "application/json" },
            { name: "Set-Cookie", value: "refresh_token=ref_tok_3092; HttpOnly; Secure" },
          ],
          cookies: [{ name: "refresh_token", value: "ref_tok_3092" }],
          content: {
            mimeType: "application/json",
            text: JSON.stringify({
              status: "ok",
              ownerEmail: "buyer.ops@example.invalid",
              access_token: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzQwMSJ9.respSig42",
            }),
          },
        },
      },
      {
        startedDateTime: "2026-12-27T07:10:01.000Z",
        time: 58,
        request: {
          method: "GET",
          url: "https://cdn.example.invalid/assets/app.js",
          httpVersion: "HTTP/2.0",
          headers: [{ name: "Accept", value: "application/javascript" }],
          queryString: [],
          cookies: [],
        },
        response: {
          status: 200,
          statusText: "OK",
          headers: [{ name: "Cache-Control", value: "public, max-age=3600" }],
          cookies: [],
          content: {
            mimeType: "application/javascript",
            text: "console.log('static asset');",
          },
        },
      },
    ],
  },
};

function isRedacted(val) {
  return typeof val === "string" && val.startsWith("[REDACTED:");
}

function scrubString(input, counters) {
  if (typeof input !== "string" || input.length === 0) return input;
  let out = input;

  out = out.replace(JWT_RX, () => {
    counters.jwts += 1;
    return "[REDACTED:JWT]";
  });
  out = out.replace(BEARER_RX, (_, scheme) => {
    counters.authSchemes += 1;
    return `${scheme} [REDACTED:TOKEN]`;
  });
  out = out.replace(EMAIL_RX, () => {
    counters.emails += 1;
    return "[REDACTED:EMAIL]";
  });
  return out;
}

function scrubJsonValue(value, counters) {
  if (Array.isArray(value)) {
    return value.map((item) => scrubJsonValue(item, counters));
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEY_RX.test(k) && !isRedacted(v)) {
        counters.bodyKeys += 1;
        out[k] = "[REDACTED:SECRET]";
      } else {
        out[k] = scrubJsonValue(v, counters);
      }
    }
    return out;
  }
  if (typeof value === "string") {
    return scrubString(value, counters);
  }
  return value;
}

function sanitizeUrl(rawUrl, counters) {
  if (typeof rawUrl !== "string") return rawUrl;
  try {
    const parsed = new URL(rawUrl);
    for (const key of [...parsed.searchParams.keys()]) {
      if (SENSITIVE_KEY_RX.test(key)) {
        parsed.searchParams.set(key, "[REDACTED:PARAM]");
        counters.queryParams += 1;
      } else {
        const val = parsed.searchParams.get(key) || "";
        const cleaned = scrubString(val, counters);
        if (cleaned !== val) parsed.searchParams.set(key, cleaned);
      }
    }
    return parsed.toString();
  } catch {
    return scrubString(rawUrl, counters);
  }
}

export function auditResidualLeaks(harDoc) {
  const raw = JSON.stringify(harDoc);
  const findings = [];

  for (const m of raw.matchAll(JWT_RX)) {
    findings.push({ type: "jwt", sample: m[0].slice(0, 14) + "..." });
  }
  for (const m of raw.matchAll(EMAIL_RX)) {
    findings.push({ type: "email", sample: m[0] });
  }
  const entries = harDoc?.log?.entries || [];
  for (const entry of entries) {
    for (const side of ["request", "response"]) {
      const headers = entry?.[side]?.headers || [];
      for (const h of headers) {
        const name = String(h?.name || "").toLowerCase();
        if (SENSITIVE_HEADER_NAMES.has(name) && !isRedacted(String(h?.value || ""))) {
          findings.push({ type: "header", sample: `${side}.${name}` });
        }
      }
    }
  }
  return findings;
}

export function sanitizeHar(inputHar, options = {}) {
  const dropBodies = Boolean(options.dropBodies);
  const keepHosts = Array.isArray(options.keepHosts) && options.keepHosts.length > 0
    ? new Set(options.keepHosts.map((h) => h.toLowerCase()))
    : null;

  const cloned = JSON.parse(JSON.stringify(inputHar));
  if (!cloned || !cloned.log || !Array.isArray(cloned.log.entries)) {
    throw new Error("Invalid HAR structure: missing log.entries array");
  }

  const counters = {
    entriesProcessed: 0,
    entriesDroppedByHost: 0,
    headers: 0,
    cookies: 0,
    queryParams: 0,
    bodyKeys: 0,
    bodiesDropped: 0,
    jwts: 0,
    authSchemes: 0,
    emails: 0,
  };

  const keptEntries = [];
  for (const entry of cloned.log.entries) {
    if (keepHosts) {
      let host = "";
      try {
        host = new URL(entry?.request?.url || "").hostname.toLowerCase();
      } catch {
        host = "";
      }
      if (!keepHosts.has(host)) {
        counters.entriesDroppedByHost += 1;
        continue;
      }
    }

    counters.entriesProcessed += 1;
    const req = entry.request || {};
    const res = entry.response || {};

    req.url = sanitizeUrl(req.url, counters);

    for (const side of [req, res]) {
      if (Array.isArray(side.headers)) {
        for (const h of side.headers) {
          if (SENSITIVE_HEADER_NAMES.has(String(h.name || "").toLowerCase())) {
            h.value = "[REDACTED:HEADER]";
            counters.headers += 1;
          } else {
            h.value = scrubString(String(h.value ?? ""), counters);
          }
        }
      }
      if (Array.isArray(side.cookies) && side.cookies.length > 0) {
        counters.cookies += side.cookies.length;
        side.cookies = side.cookies.map((c) => ({ ...c, value: "[REDACTED:COOKIE]" }));
      }
    }

    if (Array.isArray(req.queryString)) {
      for (const q of req.queryString) {
        if (SENSITIVE_KEY_RX.test(String(q.name || ""))) {
          q.value = "[REDACTED:PARAM]";
          counters.queryParams += 1;
        } else {
          q.value = scrubString(String(q.value ?? ""), counters);
        }
      }
    }

    if (req.postData) {
      if (dropBodies) {
        delete req.postData.text;
        delete req.postData.params;
        counters.bodiesDropped += 1;
      } else {
        if (Array.isArray(req.postData.params)) {
          for (const p of req.postData.params) {
            if (SENSITIVE_KEY_RX.test(String(p.name || ""))) {
              p.value = "[REDACTED:PARAM]";
              counters.bodyKeys += 1;
            } else {
              p.value = scrubString(String(p.value ?? ""), counters);
            }
          }
        }
        if (typeof req.postData.text === "string") {
          try {
            const parsed = JSON.parse(req.postData.text);
            req.postData.text = JSON.stringify(scrubJsonValue(parsed, counters));
          } catch {
            req.postData.text = scrubString(req.postData.text, counters);
          }
        }
      }
    }

    if (res.content && typeof res.content.text === "string") {
      if (dropBodies) {
        delete res.content.text;
        counters.bodiesDropped += 1;
      } else {
        try {
          const parsed = JSON.parse(res.content.text);
          res.content.text = JSON.stringify(scrubJsonValue(parsed, counters));
        } catch {
          res.content.text = scrubString(res.content.text, counters);
        }
      }
    }

    keptEntries.push(entry);
  }

  cloned.log.entries = keptEntries;
  const residualFindings = auditResidualLeaks(cloned);
  const totalRedactions =
    counters.headers +
    counters.cookies +
    counters.queryParams +
    counters.bodyKeys +
    counters.jwts +
    counters.authSchemes +
    counters.emails;

  return {
    summary: {
      ...counters,
      totalRedactions,
      residualCount: residualFindings.length,
      clean: residualFindings.length === 0,
    },
    residualFindings,
    sanitizedHar: cloned,
  };
}

export function formatHarReport(result) {
  const s = result.summary;
  const lines = [
    "HAR File Sanitizer Report",
    "=========================",
    `Entries processed : ${s.entriesProcessed} (dropped by host: ${s.entriesDroppedByHost})`,
    `Sensitive headers : ${s.headers}`,
    `Cookies redacted  : ${s.cookies}`,
    `Query params      : ${s.queryParams}`,
    `Body secret keys  : ${s.bodyKeys}`,
    `JWT tokens        : ${s.jwts}`,
    `Emails redacted   : ${s.emails}`,
    `Bodies dropped    : ${s.bodiesDropped}`,
    `Total redactions  : ${s.totalRedactions}`,
    `Residual findings : ${s.residualCount} (${s.clean ? "CLEAN" : "REVIEW REQUIRED"})`,
  ];
  return lines.join("\n");
}
