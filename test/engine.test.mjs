import test from "node:test";
import assert from "node:assert/strict";
import { DEMO_HAR, auditResidualLeaks, sanitizeHar } from "../src/index.mjs";

test("redacts sensitive request and response headers and cookies", () => {
  const res = sanitizeHar(DEMO_HAR);
  const reqHeaders = res.sanitizedHar.log.entries[0].request.headers;
  const auth = reqHeaders.find((h) => h.name === "Authorization");
  const cookie = reqHeaders.find((h) => h.name === "Cookie");
  assert.equal(auth.value, "[REDACTED:HEADER]");
  assert.equal(cookie.value, "[REDACTED:HEADER]");
  assert.equal(res.summary.headers, 4);
  assert.equal(res.summary.cookies, 2);
});

test("scrubs sensitive query params, JSON body secrets, JWTs, and emails", () => {
  const res = sanitizeHar(DEMO_HAR);
  const entry = res.sanitizedHar.log.entries[0];
  assert.match(entry.request.url, /api_key=%5BREDACTED%3APARAM%5D/);
  assert.doesNotMatch(entry.request.postData.text, /example_pass_value_88/);
  assert.doesNotMatch(entry.response.content.text, /eyJhbGci/);
  assert.doesNotMatch(entry.response.content.text, /buyer\.ops@example\.invalid/);
});

test("residual leak auditor passes cleanly on sanitized output", () => {
  const res = sanitizeHar(DEMO_HAR);
  assert.equal(res.summary.clean, true);
  assert.equal(res.residualFindings.length, 0);
  assert.ok(auditResidualLeaks(DEMO_HAR).length > 0);
});

test("dropBodies removes request and response body payloads", () => {
  const res = sanitizeHar(DEMO_HAR, { dropBodies: true });
  const entry = res.sanitizedHar.log.entries[0];
  assert.equal(entry.request.postData.text, undefined);
  assert.equal(entry.response.content.text, undefined);
  assert.equal(res.summary.bodiesDropped, 3);
});

test("keepHosts filters entries outside the allowlist", () => {
  const res = sanitizeHar(DEMO_HAR, { keepHosts: ["api.example.invalid"] });
  assert.equal(res.summary.entriesProcessed, 1);
  assert.equal(res.summary.entriesDroppedByHost, 1);
  assert.equal(res.sanitizedHar.log.entries.length, 1);
});
