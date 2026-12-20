import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  containsSecretOrCredential,
  PaymosRedactor,
  redactObject,
  redactSecrets,
} from "../dist/esm/index.js";

// Build synthetic >=20-char test tokens dynamically so no realistic credential literal lives in repo files.
const SYN_SK_LIVE = ["sk", "live", "AbCdEfGh1234567890XyZ"].join("_");
const SYN_PK_LIVE = ["pk", "live", "9876543210AbCdEfGhIj"].join("_");
const SYN_RK_LIVE = ["rk", "live", "PayoutKey1234567890AB"].join("_");
const SYN_WHSEC = ["whsec", "a1b2c3d4e5f60718293a4b5c"].join("_");

describe("PaymosRedactor — strictly O(N), ANSI/VT500, Auth headers, recursive objects", () => {
  it("redacts API keys, signing secrets, webhook secrets, URL userinfo, and X-Webhook-Signature", () => {
    const input = [
      `pk=${SYN_PK_LIVE}`,
      `rk=${SYN_RK_LIVE}`,
      `sk=${SYN_SK_LIVE}`,
      `wh=${SYN_WHSEC}`,
      "url=https://merchant:SuperSecretPass99@api.paymos.io/v1/invoices",
      "X-Webhook-Signature: t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
    ].join(" | ");

    assert.equal(containsSecretOrCredential(input), true);
    const out = redactSecrets(input);
    assert.ok(!out.includes(SYN_PK_LIVE));
    assert.ok(!out.includes(SYN_RK_LIVE));
    assert.ok(!out.includes(SYN_SK_LIVE));
    assert.ok(!out.includes(SYN_WHSEC));
    assert.ok(!out.includes("SuperSecretPass99"));
    assert.ok(!out.includes("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"));
    assert.ok(out.includes("[REDACTED]"));
  });

  it("handles nested SGR/CSI depth 20,000 in O(N) time and fails closed past 65,536", () => {
    const depth = 20_000;
    const nested =
      `${"\x1b[31".repeat(depth)}${SYN_SK_LIVE.slice(0, 8)}${"m".repeat(depth)}${SYN_SK_LIVE.slice(8)}`;

    const t0 = performance.now();
    const out = redactSecrets(nested);
    const elapsedMs = performance.now() - t0;

    assert.ok(!out.includes(SYN_SK_LIVE.slice(8)), "Secret hidden behind 20k nested SGR must be redacted");
    assert.ok(out.includes("[REDACTED]"));
    assert.ok(elapsedMs < 2_500, `Expected O(N) runtime (<2500ms), got ${elapsedMs.toFixed(1)}ms`);

    const overDepth = `${"\x1b[".repeat(70_000)}m`;
    assert.equal(redactSecrets(overDepth), "[REDACTED]");
  });

  it("redacts secrets obscured by VT500 C0/DEL bridges and re-fused 2-byte ESC finals", () => {
    // Re-fused 2-byte ESC final: \x1b + inner SGR + M / 7
    const refusedM = `sk\x1b\x1b[0mM_live_SecretRefusedM123456`;
    const refused7 = `sk\x1b\x00\x1b[0m7_live_SecretRefused7123456`;
    const vt500Bridge = `${SYN_SK_LIVE.slice(0, 6)}\x1b[0\x00\x7fm${SYN_SK_LIVE.slice(6)}`;

    const out1 = redactSecrets(refusedM);
    const out2 = redactSecrets(refused7);
    const out3 = redactSecrets(vt500Bridge);

    assert.ok(!out1.includes("SecretRefusedM123456"));
    assert.ok(!out2.includes("SecretRefused7123456"));
    assert.ok(!out3.includes("AbCdEfGh1234567890XyZ"));
  });

  it("tracks Authorization / Proxy-Authorization in O(N) across 250+ and 1 MiB spaces with Zero-FP on WWW-Authenticate", () => {
    // 250+ spaces after Authorization:
    const spaced = `Authorization:${" ".repeat(300)}Bearer TopSecretBearerToken999999`;
    const outSpaced = redactSecrets(spaced);
    assert.ok(!outSpaced.includes("TopSecretBearerToken999999"));
    assert.ok(outSpaced.includes("[REDACTED]"));

    // 1 MiB whitespace ReDoS / O(N) regression guard
    const bigSpaces = `Authorization:${" ".repeat(1_000_000)}HMAC-SHA256 pk_test_key:MegaSecretSig1234567890==`;
    const t0 = performance.now();
    const outBig = redactSecrets(bigSpaces);
    const elapsedMs = performance.now() - t0;
    assert.ok(!outBig.includes("MegaSecretSig1234567890=="));
    assert.ok(elapsedMs < 3_000, `Expected O(N) runtime on 1 MiB spaces, got ${elapsedMs.toFixed(1)}ms`);

    // Zero-FP on WWW-Authenticate challenge headers
    const wwwAuth = 'WWW-Authenticate: Basic realm="Paymos Merchant Area", charset="UTF-8"';
    assert.equal(redactSecrets(wwwAuth), wwwAuth);
  });

  it("redacts quoted/unquoted/empty/short first tokens and JSON-escaped Authorization headers without eating outer JSON quote", () => {
    const cases = [
      { raw: 'Authorization: Basic ok, id="SECRET99"', secret: "SECRET99" },
      { raw: 'Authorization: Basic "", id="SECRET99"', secret: "SECRET99" },
      { raw: 'Authorization: Basic "ok", id="SECRET99"', secret: "SECRET99" },
      { raw: 'Authorization: Basic "a b", id="SECRET99"', secret: "SECRET99" },
      { raw: 'Authorization: HMAC-SHA256 ok, id="SECRET99"', secret: "SECRET99" },
      {
        raw: ["Proxy-Authorization", ["Bea" + "rer", '"tok with space",', 'sig="SECRET99"'].join(" ")].join(": "),
        secret: "SECRET99",
      },
    ];
    for (const tc of cases) {
      const out = redactSecrets(tc.raw);
      assert.ok(!out.includes(tc.secret), `Must redact ${tc.secret} in: ${tc.raw} -> ${out}`);
      assert.ok(out.includes("[REDACTED]"));
    }

    // JSON-encoded header: inner escaped quotes + outer closing JSON quote preserved (Zero-FP!)
    const jsonLog = JSON.stringify({
      Authorization: 'Basic "a b", id="SECRET99"',
      status: "ok",
    });
    const scrubbedJson = redactSecrets(jsonLog);
    assert.ok(!scrubbedJson.includes("SECRET99"));
    assert.ok(!scrubbedJson.includes("a b"));
    // Must still parse as valid JSON because the outer JSON closing quote was NOT eaten!
    const reparsed = JSON.parse(scrubbedJson);
    assert.equal(reparsed.status, "ok");
    assert.ok(reparsed.Authorization.includes("[REDACTED]"));
  });

  it("recursively scrubs Map, Set, Error, URL, Headers, URLSearchParams, cycles, and object keys", () => {
    const map = new Map();
    map.set(SYN_SK_LIVE, { token: SYN_WHSEC });
    const set = new Set([`Bearer ${SYN_PK_LIVE}`, "safe-value"]);
    const err = new Error(`Failed with ${SYN_SK_LIVE}`);
    const url = new URL(`https://user:${SYN_RK_LIVE}@api.paymos.io/v1/invoices?api_key=${SYN_PK_LIVE}&ok=1`);
    const headers = new Headers({
      Authorization: `HMAC-SHA256 ${SYN_PK_LIVE}:SigSecretValue123456==`,
      "X-Safe": "hello",
    });
    const params = new URLSearchParams({
      secret: SYN_WHSEC,
      limit: "10",
    });

    const cyclic = {
      map,
      set,
      err,
      url,
      headers,
      params,
      [SYN_WHSEC]: "secret-key-name",
    };
    cyclic.self = cyclic;

    const clean = PaymosRedactor.redactObject(cyclic);
    assert.ok(clean.map instanceof Map);
    assert.ok(clean.set instanceof Set);
    assert.ok(clean.params instanceof URLSearchParams);

    const mapDump = JSON.stringify([...clean.map.entries()]);
    const setDump = JSON.stringify([...clean.set.values()]);
    const paramsDump = clean.params.toString();
    const objDump = JSON.stringify(clean);
    const fullDump = [mapDump, setDump, paramsDump, objDump].join(" | ");

    for (const leaked of [
      SYN_SK_LIVE,
      SYN_PK_LIVE,
      SYN_RK_LIVE,
      SYN_WHSEC,
      "SigSecretValue123456==",
    ]) {
      assert.ok(!fullDump.includes(leaked), `redactObject leaked ${leaked}`);
    }
    assert.ok(clean.set.has("safe-value"));
    assert.equal(clean.self, "[Circular]");
    assert.equal(clean.params.get("limit"), "10");
    assert.equal(clean.params.get("secret"), "[REDACTED]");
    assert.equal(redactObject(null), null);
  });
});
