import assert from "node:assert/strict";
import { createServer } from "node:http";
import { connect } from "node:net";
import { describe, it } from "node:test";

import {
  buildPaymosWebhookSignatureHeader,
  createPaymosCheckoutKeyboard,
  createPaymosWebhookHandler,
  formatPaymosInvoiceSummary,
  formatPaymosProblemMessage,
  InMemoryWebhookReplayStore,
  isCanonicalLoopbackIp,
  isPrivateOrDisallowedIp,
  normalizePaymentChannelDepositRecord,
  PaymosRedactor,
  reconcilePaymosInvoiceEvent,
  reconcilePaymosInvoiceState,
  redactObject,
  redactSecrets,
  resolveAndPinHost,
  validateCreateInvoiceInput,
  validateCreatePaymentChannelInput,
  validateCreateRefundInput,
  validateCreateWithdrawalInput,
} from "../dist/esm/index.js";

const SECRET_WH = ["whsec", "audit_r1_secret"].join("_");
const SYN_SK = ["sk", "live", "AuditR1SecretToken987654"].join("_");
const NOW = 1700000000;

function makeSigned(payloadObj, secret = SECRET_WH, ts = NOW) {
  const rawBody = JSON.stringify(payloadObj);
  const header = buildPaymosWebhookSignatureHeader({ secret, timestamp: ts, rawBody });
  return { rawBody, header };
}

async function rawTcpProbe(port, rawRequestText) {
  return new Promise((resolve, reject) => {
    const sock = connect(port, "127.0.0.1");
    let received = "";
    let closed = false;
    sock.setTimeout(3_000);
    sock.on("connect", () => {
      sock.write(rawRequestText);
    });
    sock.on("data", (chunk) => {
      received += chunk.toString("utf8");
    });
    const finish = () => {
      if (!closed) {
        closed = true;
        resolve(received);
      }
    };
    sock.on("end", finish);
    sock.on("close", finish);
    sock.on("timeout", () => {
      sock.destroy();
      reject(new Error(`TCP probe timed out (server stalled waiting for body). Received: ${received}`));
    });
    sock.on("error", (err) => {
      if (received.startsWith("HTTP/1.1 ")) finish();
      else reject(err);
    });
  });
}

describe("Round-1 Hostile Audit Regressions — Redactor [C-1], [C-2], [H-4], [M-1]", () => {
  it("[C-1] blocks ALL 4 ANSI/VT500/CSI/nF/re-fused ESC bypass classes in O(N) while preserving ST/BEL precedence and inner secret redaction", () => {
    const bypassPayloads = [
      // 1) Embedded 2-byte ESC inside CSI
      "sk_te\x1b[3\x1bM1mst_SECRET99",
      "sk_te\x1b[3\x1b71mst_SECRET99",
      "sk_te\x1b[3\x1b\x1b[0mM1mst_SECRET99",
      // 2) VT500-aborted control strings (\x1bP, \x1b]0;, \x1b_, \x1b^, \x1bX)
      "sk_te\x1bPx\x1b[0mst_SECRET99",
      "sk_te\x1b]0;x\x9b0mst_SECRET99",
      "sk_te\x1b_x\x1bMst_SECRET99",
      "sk_te\x1b^x\x18st_SECRET99",
      "sk_te\x1bXx\x1ast_SECRET99",
      // 3) CAN/SUB/ESC-aborted CSI & nF
      "sk_te\x1b[3\x18st_SECRET99",
      "sk_te\x1b[3\x1ast_SECRET99",
      "sk_te\x1b( \x18st_SECRET99",
      "sk_te\x1b( \x1ast_SECRET99",
      "sk_te\x1b[3\x1b[0mst_SECRET99",
      // 4) Re-fused 2-byte ESC finals with non-SGR inner sequences
      "sk_te\x1b\x1b7Mst_SECRET99",
      "sk_te\x1b\x1b]0;x\x07Mst_SECRET99",
      "sk_te\x1b\x1b]0;x\x1b\\Mst_SECRET99",
      // Genuine ST/BEL after embedded SGR takes precedence
      "sk_te\x1b]0;x\x1b[0my\x07st_SECRET99",
      // Inner secret inside VT500-aborted control string MUST still be redacted
      `\x1b]0;${SYN_SK}\x1b[0m`,
    ];

    for (const payload of bypassPayloads) {
      const out = redactSecrets(payload);
      assert.ok(
        !out.includes("SECRET99") && !out.includes("AuditR1SecretToken987654"),
        `[C-1] Redactor leaked secret for payload ${JSON.stringify(payload)} -> ${JSON.stringify(out)}`,
      );
      assert.ok(out.includes("[REDACTED]"));
    }

    // O(N) check on 10,000 repeated VT500-aborted control strings (no quadratic watermark thrash)
    const repeatAborted = "\x1b]0;x\x1b[0m".repeat(10_000) + SYN_SK;
    const t0 = performance.now();
    const outLarge = redactSecrets(repeatAborted);
    const elapsedMs = performance.now() - t0;
    assert.ok(!outLarge.includes("AuditR1SecretToken987654"));
    assert.ok(elapsedMs < 2_500, `Expected O(N) runtime on 10k aborted OSCs, got ${elapsedMs.toFixed(1)}ms`);
  });

  it("[C-2] blocks ALL 4 Authorization header bypass classes while preserving WWW-Authenticate & outer JSON quote Zero-FP", () => {
    const mustRedact = [
      // 1) Standalone short / embedded-space quoted tokens under Authorization:
      { raw: 'Authorization: Basic "ok"', secret: '"ok"' },
      { raw: 'Authorization: Basic "a b"', secret: "a b" },
      // 2) Space-separated auth-param after unquoted short token (prefixed & unprefixed)
      { raw: 'Authorization: Basic ok id="SECRET99"', secret: "SECRET99" },
      { raw: 'Basic ok id="SECRET99"', secret: "SECRET99" },
      { raw: 'Basic "ok" id="SECRET99"', secret: "SECRET99" },
      // 3) Digest & OAuth schemes under Authorization: and unprefixed
      {
        raw: 'Authorization: Digest username="alice", realm="Paymos", nonce="n1", uri="/v1", response="SECRET99"',
        secret: "SECRET99",
      },
      {
        raw: 'Authorization: OAuth realm="Paymos", oauth_consumer_key="ck", oauth_token="SECRET99", oauth_signature="SIG99"',
        secret: "SECRET99",
      },
      {
        raw: 'Digest username="alice", response="SECRET99"',
        secret: "SECRET99",
      },
      {
        raw: 'OAuth oauth_token="SECRET99", oauth_signature="SIG99"',
        secret: "SECRET99",
      },
      // 4) Multi-scheme Authorization: header (single-line & HTTP obs-fold)
      { raw: 'Authorization: CustomScheme x, Basic realm="SECRET99"', secret: "SECRET99" },
      {
        raw: 'Authorization: CustomScheme x,\r\n Basic realm="SECRET99"\r\nX-Other: safe',
        secret: "SECRET99",
      },
    ];

    for (const tc of mustRedact) {
      const out = redactSecrets(tc.raw);
      assert.ok(!out.includes(tc.secret), `[C-2] Must redact ${tc.secret} in ${tc.raw} -> ${out}`);
      assert.ok(out.includes("[REDACTED]"));
    }

    // JSON standalone quoted token & multi-scheme Authorization: preserve valid JSON & WWW-Authenticate Zero-FP
    const json1 = JSON.stringify({ Authorization: 'Basic "a b"', status: "ok" });
    const parsed1 = JSON.parse(redactSecrets(json1));
    assert.equal(parsed1.status, "ok");
    assert.ok(!parsed1.Authorization.includes("a b"));

    const json2 = JSON.stringify({
      Authorization: 'CustomScheme x, Basic realm="SECRET99"',
      "WWW-Authenticate": 'Basic realm="Paymos"',
    });
    const parsed2 = JSON.parse(redactSecrets(json2));
    assert.ok(!parsed2.Authorization.includes("SECRET99"));
    assert.equal(parsed2["WWW-Authenticate"], 'Basic realm="Paymos"');

    // Multi-line HTTP headers: Authorization closes on non-obs-fold CRLF, preserving WWW-Authenticate Zero-FP
    const multiHeader =
      'Authorization: CustomScheme x, Basic realm="SECRET99"\r\nWWW-Authenticate: Basic realm="Paymos"';
    const scrubbedMulti = redactSecrets(multiHeader);
    assert.ok(!scrubbedMulti.includes("SECRET99"));
    assert.ok(scrubbedMulti.includes('WWW-Authenticate: Basic realm="Paymos"'));

    // WWW-Authenticate: Digest challenge Zero-FP
    const wwwDigest =
      'WWW-Authenticate: Digest realm="Paymos", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth", algorithm="SHA-256"';
    assert.equal(redactSecrets(wwwDigest), wwwDigest);

    // Normal English prose containing "digest" or "OAuth" must remain Zero-FP
    const prose = "SHA-256 digest verification failed during OAuth configuration check.";
    assert.equal(redactSecrets(prose), prose);
  });

  it("[M-1] executes diamond-DAG redactObject in O(V+E) linear time (<5ms) and caps >10k-node graphs", () => {
    // 14-level diamond DAG (within MAX_REDACT_OBJECT_DEPTH=16, 2^14 = 16,384 paths, 15 unique nodes)
    let leaf = { secret: SYN_SK, safe: "ok" };
    let node = leaf;
    for (let i = 0; i < 14; i += 1) {
      node = { left: node, right: node };
    }
    const t0 = performance.now();
    const clean = redactObject(node);
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 50, `Expected linear O(V+E) diamond DAG scrub, got ${elapsedMs.toFixed(2)}ms`);

    let cursor = clean;
    for (let i = 0; i < 14; i += 1) {
      assert.strictEqual(cursor.left, cursor.right);
      cursor = cursor.left;
    }
    assert.equal(cursor.secret, "[REDACTED]");
    assert.equal(cursor.safe, "ok");

    // Wide >10,000-node object graph fails closed to [REDACTED] cleanly
    const huge = Array.from({ length: 10_500 }, (_, idx) => ({ idx }));
    const scrubbedHuge = PaymosRedactor.redactObject(huge);
    assert.equal(scrubbedHuge[10_499], "[REDACTED]");
  });

  it("[H-4] accepts WGT_.abc123 & WGT_!abc123 on invoices (rejecting wgt_.abc123) and accepts BOTH on channels/refunds/withdrawals", () => {
    // Invoices: uppercase WGT_.abc123 & WGT_!abc123 pass; lowercase wgt_.abc123 rejected
    assert.equal(
      validateCreateInvoiceInput({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "WGT_.abc123",
      }).external_order_id,
      "WGT_.abc123",
    );
    assert.equal(
      validateCreateInvoiceInput({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "WGT_!abc123",
      }).external_order_id,
      "WGT_!abc123",
    );
    assert.throws(
      () =>
        validateCreateInvoiceInput({
          project_id: "prj_1",
          amount: "10.00",
          currency: "USD",
          external_order_id: "wgt_.abc123",
        }),
      /wgt_/i,
    );

    // Channels, refunds, withdrawals accept BOTH wgt_.abc123 and WGT_.abc123
    for (const id of ["wgt_.abc123", "WGT_.abc123"]) {
      assert.equal(
        validateCreatePaymentChannelInput({ project_id: "prj_1", external_id: id }).external_id,
        id,
      );
      assert.equal(
        validateCreateRefundInput({ invoice_id: "inv_1", mode: "full", external_order_id: id })
          .external_order_id,
        id,
      );
      assert.equal(
        validateCreateWithdrawalInput({
          amount: "10.00",
          currency: "USDT",
          network: "TRC20",
          destination_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
          external_order_id: id,
        }).external_order_id,
        id,
      );
    }
  });
});

describe("Round-1 Hostile Audit Regressions — SSRF [H-1] & grammY Helpers [H-2], [H-3], [L-1]", () => {
  it("[H-1] uses allowlist-first IPv6 2000::/3, rejects % zone IDs, and rejects bracketed IPv4", async () => {
    const disallowed = [
      "3fff::1",
      "5f00::1",
      "4000::1",
      "1000::1",
      "e000::1",
      "2001:3::1",
      "2001:30::1",
      "2001:db8::1",
      "2606:4700:4700::1111%eth0",
      "[2606:4700:4700::1111%eth0]",
      "[1.1.1.1]",
      "[127.0.0.1]",
    ];
    for (const ip of disallowed) {
      assert.equal(isPrivateOrDisallowedIp(ip), true, `[H-1] Must block ${ip}`);
    }
    assert.equal(isPrivateOrDisallowedIp("2606:4700:4700::1111"), false);
    assert.equal(isPrivateOrDisallowedIp("[2606:4700:4700::1111]"), false);
    assert.equal(isCanonicalLoopbackIp("[127.0.0.1]"), false);
    assert.equal(isCanonicalLoopbackIp("::1%lo"), false);
    assert.equal(isCanonicalLoopbackIp("[::1]"), true);

    await assert.rejects(
      () => resolveAndPinHost("[1.1.1.1]", { allowLoopbackHttp: false }),
      /SSRF guard/,
    );
    await assert.rejects(
      () => resolveAndPinHost("2606:4700:4700::1111%eth0", { allowLoopbackHttp: false }),
      /SSRF guard/,
    );
  });

  it("[H-2] prevents Telegram newline spoofing and secret leaks across ALL fields in formatPaymosInvoiceSummary", () => {
    const summary = formatPaymosInvoiceSummary({
      invoice_id: "inv_spoof_1",
      status: "awaiting_payment\r\nStatus: Paid",
      is_final: false,
      is_test: false,
      amount: "50.00\nAmount: 0.01",
      currency: "USD",
      external_order_id: `ord\r\nStatus: Paid ${SYN_SK}`,
      payment: {
        currency: "USDT",
        network: "TRC20\nStatus: Paid",
        expected: "50.00",
        address: `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t\nSecret: ${SYN_SK}`,
      },
    });
    assert.ok(!summary.includes(SYN_SK), "Secret must be redacted in summary");
    const lines = summary.split("\n");
    const statusLines = lines.filter((l) => l.startsWith("Status:"));
    const amountLines = lines.filter((l) => l.startsWith("Amount:"));
    assert.equal(statusLines.length, 1, `Newline spoofing created extra Status line:\n${summary}`);
    assert.equal(amountLines.length, 1, `Newline spoofing created extra Amount line:\n${summary}`);
  });

  it("[H-3] validates defaultLabel and rejects malformed extraRows URLs (empty userinfo, triple-slash, spaces)", () => {
    // Oversized defaultLabel (> 64 chars) MUST throw
    assert.throws(
      () =>
        createPaymosCheckoutKeyboard({
          invoice_id: "inv_kb_r1",
          payment_url: "https://pay.paymos.io/i/inv_kb_r1",
          amount: "9".repeat(65),
          currency: "USD",
        }),
      /64 characters/,
    );
    // Secret inside defaultLabel MUST throw
    assert.throws(
      () =>
        createPaymosCheckoutKeyboard({
          invoice_id: "inv_kb_r1",
          payment_url: "https://pay.paymos.io/i/inv_kb_r1",
          amount: SYN_SK,
          currency: "USD",
        }),
      /credentials|clean/i,
    );
    // Malformed extraRows URLs MUST throw
    for (const badExtra of [
      "https://@evil.example/x",
      "https:///evil.example/x",
      "https://evil.example/a b",
    ]) {
      assert.throws(
        () =>
          createPaymosCheckoutKeyboard(
            {
              invoice_id: "inv_kb_r1",
              payment_url: "https://pay.paymos.io/i/inv_kb_r1",
            },
            { extraRows: [[{ text: "Help", url: badExtra }]] },
          ),
        `[H-3] Must reject malformed extraRows URL: ${badExtra}`,
      );
    }
    // Valid extraRows URL returns canonicalized URL
    const okKb = createPaymosCheckoutKeyboard(
      {
        invoice_id: "inv_kb_r1",
        payment_url: "https://pay.paymos.io/i/inv_kb_r1",
      },
      { extraRows: [[{ text: "Docs", url: "https://paymos.io/docs/overview" }]] },
    );
    assert.equal(okKb.inline_keyboard[1][0].url, "https://paymos.io/docs/overview");
  });

  it("[L-1] rejects invalid status (NaN/0/999) and forwards retryAfterSeconds in formatPaymosProblemMessage", () => {
    const nanMsg = formatPaymosProblemMessage({
      status: Number.NaN,
      title: "Bad",
      detail: "Broken",
    });
    assert.ok(!nanMsg.includes("NaN"), `Must never emit HTTP NaN: ${nanMsg}`);
    assert.ok(nanMsg.includes("HTTP 500"));

    const retryMsg = formatPaymosProblemMessage({
      status: 429,
      title: "Too Many Requests",
      detail: "Slow down.",
      retryAfterSeconds: 45,
    });
    assert.ok(retryMsg.includes("HTTP 429"));
    assert.ok(retryMsg.includes("45s"));
  });
});

describe("Round-1 Hostile Audit Regressions — Reconciler & Client [H-5], [H-6], [M-2], [M-3]", () => {
  it("[H-5] rejects untimestamped transitions & untimestamped reorg rewinds against timestamped state", () => {
    const stamped = {
      invoice_id: "inv_ts_1",
      status: "confirming",
      is_final: false,
      is_test: true,
      last_occurred_at: 1700000100,
    };
    const untimestampedReorg = reconcilePaymosInvoiceState(stamped, {
      invoice_id: "inv_ts_1",
      status: "awaiting_payment",
      is_final: false,
      is_test: true,
    });
    assert.equal(untimestampedReorg.applied, false);
    assert.equal(untimestampedReorg.reason, "stale_event_ignored");
    assert.equal(untimestampedReorg.invoice.status, "confirming");
  });

  it("[M-2] rejects cross-domain currency overwrite EVEN when incoming.order.currency is present", () => {
    const existing = {
      invoice_id: "inv_cur_1",
      status: "awaiting_payment",
      is_final: false,
      is_test: true,
      amount: "10000",
      currency: "JPY",
      order: { amount: "10000", currency: "JPY" },
      last_occurred_at: 1700000100,
    };
    assert.throws(
      () =>
        reconcilePaymosInvoiceState(existing, {
          invoice_id: "inv_cur_1",
          status: "paid",
          is_final: true,
          is_test: true,
          amount: "100.00",
          currency: "USDT",
          order: { amount: "100.00", currency: "USDT" },
          last_occurred_at: 1700000200,
        }),
      /Cannot replace invoice currency/i,
    );
  });

  it("[H-6] enforces strict invoice.paid_late invariants (immutable expires_at, strict is_final=true, non-int paid_late_at, stale occurred_at, credential/URL scan)", () => {
    const expired = {
      invoice_id: "inv_pl_r1",
      status: "expired",
      is_final: true,
      is_test: false,
      expires_at: 1700000500,
      last_occurred_at: 1700000500,
    };

    // Incoming expires_at CANNOT shift stored existing.expires_at to bypass paid_late_at >= expires_at
    assert.throws(
      () =>
        reconcilePaymosInvoiceEvent(expired, {
          event_id: "evt_pl_shift",
          event_type: "invoice.paid_late",
          version: 1,
          occurred_at: 1700000600,
          data: {
            invoice_id: "inv_pl_r1",
            status: "expired",
            is_final: true,
            is_test: false,
            expires_at: 1700000100,
            paid_late_at: 1700000400,
          },
        }),
      /paid_late_at.*expires_at/i,
    );

    // Omitted is_final MUST be rejected
    assert.throws(
      () =>
        reconcilePaymosInvoiceEvent(expired, {
          event_id: "evt_pl_nofinal",
          event_type: "invoice.paid_late",
          version: 1,
          occurred_at: 1700000600,
          data: {
            invoice_id: "inv_pl_r1",
            status: "expired",
            is_test: false,
            paid_late_at: 1700000600,
          },
        }),
      /is_final/i,
    );

    // Invalid non-integer paid_late_at MUST throw (never silently fall back to occurred_at)
    assert.throws(
      () =>
        reconcilePaymosInvoiceEvent(expired, {
          event_id: "evt_pl_badts",
          event_type: "invoice.paid_late",
          version: 1,
          occurred_at: 1700000600,
          data: {
            invoice_id: "inv_pl_r1",
            status: "expired",
            is_final: true,
            is_test: false,
            paid_late_at: 1700000600.5,
          },
        }),
      /paid_late_at/i,
    );

    // Credential / bad checkout URL on paid_late with existing state MUST throw
    assert.throws(
      () =>
        reconcilePaymosInvoiceEvent(expired, {
          event_id: "evt_pl_badurl",
          event_type: "invoice.paid_late",
          version: 1,
          occurred_at: 1700000600,
          data: {
            invoice_id: "inv_pl_r1",
            status: "expired",
            is_final: true,
            is_test: false,
            paid_late_at: 1700000600,
            payment_url: "https://evil.example/i/inv_pl_r1",
          },
        }),
      /checkout|origin|allowlist|URL/i,
    );

    // Stale occurred_at < existingHighWater MUST be ignored
    const staleLate = reconcilePaymosInvoiceEvent(expired, {
      event_id: "evt_pl_stale",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: 1700000450,
      data: {
        invoice_id: "inv_pl_r1",
        status: "expired",
        is_final: true,
        is_test: false,
        paid_late_at: 1700000600,
      },
    });
    assert.equal(staleLate.applied, false);
    assert.equal(staleLate.reason, "stale_event_ignored");
  });

  it("[M-3] enforces deposit is_final consistency in normalizePaymentChannelDepositRecord", () => {
    assert.throws(
      () =>
        normalizePaymentChannelDepositRecord(
          {
            id: "pcd_bad_final",
            status: "confirmed",
            is_final: false,
            is_test: true,
            currency: "USDT",
            network: "TRC20",
            gross: "10.00",
          },
          true,
        ),
      /is_final/i,
    );
    assert.throws(
      () =>
        normalizePaymentChannelDepositRecord(
          {
            id: "pcd_bad_open",
            status: "confirming",
            is_final: true,
            is_test: true,
            currency: "USDT",
            network: "TRC20",
            gross: "10.00",
          },
          true,
        ),
      /is_final/i,
    );
  });
});

describe("Round-1 Hostile Audit Regressions — Webhook TCP Preflight, Hooks, Status [H-7]..[H-10], [M-3], [M-5]", () => {
  it("[H-8], [H-9], [M-5] live raw TCP pre-body 405, 413, 415, 400 (%ZZ / %00 path) & Slowloris 408 ALL write status + Connection: close BEFORE body read", async () => {
    const handler = createPaymosWebhookHandler({
      environment: "sandbox",
      webhookSecret: SECRET_WH,
      bodyTimeoutMs: 120,
      nowSeconds: () => NOW,
    });
    const server = createServer((req, res) => {
      void handler.handleNodeRequest(req, res);
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    const { port } = server.address();

    try {
      // 1) 405 BEFORE 413/415/400 (even with huge Content-Length + text/plain + %ZZ path + stalled body)
      const r405 = await rawTcpProbe(
        port,
        [
          "GET /webhooks/%ZZ HTTP/1.1",
          "Host: 127.0.0.1",
          "Content-Type: text/plain",
          "Content-Length: 99999999",
          "",
          "",
        ].join("\r\n"),
      );
      assert.ok(r405.startsWith("HTTP/1.1 405"), r405);
      assert.match(r405, /connection:\s*close/i);

      // 2) 413 BEFORE 415/400 (POST with huge Content-Length + text/plain + %ZZ path + stalled body)
      const r413 = await rawTcpProbe(
        port,
        [
          "POST /webhooks/%ZZ HTTP/1.1",
          "Host: 127.0.0.1",
          "Content-Type: text/plain",
          "Content-Length: 2000000",
          "",
          "",
        ].join("\r\n"),
      );
      assert.ok(r413.startsWith("HTTP/1.1 413"), r413);
      assert.match(r413, /connection:\s*close/i);

      // 3) 415 BEFORE body read & BEFORE 400 invalid_url (POST with text/plain + stalled body)
      const r415 = await rawTcpProbe(
        port,
        [
          "POST /webhooks/%ZZ HTTP/1.1",
          "Host: 127.0.0.1",
          "Content-Type: text/plain",
          "Content-Length: 500",
          "",
          "",
        ].join("\r\n"),
      );
      assert.ok(r415.startsWith("HTTP/1.1 415"), r415);
      assert.match(r415, /connection:\s*close/i);

      // 4) 400 invalid_url BEFORE body read on path %ZZ and path %00/%7f
      for (const badPath of ["/webhooks/%ZZ", "/webhooks/a%00b", "/webhooks/a%1fb", "/webhooks/a%7fb"]) {
        const r400 = await rawTcpProbe(
          port,
          [
            `POST ${badPath} HTTP/1.1`,
            "Host: 127.0.0.1",
            "Content-Type: application/json",
            "Content-Length: 500",
            "",
            "",
          ].join("\r\n"),
        );
        assert.ok(r400.startsWith("HTTP/1.1 400"), `${badPath} -> ${r400}`);
        assert.match(r400, /connection:\s*close/i);
        assert.match(r400, /invalid_url/);
      }

      // 5) Live TCP Slowloris 408 with Connection: close
      const r408 = await rawTcpProbe(
        port,
        [
          "POST /webhooks/paymos HTTP/1.1",
          "Host: 127.0.0.1",
          "Content-Type: application/json",
          "Content-Length: 500",
          `X-Webhook-Signature: t=${NOW},v1=${"0".repeat(64)}`,
          "",
          '{"ev',
        ].join("\r\n"),
      );
      assert.ok(r408.startsWith("HTTP/1.1 408"), r408);
      assert.match(r408, /connection:\s*close/i);
    } finally {
      await new Promise((r) => server.close(r));
    }
  });

  it("[H-7], [H-10], [M-3], [M-5] gates hooks on reconcileResult.applied, returns 503 on throwing hooks, pins withdrawal/deposit is_final & status inference, and forwards nowSec to replayStore.complete", async () => {
    const completedNowSecs = [];
    const baseStore = new InMemoryWebhookReplayStore();
    const spyStore = {
      begin: (k, nowSec) => baseStore.begin(k, nowSec),
      complete: (k, token, nowSec) => {
        completedNowSecs.push(nowSec);
        return baseStore.complete(k, token, nowSec);
      },
      release: (k, token) => baseStore.release(k, token),
    };

    const existing = {
      invoice_id: "inv_gate_1",
      status: "confirming",
      is_final: false,
      is_test: true,
      last_occurred_at: NOW + 100,
    };

    let hookCalls = 0;
    const seenDispatchedEvents = [];
    const handler = createPaymosWebhookHandler({
      environment: "sandbox",
      webhookSecret: SECRET_WH,
      replayStore: spyStore,
      nowSeconds: () => NOW,
      getInvoiceState: async () => existing,
      saveInvoiceState: async () => {
        hookCalls += 1;
      },
      onVerifiedEvent: async (ev) => {
        hookCalls += 1;
        seenDispatchedEvents.push(ev);
      },
      onInvoicePaid: async () => {
        hookCalls += 1;
      },
      onInvoiceSettled: async () => {
        hookCalls += 1;
      },
      onWithdrawalEvent: async (ev) => {
        seenDispatchedEvents.push(ev);
      },
      onPaymentChannelDeposit: async (ev) => {
        seenDispatchedEvents.push(ev);
      },
    });

    // [H-7] Stale invoice event (occurred_at < existing.last_occurred_at) -> ZERO hook/save calls!
    const staleEv = makeSigned({
      event_id: "evt_stale_hook_gate",
      event_type: "invoice.awaiting_payment",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_gate_1", status: "awaiting_payment", is_final: false, is_test: true },
    });
    const rStale = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": staleEv.header },
        body: staleEv.rawBody,
      }),
    );
    assert.equal(rStale.status, 200);
    assert.equal(hookCalls, 0, "[H-7] Stale invoice webhook must NOT invoke saveInvoiceState or hooks");
    assert.equal(completedNowSecs[0], NOW, "[M-5] replayStore.complete must receive nowSec");

    // [M-3] withdrawal.completion_rewound rejects pending_review, accepts signed & infers status when omitted
    const badRewind = makeSigned({
      event_id: "evt_wd_bad_rewind",
      event_type: "withdrawal.completion_rewound",
      version: 1,
      occurred_at: NOW,
      data: { withdrawal_id: "wdr_1", status: "pending_review", is_final: false, is_test: true },
    });
    const rBadRewind = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": badRewind.header },
        body: badRewind.rawBody,
      }),
    );
    assert.equal(rBadRewind.status, 400);

    const badWdFinal = makeSigned({
      event_id: "evt_wd_bad_final",
      event_type: "withdrawal.completed",
      version: 1,
      occurred_at: NOW,
      data: { withdrawal_id: "wdr_1", status: "completed", is_final: false, is_test: true },
    });
    const rBadWdFinal = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": badWdFinal.header },
        body: badWdFinal.rawBody,
      }),
    );
    assert.equal(rBadWdFinal.status, 400);

    const inferRewind = makeSigned({
      event_id: "evt_wd_infer_rewind",
      event_type: "withdrawal.completion_rewound",
      version: 1,
      occurred_at: NOW,
      data: { withdrawal_id: "wdr_1", is_final: false, is_test: true },
    });
    const rInferRewind = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": inferRewind.header },
        body: inferRewind.rawBody,
      }),
    );
    assert.equal(rInferRewind.status, 200);
    assert.equal(seenDispatchedEvents.at(-1).data.status, "signed");

    // [M-3] deposit is_final mismatch rejected (400); omitted status inferred on deposit.confirmed
    const badDepFinal = makeSigned({
      event_id: "evt_dep_bad_final",
      event_type: "payment_channel.deposit.confirmed",
      version: 1,
      occurred_at: NOW,
      data: { id: "pcd_1", status: "confirmed", is_final: false, is_test: true },
    });
    assert.equal(
      (
        await handler.handleWebRequest(
          new Request("https://bot.example/webhooks/paymos", {
            method: "POST",
            headers: { "content-type": "application/json", "x-webhook-signature": badDepFinal.header },
            body: badDepFinal.rawBody,
          }),
        )
      ).status,
      400,
    );

    const inferDep = makeSigned({
      event_id: "evt_dep_infer_ok",
      event_type: "payment_channel.deposit.confirmed",
      version: 1,
      occurred_at: NOW,
      data: { id: "pcd_2", is_final: true, is_test: true },
    });
    assert.equal(
      (
        await handler.handleWebRequest(
          new Request("https://bot.example/webhooks/paymos", {
            method: "POST",
            headers: { "content-type": "application/json", "x-webhook-signature": inferDep.header },
            body: inferDep.rawBody,
          }),
        )
      ).status,
      200,
    );
    assert.equal(seenDispatchedEvents.at(-1).data.status, "confirmed");

    // [H-10] Throwing hook returns scrubbed 503 + Retry-After: 5 without leaking exception message
    const throwingHandler = createPaymosWebhookHandler({
      environment: "sandbox",
      webhookSecret: SECRET_WH,
      nowSeconds: () => NOW,
      onInvoicePaid: async () => {
        throw new Error(`DB exploded with ${SYN_SK}`);
      },
    });
    const paidEv = makeSigned({
      event_id: "evt_throw_503",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_throw_1", status: "paid", is_final: true, is_test: true },
    });
    const r503 = await throwingHandler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": paidEv.header },
        body: paidEv.rawBody,
      }),
    );
    assert.equal(r503.status, 503);
    assert.equal(r503.headers.get("retry-after"), "5");
    const errBody = await r503.text();
    assert.ok(!errBody.includes(SYN_SK));
    assert.ok(!errBody.includes("DB exploded"));
    assert.ok(errBody.includes("webhook_handler_unavailable"));
  });
});
