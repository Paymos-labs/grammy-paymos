import assert from "node:assert/strict";
import { createServer } from "node:http";
import { connect } from "node:net";
import { describe, it } from "node:test";

import {
  buildPaymosWebhookSignatureHeader,
  createPaymosWebhookHandler,
  InMemoryWebhookReplayStore,
  reconcilePaymosInvoiceEvent,
} from "../dist/esm/index.js";

const SECRET_A = ["whsec", "primary_alpha"].join("_");
const SECRET_B = ["whsec", "previous_beta"].join("_");
const NOW = 1700000000;

function makeSignedEvent(payloadObj, secret = SECRET_A, ts = NOW) {
  const rawBody = JSON.stringify(payloadObj);
  const header = buildPaymosWebhookSignatureHeader({ secret, timestamp: ts, rawBody });
  return { rawBody, header };
}

describe("Monotonic 9-state invoice reconciler & wire invariants", () => {
  it("handles reorg rewinds (confirming/underpaid_waiting -> awaiting_payment), rejects stale timestamps, and enforces awaiting_client-only cancel", () => {
    const base = {
      invoice_id: "inv_100",
      status: "confirming",
      is_final: false,
      is_test: true,
      amount: "50.00",
      currency: "USD",
      last_occurred_at: 1700000100,
    };

    // Valid reorg rewind with newer timestamp
    const rewound = reconcilePaymosInvoiceEvent(base, {
      event_id: "evt_reorg_1",
      event_type: "invoice.awaiting_payment",
      version: 1,
      occurred_at: 1700000120,
      data: {
        invoice_id: "inv_100",
        status: "awaiting_payment",
        is_final: false,
        is_test: true,
      },
    });
    assert.equal(rewound.applied, true);
    assert.equal(rewound.reorgRewound, true);
    assert.equal(rewound.invoice.status, "awaiting_payment");

    // Stale occurred_at < last_occurred_at MUST be rejected on open & same-terminal transitions
    const stale = reconcilePaymosInvoiceEvent(rewound.invoice, {
      event_id: "evt_stale_1",
      event_type: "invoice.confirming",
      version: 1,
      occurred_at: 1700000110,
      data: {
        invoice_id: "inv_100",
        status: "confirming",
        is_final: false,
        is_test: true,
      },
    });
    assert.equal(stale.applied, false);
    assert.equal(stale.reason, "stale_event_ignored");

    // Cancelling from awaiting_payment MUST be rejected (strictly awaiting_client -> cancelled only)
    const badCancel = reconcilePaymosInvoiceEvent(rewound.invoice, {
      event_id: "evt_bad_cancel",
      event_type: "invoice.cancelled",
      version: 1,
      occurred_at: 1700000130,
      data: {
        invoice_id: "inv_100",
        status: "cancelled",
        is_final: true,
        is_test: true,
      },
    });
    assert.equal(badCancel.applied, false);
  });

  it("enforces invoice.paid_late preserving expired/underpaid + is_final=true + write-once paid_late_at >= expires_at", () => {
    const expired = {
      invoice_id: "inv_late_1",
      status: "expired",
      is_final: true,
      is_test: false,
      expires_at: 1700000500,
      last_occurred_at: 1700000500,
    };

    // Reject paid_late_at < expires_at
    assert.throws(
      () =>
        reconcilePaymosInvoiceEvent(expired, {
          event_id: "evt_late_bad",
          event_type: "invoice.paid_late",
          version: 1,
          occurred_at: 1700000600,
          data: {
            invoice_id: "inv_late_1",
            status: "expired",
            is_final: true,
            is_test: false,
            paid_late_at: 1700000400,
          },
        }),
      /paid_late_at|expires_at/i,
    );

    // Valid invoice.paid_late sets write-once paid_late_at and preserves expired + is_final=true
    const late = reconcilePaymosInvoiceEvent(expired, {
      event_id: "evt_late_ok",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: 1700000600,
      data: {
        invoice_id: "inv_late_1",
        status: "expired",
        is_final: true,
        is_test: false,
        paid_late_at: 1700000600,
      },
    });
    assert.equal(late.applied, true);
    assert.equal(late.invoice.status, "expired");
    assert.equal(late.invoice.is_final, true);
    assert.equal(late.invoice.paid_late_at, 1700000600);

    // Second paid_late with different timestamp MUST NOT overwrite write-once paid_late_at
    const lateDup = reconcilePaymosInvoiceEvent(late.invoice, {
      event_id: "evt_late_dup",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: 1700000700,
      data: {
        invoice_id: "inv_late_1",
        status: "expired",
        is_final: true,
        is_test: false,
        paid_late_at: 1700000700,
      },
    });
    assert.equal(lateDup.invoice.paid_late_at, 1700000600);
  });

  it("infers expected status when data.status is omitted and previousState is present, and preserves atomic same-domain (amount, currency)", () => {
    const prev = {
      invoice_id: "inv_infer_1",
      status: "confirming",
      is_final: false,
      is_test: true,
      amount: "25.00",
      currency: "USD",
      last_occurred_at: 1700000000,
    };

    const res = reconcilePaymosInvoiceEvent(prev, {
      event_id: "evt_infer_paid",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000050,
      data: {
        invoice_id: "inv_infer_1",
        is_test: true,
        payment: {
          currency: "USDT",
          network: "TRC20",
          expected: "25.00",
          paid: "25.00",
        },
      },
    });
    assert.equal(res.applied, true);
    assert.equal(res.invoice.status, "paid");
    assert.equal(res.invoice.is_final, true);
    // Fiat order domain MUST remain USD (never cross-attributed from crypto USDT)
    assert.equal(res.invoice.amount, "25.00");
    assert.equal(res.invoice.currency, "USD");
    assert.equal(res.invoice.payment?.currency, "USDT");

    // Hostile cross-domain currency replacement attempt MUST fail closed
    assert.throws(
      () =>
        reconcilePaymosInvoiceEvent(prev, {
          event_id: "evt_spoof_currency",
          event_type: "invoice.paid",
          version: 1,
          occurred_at: 1700000060,
          data: {
            invoice_id: "inv_infer_1",
            is_test: true,
            amount: "25.00",
            currency: "USDT",
          },
        }),
      /Cannot replace invoice currency/i,
    );
  });
});

describe("Webhook Handler — live TCP Slowloris 408, 405-before-413, dual-secret, replay store, and grammY hooks", () => {
  it("writes HTTP 408 + Connection: close + RFC 9457 JSON BEFORE destroying slow TCP socket", async () => {
    const handler = createPaymosWebhookHandler({
      environment: "sandbox",
      webhookSecret: SECRET_A,
      bodyTimeoutMs: 120,
      nowSeconds: () => NOW,
    });

    const server = createServer((req, res) => {
      void handler.handleNodeRequest(req, res);
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();

    try {
      const rawResponse = await new Promise((resolve, reject) => {
        const sock = connect(port, "127.0.0.1");
        let received = "";
        sock.setTimeout(3_000);
        sock.on("connect", () => {
          // Send headers declaring 500 bytes, send only 5 bytes, then stall forever (Slowloris)
          sock.write(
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
        });
        sock.on("data", (chunk) => {
          received += chunk.toString("utf8");
        });
        sock.on("end", () => resolve(received));
        sock.on("close", () => resolve(received));
        sock.on("error", (err) => {
          if (received.includes("408")) resolve(received);
          else reject(err);
        });
      });

      assert.ok(rawResponse.startsWith("HTTP/1.1 408"), `Expected HTTP 408, got: ${rawResponse}`);
      assert.match(rawResponse, /connection:\s*close/i);
      assert.match(rawResponse, /application\/problem\+json/i);
      assert.match(rawResponse, /request_timeout/);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it("enforces 405 before 413 before body read, 403 is_test before storage, dual-secret rotation, two-stage replay, and bot hooks via Web Fetch", async () => {
    const store = new InMemoryWebhookReplayStore({ maxEntries: 100 });
    let stateLookups = 0;
    const invoices = new Map();
    const hookLog = [];

    const handler = createPaymosWebhookHandler({
      environment: "sandbox",
      webhookSecret: SECRET_A,
      previousWebhookSecret: SECRET_B,
      replayStore: store,
      nowSeconds: () => NOW,
      getInvoiceState: async (id) => {
        stateLookups += 1;
        return invoices.get(id);
      },
      saveInvoiceState: async (state) => {
        invoices.set(state.invoice_id, state);
      },
      onVerifiedEvent: async (ev) => {
        hookLog.push(`verified:${ev.event_type}`);
      },
      onInvoicePaid: async (_ev, inv) => {
        hookLog.push(`paid:${inv.invoice_id}`);
      },
      onPaymentChannelDeposit: async (ev) => {
        hookLog.push(`deposit:${ev.event_id}`);
      },
    });

    // 1. Strict 405 before 413 on GET with huge declared Content-Length
    const r405 = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "GET",
        headers: { "content-length": "999999999" },
      }),
    );
    assert.equal(r405.status, 405);

    // 2. Method override header & encoded %5fmethod rejected with 405
    const rOverride = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos?%5fmethod=DELETE", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      }),
    );
    assert.equal(rOverride.status, 405);

    // 3. Declared huge Content-Length rejected with 413 before body read
    const r413 = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": String(2 * 1024 * 1024),
        },
        body: "{}",
      }),
    );
    assert.equal(r413.status, 413);

    // 4. 403 is_test mismatch rejected BEFORE getInvoiceState or replayStore
    const liveEvent = makeSignedEvent({
      event_id: "evt_live_mismatch",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_live_1", status: "paid", is_final: true, is_test: false },
    });
    const r403 = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-webhook-signature": liveEvent.header,
        },
        body: liveEvent.rawBody,
      }),
    );
    assert.equal(r403.status, 403);
    assert.equal(stateLookups, 0, "403 is_test mismatch must happen before getInvoiceState");

    // 5. Non-invoice event with payment_url MUST be rejected (400)
    const badDepositUrl = makeSignedEvent({
      event_id: "evt_dep_bad_url",
      event_type: "payment_channel.deposit.confirmed",
      version: 1,
      occurred_at: NOW,
      data: {
        id: "pcd_1",
        status: "confirmed",
        is_test: true,
        payment_url: "https://pay.paymos.io/i/inv_1",
      },
    });
    const rBadDep = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-webhook-signature": badDepositUrl.header,
        },
        body: badDepositUrl.rawBody,
      }),
    );
    assert.equal(rBadDep.status, 400);

    // 6. Dual-secret rotation (signed with SECRET_B) succeeds & fires grammY hooks + replay 409
    const paidEv = makeSignedEvent(
      {
        event_id: "evt_paid_rot",
        event_type: "invoice.paid",
        version: 1,
        occurred_at: NOW,
        data: {
          invoice_id: "inv_rot_1",
          status: "paid",
          is_final: true,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_rot_1",
        },
      },
      SECRET_B,
    );
    const r200 = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-webhook-signature": paidEv.header,
        },
        body: paidEv.rawBody,
      }),
    );
    assert.equal(r200.status, 200);
    assert.deepEqual(hookLog, ["verified:invoice.paid", "paid:inv_rot_1"]);
    assert.equal(invoices.get("inv_rot_1").status, "paid");

    // Exact replay returns 409 Conflict
    const r409 = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-webhook-signature": paidEv.header,
        },
        body: paidEv.rawBody,
      }),
    );
    assert.equal(r409.status, 409);

    // 7. Payment channel deposit event fires onPaymentChannelDeposit hook
    const depEv = makeSignedEvent({
      event_id: "evt_dep_ok",
      event_type: "payment_channel.deposit.confirmed",
      version: 1,
      occurred_at: NOW,
      data: {
        id: "pcd_9",
        status: "confirmed",
        is_test: true,
        network: "TRC20",
        currency: "USDT",
        gross: "100.00",
      },
    });
    const rDep = await handler.handleWebRequest(
      new Request("https://bot.example/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-webhook-signature": depEv.header,
        },
        body: depEv.rawBody,
      }),
    );
    assert.equal(rDep.status, 200);
    assert.ok(hookLog.includes("deposit:evt_dep_ok"));
  });
});
