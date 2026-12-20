import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  createPaymosCheckoutKeyboard,
  formatPaymosInvoiceSummary,
  formatPaymosProblemMessage,
  PaymosHttpError,
  paymosPlugin,
} from "../dist/esm/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DIST_DIR = join(__dirname, "..", "dist");
const require = createRequire(import.meta.url);

describe("grammY v1 plugin surface (paymosPlugin, checkout keyboard, formatters, dual ESM/CJS)", () => {
  it("attaches ctx.paymos with all required methods and executes end-to-end against loopback API", async () => {
    const server = createServer((req, res) => {
      if (req.method === "POST" && req.url === "/v1/invoices") {
        res.writeHead(201, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            invoice_id: "inv_tg_42",
            project_id: "prj_tg",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_tg_42",
            payment_url: "https://pay.paymos.io/i/inv_tg_42",
            order: {
              external_id: "tg-order-42",
              amount: "19.99",
              currency: "USD",
            },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && req.url === "/v1/time") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ server_time: 1700000123 }));
        return;
      }
      res.writeHead(404).end();
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();

    try {
      const middleware = paymosPlugin({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        defaultProjectId: "prj_tg",
        baseUrl: `http://127.0.0.1:${port}`,
        allowLoopbackHttp: true,
        environment: "sandbox",
      });

      const fakeCtx = {};
      let nextCalled = false;
      await middleware(fakeCtx, async () => {
        nextCalled = true;
        const requiredMethods = [
          "createInvoice",
          "getInvoice",
          "confirmInvoicePayment",
          "cancelInvoice",
          "listInvoices",
          "createPaymentChannel",
          "getPaymentChannel",
          "listPaymentChannels",
          "listPaymentChannelDeposits",
          "getPaymentChannelDeposit",
          "createRefund",
          "getRefund",
          "listRefunds",
          "getBalances",
          "getTime",
          "createCheckoutKeyboard",
          "formatInvoiceSummary",
          "formatProblemMessage",
        ];
        for (const fn of requiredMethods) {
          assert.equal(typeof fakeCtx.paymos[fn], "function", `Missing ctx.paymos.${fn}`);
        }

        const time = await fakeCtx.paymos.getTime();
        assert.equal(time.server_time, 1700000123);

        const inv = await fakeCtx.paymos.createInvoice({
          amount: "19.99",
          currency: "USD",
          external_order_id: "tg-order-42",
        });
        const kb = fakeCtx.paymos.createCheckoutKeyboard(inv);
        assert.deepEqual(kb, {
          inline_keyboard: [
            [
              {
                text: "Pay 19.99 USD",
                url: "https://checkout.paymos.io/invoice/inv_tg_42",
              },
            ],
          ],
        });

        const summary = fakeCtx.paymos.formatInvoiceSummary(inv);
        assert.ok(summary.includes("[SANDBOX] Invoice inv_tg_42"));
        assert.ok(summary.includes("19.99 USD"));
      });
      assert.equal(nextCalled, true);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it("fail-closes createPaymosCheckoutKeyboard against malicious URLs, mismatched invoice_id, and oversized callback_data", () => {
    const valid = createPaymosCheckoutKeyboard(
      {
        invoice_id: "inv_kb_1",
        payment_url: "https://pay.paymos.io/i/inv_kb_1",
        amount: "12.00",
        currency: "USDT",
      },
      {
        preferShortUrl: true,
        extraRows: [[{ text: "Cancel Order", callback_data: "cancel:inv_kb_1" }]],
      },
    );
    assert.equal(valid.inline_keyboard.length, 2);
    assert.equal(valid.inline_keyboard[0][0].url, "https://pay.paymos.io/i/inv_kb_1");
    assert.equal(valid.inline_keyboard[1][0].callback_data, "cancel:inv_kb_1");

    for (const badUrl of [
      "javascript:alert(1)",
      "data:text/html,hi",
      "//evil.test/invoice/inv_kb_1",
      "/\\evil.test/invoice/inv_kb_1",
      "https://checkout.paymos.io/invoice/inv_other_id",
      "https://evil.test/invoice/inv_kb_1",
      "http://checkout.paymos.io/invoice/inv_kb_1",
    ]) {
      assert.throws(
        () =>
          createPaymosCheckoutKeyboard({
            invoice_id: "inv_kb_1",
            hosted_checkout_url: badUrl,
          }),
        `createPaymosCheckoutKeyboard must reject ${badUrl}`,
      );
    }

    // Telegram Bot API caps callback_data at 64 UTF-8 bytes
    assert.throws(
      () =>
        createPaymosCheckoutKeyboard(
          {
            invoice_id: "inv_kb_1",
            payment_url: "https://pay.paymos.io/i/inv_kb_1",
          },
          {
            extraRows: [[{ text: "Too Long", callback_data: "x".repeat(65) }]],
          },
        ),
      /64 UTF-8 bytes/,
    );
  });

  it("scrubs secrets in formatPaymosProblemMessage and formatPaymosInvoiceSummary", () => {
    const synSecret = ["sk", "live", "LeakGuard9876543210XyZ"].join("_");
    const err = PaymosHttpError.fromProblemInput({
      status: 400,
      code: "validation_failed",
      title: "Bad Request",
      detail: `Rejected request for ${synSecret}`,
      retryAfterSeconds: 30,
    });
    const msg = formatPaymosProblemMessage(err);
    assert.ok(!msg.includes(synSecret));
    assert.ok(msg.includes("HTTP 400"));
    assert.ok(msg.includes("30s"));

    const sum = formatPaymosInvoiceSummary({
      invoice_id: "inv_sum_1",
      status: "awaiting_payment",
      is_final: false,
      is_test: false,
      amount: "15.00",
      currency: "USDT",
      external_order_id: `ord-${synSecret}`,
    });
    assert.ok(!sum.includes(synSecret));
  });

  it("loads identically via CommonJS require() and emits ZERO runtime or type imports of grammy in dist/", () => {
    const cjs = require("../dist/cjs/index.cjs");
    assert.equal(typeof cjs.paymosPlugin, "function");
    assert.equal(typeof cjs.createPaymosCheckoutKeyboard, "function");
    assert.equal(typeof cjs.createPaymosWebhookHandler, "function");
    assert.equal(typeof cjs.PaymosClient, "function");
    assert.equal(typeof cjs.PaymosRedactor, "object");
    assert.equal(typeof cjs.PaymosRedactor.redactSecrets, "function");
    assert.equal(typeof cjs.PaymosRedactor.redactObject, "function");

    const walk = (dir) => {
      const files = [];
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, entry.name);
        if (entry.isDirectory()) files.push(...walk(full));
        else files.push(full);
      }
      return files;
    };

    const emittedFiles = walk(DIST_DIR);
    assert.ok(emittedFiles.length > 0);
    for (const file of emittedFiles) {
      const content = readFileSync(file, "utf8");
      assert.doesNotMatch(
        content,
        /(?:from\s+["'](?:@grammyjs\/|grammy["'])|require\(\s*["'](?:@grammyjs\/|grammy["']))/,
        `Emitted artifact must have zero grammy import/require: ${file}`,
      );
    }
  });
});
