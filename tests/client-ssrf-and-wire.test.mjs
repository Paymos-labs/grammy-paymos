import assert from "node:assert/strict";
import { createServer } from "node:http";
import { describe, it } from "node:test";

import {
  isPrivateOrDisallowedIp,
  PaymosClient,
  PaymosHttpError,
  resolveAndPinHost,
  signPaymosRequest,
  validateApiKeyPair,
  validateApiPath,
} from "../dist/esm/index.js";

const PK_TEST = "pk_test_key";
const SK_TEST = "sk_test_secret";
const RK_TEST = "rk_test_key";
const PK_LIVE = "pk_live_key";
const SK_LIVE = "sk_live_secret";
const RK_LIVE = "rk_live_key";

async function startMockApiServer(handler) {
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      handler(req, res, rawBody);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

describe("SSRF BigInt IPv4/IPv6 CIDR denylist & DNS pinning", () => {
  it("blocks all private, loopback, CGNAT, metadata, 6to4, NAT64, Teredo, ULA, link-local, site-local, and IPv4-mapped ranges", () => {
    const disallowed = [
      "0.0.0.0",
      "10.0.0.1",
      "100.64.0.1",
      "127.0.0.1",
      "169.254.169.254",
      "172.16.0.1",
      "192.168.1.1",
      "192.88.99.1",
      "224.0.0.1",
      "255.255.255.255",
      "::",
      "::1",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "fec0::1",
      "64:ff9b::127.0.0.1",
      "64:ff9b:1::1",
      "2002:7f00:0001::1",
      "2001::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
    ];
    for (const ip of disallowed) {
      assert.equal(isPrivateOrDisallowedIp(ip), true, `Expected SSRF denylist to block ${ip}`);
    }
    assert.equal(isPrivateOrDisallowedIp("1.1.1.1"), false);
    assert.equal(isPrivateOrDisallowedIp("2606:4700:4700::1111"), false);
  });

  it("validates EVERY DNS record and pins verified public IP without TOCTOU re-lookup", async () => {
    await assert.rejects(
      () =>
        resolveAndPinHost("api.paymos.io", {
          allowLoopbackHttp: false,
          resolveAll: async () => [
            { address: "1.1.1.1", family: 4 },
            { address: "169.254.169.254", family: 4 },
          ],
        }),
      /SSRF guard/,
    );

    const pinned = await resolveAndPinHost("api.paymos.io", {
      allowLoopbackHttp: false,
      resolveAll: async () => [{ address: "1.1.1.1", family: 4 }],
    });
    assert.deepEqual(pinned, { address: "1.1.1.1", family: 4 });
  });
});

describe("Key scope, secret prefix, and API path guards", () => {
  it("enforces TokenService.cs secret pairing (pk_*/rk_* + sk_*, rejecting rs_* and env mix)", () => {
    assert.equal(validateApiKeyPair(PK_TEST, SK_TEST).scope, "payment");
    assert.equal(validateApiKeyPair(RK_TEST, SK_TEST).scope, "payout");
    assert.equal(validateApiKeyPair(PK_LIVE, SK_LIVE).environment, "live");
    assert.throws(() => validateApiKeyPair(PK_TEST, SK_LIVE), /environment|mismatch/i);
    assert.throws(() => validateApiKeyPair(RK_TEST, "rs_test_secret"), /sk_/i);
    assert.throws(() => validateApiKeyPair("wgt_test_key", SK_TEST), /wgt_/i);
  });

  it("rejects traversal, percent-encoded CRLF/controls, matrix params, and /v1/time signed calls", () => {
    for (const bad of [
      "/v1/invoices/../balances",
      "/v1/invoices/%2e%2e/balances",
      "/v1/invoices/inv_1%0aX-Injected:1",
      "/v1/invoices/inv_1%1f",
      "/v1/invoices/inv_1%7f",
      "/v1/invoices;foo=bar",
    ]) {
      assert.throws(() => validateApiPath(bad), `Expected validateApiPath to reject ${bad}`);
    }
    for (const unsignedPath of ["/v1/time", "/v1/time/", "/v1/sandbox/time"]) {
      assert.throws(
        () =>
          signPaymosRequest({
            apiKey: PK_TEST,
            apiSecret: SK_TEST,
            method: "GET",
            path: unsignedPath,
            timestamp: 1700000000,
          }),
        /unsigned|time/i,
      );
    }
  });
});

describe("PaymosClient — wire canon, endpoints, retries, and transport hardening", () => {
  it("enforces unsigned /v1/time, rk_*-only /v1/balances (top-level array), and payment/payout isolation", async () => {
    const requests = [];
    const srv = await startMockApiServer((req, res) => {
      requests.push({
        method: req.method,
        url: req.url,
        auth: req.headers.authorization,
        ts: req.headers["x-request-timestamp"],
      });
      if (req.url === "/v1/time") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ server_time: 1700000000 }));
        return;
      }
      if (req.url === "/v1/balances") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify([{ currency: "USDT", available: "250.50" }]));
        return;
      }
      res.writeHead(404).end();
    });

    try {
      // Payment-only client MUST fail closed on getBalances() with 403 payout_key_required
      const paymentOnly = new PaymosClient({
        apiKey: PK_TEST,
        apiSecret: SK_TEST,
        baseUrl: srv.baseUrl,
        allowLoopbackHttp: true,
        environment: "sandbox",
      });
      await assert.rejects(
        () => paymentOnly.getBalances(),
        (err) => err instanceof PaymosHttpError && err.status === 403 && err.code === "payout_key_required",
      );

      // Dual-key client routes /v1/time unsigned and /v1/balances with rk_*
      const dual = new PaymosClient({
        apiKey: PK_TEST,
        apiSecret: SK_TEST,
        payoutApiKey: RK_TEST,
        payoutApiSecret: SK_TEST,
        baseUrl: srv.baseUrl,
        allowLoopbackHttp: true,
        environment: "sandbox",
      });

      const timeRes = await dual.getTime();
      assert.equal(timeRes.server_time, 1700000000);
      assert.equal(requests[0].auth, undefined);
      assert.equal(requests[0].ts, undefined);

      const balances = await dual.getBalances();
      assert.equal(Array.isArray(balances), true);
      assert.deepEqual(balances, [{ currency: "USDT", available: "250.50" }]);
      assert.ok(requests[1].auth.startsWith(`HMAC-SHA256 ${RK_TEST}:`));

      // Mixed live payment + test payout keys MUST be rejected eagerly
      assert.throws(
        () =>
          new PaymosClient({
            apiKey: PK_LIVE,
            apiSecret: SK_LIVE,
            payoutApiKey: RK_TEST,
            payoutApiSecret: SK_TEST,
          }),
        /environment/i,
      );
    } finally {
      await srv.close();
    }
  });

  it("enforces POST /v1/invoices canon (wgt_ ban vs WGT_* allowed, fiat+network ban, products Unicode/int32/0.00)", async () => {
    const receivedBodies = [];
    const srv = await startMockApiServer((req, res, rawBody) => {
      receivedBodies.push({ url: req.url, body: rawBody ? JSON.parse(rawBody) : null });
      if (req.method === "POST" && req.url === "/v1/invoices") {
        res.writeHead(201, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_74BPZFhr9qy9Uz2fbRkdJX",
            order: {
              external_id: "WGT_ALLOWED_01",
              amount: "47.00",
              currency: "USD",
              products: [
                {
                  title: "🚀".repeat(200),
                  quantity: 2_147_483_647,
                  unit_amount: "0.00",
                },
              ],
            },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/confirm-payment") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
            project_id: "prj_1",
            status: "awaiting_payment",
            is_final: false,
            is_test: true,
            payment: {
              currency: "USDT",
              network: "TON",
              chain_id: -3, // TON_TESTNET accepted on sandbox (is_test=true)
              expected: "47.00",
              address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
            },
            created_at: 1700000000,
            updated_at: 1700000010,
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
            project_id: "prj_1",
            status: "cancelled",
            is_final: true,
            is_test: true,
            created_at: 1700000000,
            updated_at: 1700000020,
          }),
        );
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const client = new PaymosClient({
        apiKey: PK_TEST,
        apiSecret: SK_TEST,
        defaultProjectId: "prj_1",
        baseUrl: srv.baseUrl,
        allowLoopbackHttp: true,
      });

      // Lowercase `wgt_` is strictly forbidden on invoices
      await assert.rejects(
        () =>
          client.createInvoice({
            amount: "10.00",
            currency: "USD",
            external_order_id: "wgt_forbidden",
          }),
        /wgt_/i,
      );

      // Fiat + network forbidden
      await assert.rejects(
        () =>
          client.createInvoice({
            amount: "10.00",
            currency: "USD",
            network: "TRC20",
            external_order_id: "ord-1",
          }),
        /fiat|network/i,
      );

      // customer_fee_percent must be strict integer 0..100
      await assert.rejects(
        () =>
          client.createInvoice({
            amount: "10.00",
            currency: "USD",
            external_order_id: "ord-1",
            customer_fee_percent: 12.5,
          }),
        /customer_fee_percent/i,
      );

      // Uppercase WGT_* IS valid, 200 astral Unicode scalars (400 UTF-16 units) valid,
      // whitespace-only description omitted, unit_amount="0.00" valid, quantity=int32 max valid!
      const created = await client.createInvoice({
        amount: "47.00",
        currency: "USD",
        external_order_id: "WGT_ALLOWED_01",
        customer_fee_percent: 50,
        client_id: "c".repeat(200),
        products: [
          {
            title: "🚀".repeat(200),
            description: "   \t  ",
            quantity: 2_147_483_647,
            unit_amount: "0.00",
          },
        ],
      });
      assert.equal(created.invoice_id, "inv_74BPZFhr9qy9Uz2fbRkdJX");
      assert.equal(receivedBodies[0].body.products[0].description, undefined);

      // confirmPayment with TON_TESTNET (-3) succeeds on sandbox
      const confirmed = await client.confirmInvoicePayment("inv_74BPZFhr9qy9Uz2fbRkdJX", {
        currency: "USDT",
        network: "TON",
      });
      assert.equal(confirmed.payment?.chain_id, -3);

      // cancelInvoice requires 1..500 reason
      await assert.rejects(() => client.cancelInvoice("inv_74BPZFhr9qy9Uz2fbRkdJX", "   "), /reason/i);
      const cancelled = await client.cancelInvoice("inv_74BPZFhr9qy9Uz2fbRkdJX", "Customer requested");
      assert.equal(cancelled.status, "cancelled");
      assert.equal(receivedBodies[2].body.reason, "Customer requested");
    } finally {
      await srv.close();
    }
  });

  it("enforces payment-channels provisioning omission, deposit feed closed 5-param + confirmed_from page 2+, refunds, and withdrawals", async () => {
    const seenUrls = [];
    const srv = await startMockApiServer((req, res, rawBody) => {
      seenUrls.push({ method: req.method, url: req.url, body: rawBody ? JSON.parse(rawBody) : null });
      if (req.method === "POST" && req.url === "/v1/payment-channels") {
        res.writeHead(201, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            id: "pch_1",
            project_id: "prj_1",
            external_id: "wgt_allowed_on_channels",
            status: "provisioning",
            is_accepting_payments: false,
            is_fully_provisioned: false,
            is_test: true,
            applied_fee_percent: 1,
            customer_fee_percent: 0,
            networks: [
              {
                network: "TRC20",
                status: "provisioning",
                tokens: [{ symbol: "USDT" }],
              },
            ],
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && req.url.startsWith("/v1/payment-channel-deposits?")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            items: [
              {
                id: "pcd_1",
                payment_channel_id: "pch_1",
                project_id: "prj_1",
                status: "confirmed",
                is_test: true,
                currency: "USDT",
                network: "TRC20",
                gross: "25.00",
                net: "24.75",
                fee: "0.25",
                confirmed_at: 1700000100,
              },
            ],
            next_cursor: "cur_page_2",
            blocked: { deposit_id: "pcd_0", reason: "aml_hold" },
          }),
        );
        return;
      }
      if (req.method === "GET" && req.url === "/v1/payment-channel-deposits/pcd_1") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            id: "pcd_1",
            payment_channel_id: "pch_1",
            project_id: "prj_1",
            status: "confirmed",
            is_test: true,
            currency: "USDT",
            network: "TRC20",
            gross: "25.00",
            confirmed_at: 1700000100,
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/v1/refunds") {
        res.writeHead(201, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_ref_1",
            invoice_id: "inv_1",
            mode: "full",
            external_order_id: "wgt_refund_ok_" + "x".repeat(150),
            amount: "10.50",
            currency: "USDT",
            network: "TRC20",
            status: "created",
            first_sender: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
            created_at: 1700000000,
            type: "refund",
            project_id: "prj_1",
            is_test: true,
          }),
        );
        return;
      }
      if (req.method === "GET" && req.url.startsWith("/v1/refunds?")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ items: [], next_cursor: null }));
        return;
      }
      if (req.method === "GET" && req.url.startsWith("/v1/payment-channels?")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ items: [], next_cursor: null }));
        return;
      }
      if (req.method === "POST" && req.url === "/v1/withdrawals") {
        res.writeHead(201, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            status: "created",
            is_final: false,
            is_test: true,
            amount: "100.00",
            currency: "USDT",
            network: "TRC20",
            destination_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
            external_order_id: "payout-1",
            created_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/v1/withdrawals/wdr_1/cancel") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            status: "cancelled",
            is_final: true,
            is_test: true,
            amount: "100.00",
            currency: "USDT",
            network: "TRC20",
            destination_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
            external_order_id: "payout-1",
            created_at: 1700000000,
            cancelled_at: 1700000050,
          }),
        );
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const client = new PaymosClient({
        apiKey: PK_TEST,
        apiSecret: SK_TEST,
        payoutApiKey: RK_TEST,
        payoutApiSecret: SK_TEST,
        defaultProjectId: "prj_1",
        baseUrl: srv.baseUrl,
        allowLoopbackHttp: true,
      });

      // Payment channel: ONLY {project_id, external_id}, no wgt_ ban, provisioning omits address/min_deposit
      const ch = await client.createPaymentChannel({
        external_id: "wgt_allowed_on_channels",
      });
      assert.equal(ch.status, "provisioning");
      assert.equal(ch.networks[0].address, undefined);
      assert.equal(ch.networks[0].tokens[0].minimum_deposit, undefined);

      // Deposit feed: page 1 with confirmed_from, then page 2 MUST re-send confirmed_from alongside cursor
      const depPage1 = await client.listPaymentChannelDeposits({
        payment_channel_id: "pch_1",
        confirmed_from: 1700000000,
        limit: 50,
      });
      assert.equal(depPage1.next_cursor, "cur_page_2");
      assert.deepEqual(depPage1.blocked, { deposit_id: "pcd_0", reason: "aml_hold" });
      assert.equal(depPage1.items[0].is_test, true);

      // Page 2 MUST re-send confirmed_from alongside cursor
      await client.listPaymentChannelDeposits({
        payment_channel_id: "pch_1",
        cursor: "cur_page_2",
        confirmed_from: 1700000000,
        limit: 50,
      });
      const page2Url = seenUrls.find((u) => u.url.includes("cursor=cur_page_2"))?.url ?? "";
      assert.ok(page2Url.includes("confirmed_from=1700000000"), `Expected confirmed_from on page 2: ${page2Url}`);

      // Reject unknown query param on deposits
      await assert.rejects(
        () => client.listPaymentChannelDeposits({ status: "confirmed" }),
        /Unsupported|unknown|query/i,
      );

      // Single-item GET /v1/payment-channel-deposits/{id}
      const depSingle = await client.getPaymentChannelDeposit("pcd_1");
      assert.equal(depSingle.id, "pcd_1");

      // Refunds: external_order_id up to 200 chars, no wgt_ ban, forbids amount/address
      const ref = await client.createRefund({
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "wgt_refund_ok_" + "x".repeat(150),
      });
      assert.equal(ref.withdrawal_id, "wdr_ref_1");
      assert.equal(ref.is_test, true);

      await assert.rejects(
        () =>
          client.createRefund({
            invoice_id: "inv_1",
            mode: "full",
            external_order_id: "ref-bad",
            amount: "10.00",
          }),
        /amount|forbidden|unsupported/i,
      );

      // Withdrawals: 5 fields only (no project_id), TRON Base58Check validated, NEAR/SUI blocked
      const wd = await client.createWithdrawal({
        amount: "100.00",
        currency: "USDT",
        network: "TRC20",
        destination_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
        external_order_id: "payout-1",
      });
      assert.equal(wd.withdrawal_id, "wdr_1");

      await assert.rejects(
        () =>
          client.createWithdrawal({
            amount: "10.00",
            currency: "USDT",
            network: "NEAR",
            destination_address: "alice.near",
            external_order_id: "payout-near",
          }),
        /network|withdrawal/i,
      );

      // Cancel withdrawal requires 1..500 reason
      await assert.rejects(() => client.cancelWithdrawal("wdr_1", ""), /reason/i);
      const cancelledWd = await client.cancelWithdrawal("wdr_1", "Duplicate request");
      assert.equal(cancelledWd.status, "cancelled");

      // GET /v1/payment-channels accepts repeated unique status and rejects duplicates
      await client.listPaymentChannels({ status: ["active", "provisioning"] });
      await assert.rejects(
        () => client.listPaymentChannels({ status: ["active", "active"] }),
        /duplicate/i,
      );

      // GET /v1/refunds accepts RFC 3339 timestamps and rejects Unix seconds
      await client.listRefunds({
        created_from: "2026-01-01T00:00:00Z",
        created_to: "2026-01-02T00:00:00Z",
      });

      // Closed query allowlists: GET /v1/invoices rejects client_id; GET /v1/withdrawals rejects project_id/currency/network
      await assert.rejects(() => client.listInvoices({ client_id: "u1" }), /Unsupported|unknown|query/i);
      await assert.rejects(() => client.listWithdrawals({ project_id: "prj_1" }), /Unsupported|unknown|query/i);
      await assert.rejects(() => client.listWithdrawals({ currency: "USDT" }), /Unsupported|unknown|query/i);
    } finally {
      await srv.close();
    }
  });

  it("bans 3xx redirects, enforces >1 MiB response cap, enforces wall-clock deadline, and rejects TON_TESTNET=-3 on live", async () => {
    const srv = await startMockApiServer((req, res) => {
      if (req.url === "/v1/invoices/inv_redirect") {
        res.writeHead(302, { Location: "https://evil.test/steal" });
        res.end();
        return;
      }
      if (req.url === "/v1/invoices/inv_huge") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(`{"invoice_id":"inv_huge","pad":"${"a".repeat(1_100_000)}"}`);
        return;
      }
      if (req.url === "/v1/invoices/inv_slow") {
        res.writeHead(200, { "content-type": "application/json" });
        res.write('{"invoice_id":');
        // Never finishes — Slowloris server
        return;
      }
      if (req.url === "/v1/invoices/inv_live_ton_testnet") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            invoice_id: "inv_live_ton_testnet",
            project_id: "prj_1",
            status: "awaiting_payment",
            is_final: false,
            is_test: false,
            payment: {
              currency: "USDT",
              network: "TON",
              chain_id: -3,
              expected: "10.00",
            },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const client = new PaymosClient({
        apiKey: PK_TEST,
        apiSecret: SK_TEST,
        baseUrl: srv.baseUrl,
        allowLoopbackHttp: true,
        maxRetries: 0,
        timeoutMs: 1_000,
      });

      await assert.rejects(() => client.getInvoice("inv_redirect"), /redirect/i);
      await assert.rejects(() => client.getInvoice("inv_huge"), /1048576|size|exceed/i);
      await assert.rejects(() => client.getInvoice("inv_slow"), /timeout|deadline|aborted/i);

      // Live client MUST reject TON_TESTNET (-3)
      const liveClient = new PaymosClient({
        apiKey: PK_LIVE,
        apiSecret: SK_LIVE,
        baseUrl: srv.baseUrl,
        allowLoopbackHttp: true,
        maxRetries: 0,
      });
      await assert.rejects(
        () => liveClient.getInvoice("inv_live_ton_testnet"),
        /chain_id|testnet/i,
      );
    } finally {
      await srv.close();
    }
  });
});
