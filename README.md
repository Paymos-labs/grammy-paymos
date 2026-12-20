# grammy-paymos

Zero-runtime-dependency TypeScript [grammY](https://grammy.dev/) v1 plugin (`paymosPlugin`, `PaymosFlavor`) for [Paymos](https://paymos.io) custodial crypto payment processing: typed `ctx.paymos` Merchant API v1 client, fail-closed Telegram `InlineKeyboardMarkup` checkout buttons, dual-secret constant-time webhook middleware with two-stage replay protection and monotonic 9-state invoice reconciliation, DNS-pinned SSRF-hardened HTTP transport, and strictly `O(N)` secret redaction.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-blue.svg)](./tsconfig.json)
[![grammY](https://img.shields.io/badge/grammY-%5E1.20.0-009dca.svg)](https://grammy.dev/)

---

## Features

- **Zero runtime dependencies (`dependencies: {}`)**: Uses only Node.js built-ins (`node:crypto`, `node:dns/promises`, `node:http`, `node:https`). `grammy` (`^1.20.0`) is an optional peer dependency with pure structural TypeScript compatibility under `--strict --exactOptionalPropertyTypes --skipLibCheck false`.
- **Dual ESM & CJS build**: Works out of the box with both `import` and `require` on Node.js `>= 20`.
- **grammY Context Flavor (`PaymosFlavor`)**: Attaches `ctx.paymos` to every update with full Paymos Merchant API v1 coverage (invoices, payment channels & deposit feeds, refunds, withdrawals, balances, and unsigned `/v1/time`).
- **Fail-Closed Telegram Checkout Keyboards (`createPaymosCheckoutKeyboard`)**: Builds Telegram Bot API `InlineKeyboardMarkup` strictly validated against the Paymos Hosted Checkout allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`) bound to `invoice_id` — rejecting `javascript:`, `data:`, `http:`, protocol-relative (`//`), backslash tricks (`/\`), query/fragment/userinfo injection, and mismatched invoice IDs.
- **Hardened Webhook Middleware (`createPaymosWebhookHandler`)**: Works with both Node.js `http.IncomingMessage`/`ServerResponse` and Web Fetch `Request`/`Response` (Cloudflare Workers, Deno, Bun, grammY webhook adapters). Enforces branchless dual-secret constant-time `X-Webhook-Signature` HMAC-SHA256 verification, strict `405` before `413` before body read, Slowloris `408` with `Connection: close`, two-stage `begin`/`complete`/`release` replay deduplication, `is_test` partition isolation, monotonic 9-state invoice reconciliation (including reorg rewinds and `invoice.paid_late`), and ergonomic grammY notification hooks (`onInvoicePaid`, `onInvoicePaidOver`, `onInvoicePaidLate`, `onPaymentChannelDeposit`, `onWithdrawalEvent`).
- **DNS-Pinned SSRF-Hardened Transport**: Direct `node:https` transport with `agent: false`, DNS resolution validated against a 32-bit/128-bit BigInt IPv4/IPv6 CIDR denylist before pinning the verified IP into the socket, strict `https://api.paymos.io` host lock, 3xx redirect ban, wall-clock Slowloris deadline, and `<= 1 MiB` response cap.
- **Strictly `O(N)` Secret Redactor (`PaymosRedactor`)**: Scrubs API keys, signing secrets, webhook secrets, bearer/HMAC `Authorization` headers, URL userinfo, ANSI/CSI obfuscation, and nested `Map`/`Set`/`Error`/`URL` structures before logging or displaying messages in Telegram.

---

## Paymos Product & Protocol Fidelity

- **Custodial model**: Unified double-entry merchant balances per asset kept separately in the Paymos ledger — no forced conversion, no cards, no fiat/bank off-ramps, no reserves or rolling reserves.
- **5 Supported Crypto Assets (strict separation)**:
  - **4 stablecoins**: `USDT`, `USDC`, `USD1`, `DAI` (2 invoice decimal places).
  - **1 gold-backed asset**: `XAUT` (6 invoice decimal places).
- **45 ISO 4217 Fiat Pricing Currencies**: `JPY`, `KRW`, `VND`, `CLP` (`0` decimals); `BHD`, `KWD` (`3` decimals); 39 additional fiats (`2` decimals).
- **13 Mainnet Deposit Networks vs 11 Withdrawal / Payment Channel Networks**: `TRC20` (`728126428`), `ERC20` (`1`), `BEP20` (`56`), `POLYGON` (`137`), `ARBITRUM` (`42161`), `OPTIMISM` (`10`), `BASE` (`8453`), `TON` (`-239`), `AVAX` (`43114`), `SOL` (`-2`), `PLASMA` (`9745`), plus deposit-only `NEAR` (`-15`) and `SUI` (`-21`). Testnet `TON_TESTNET` (`-3`) is accepted only on sandbox payloads (`is_test: true`).
- **Pricing**: Standard **1.0%** incoming processing fee (floored/rounded down; configurable `0`–`100` integer payer fee pass-through; reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Onboarding**: Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.
- **Single Shared API Host**: Both Production and Sandbox run on `https://api.paymos.io` (selected strictly by key prefix: `pk_live_*`/`rk_live_*` vs `pk_test_*`/`rk_test_*`).

---

## Installation

```bash
npm install grammy-paymos grammy
```

Requires Node.js `>= 20.0.0`. `grammy` (`^1.20.0`) is an optional peer dependency.

---

## Quick Start: Telegram Bot (`paymosPlugin`)

```ts
import { Bot, Context } from "grammy";
import {
  paymosPlugin,
  createPaymosCheckoutKeyboard,
  type PaymosFlavor,
} from "grammy-paymos";

type MyContext = PaymosFlavor<Context>;
// Also works as: type MyContext = Context & PaymosFlavor;

const bot = new Bot<MyContext>(process.env.TELEGRAM_BOT_TOKEN!);

bot.use(
  paymosPlugin({
    apiKey: process.env.PAYMOS_PAYMENT_KEY!, // pk_live_* or pk_test_*
    apiSecret: process.env.PAYMOS_PAYMENT_SECRET!, // sk_live_* or sk_test_*
    // Optional: Payout key pair (rk_* + sk_*) for GET /v1/balances and withdrawals
    payoutApiKey: process.env.PAYMOS_PAYOUT_KEY,
    payoutApiSecret: process.env.PAYMOS_PAYOUT_SECRET,
    defaultProjectId: process.env.PAYMOS_PROJECT_ID,
    environment: "live", // or "sandbox"
  }),
);

bot.command("buy", async (ctx) => {
  try {
    const invoice = await ctx.paymos.createInvoice({
      amount: "29.00",
      currency: "USD",
      external_order_id: `tg-${ctx.from?.id ?? "guest"}-${Date.now()}`,
      client_id: ctx.from ? String(ctx.from.id) : undefined,
      products: [
        {
          title: "Pro Subscription (30 days)",
          unit_amount: "29.00",
          quantity: 1,
        },
      ],
    });

    await ctx.reply(ctx.paymos.formatInvoiceSummary(invoice), {
      reply_markup: createPaymosCheckoutKeyboard(invoice, {
        buttonText: "Pay 29.00 USD",
      }),
    });
  } catch (error) {
    await ctx.reply(ctx.paymos.formatProblemMessage(error));
  }
});

bot.command("balances", async (ctx) => {
  const balances = await ctx.paymos.getBalances(); // Signed with Payout (rk_*) key
  const lines = balances.map((b) => `${b.currency}: ${b.available}`);
  await ctx.reply(lines.length > 0 ? lines.join("\n") : "No balances yet.");
});

bot.start();
```

---

## Receiving Webhooks & Notifying Telegram Users

Use `createPaymosWebhookHandler` to verify Paymos `X-Webhook-Signature` requests, prevent replays, reconcile invoice state monotonically, and push real-time notifications back through your grammY `bot.api`:

### Node.js `http` Server

```ts
import { createServer } from "node:http";
import { Bot } from "grammy";
import {
  createPaymosWebhookHandler,
  InMemoryWebhookReplayStore,
  formatPaymosInvoiceSummary,
} from "grammy-paymos";

const bot = new Bot(process.env.TELEGRAM_BOT_TOKEN!);

const paymosWebhook = createPaymosWebhookHandler({
  environment: "live",
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET!,
  // Optional rotation window: also accept the previous webhook secret
  previousWebhookSecret: process.env.PAYMOS_WEBHOOK_SECRET_PREV,
  replayStore: new InMemoryWebhookReplayStore(),
  bodyTimeoutMs: 10_000,
  // Persist monotonic invoice state in your database
  getInvoiceState: async (invoiceId) => db.getInvoice(invoiceId),
  saveInvoiceState: async (state) => db.saveInvoice(state),
  onInvoicePaid: async (_event, invoice) => {
    const chatId = await db.findTelegramChatId(invoice.external_order_id);
    if (chatId) {
      await bot.api.sendMessage(
        chatId,
        `Payment confirmed!\n\n${formatPaymosInvoiceSummary(invoice)}`,
      );
    }
  },
  onInvoicePaidLate: async (_event, invoice) => {
    // Reconciler preserves terminal `expired` / `underpaid` status and records write-once `paid_late_at`
    await opsAlerts.notifyLatePayment(invoice.invoice_id, invoice.paid_late_at);
  },
  onPaymentChannelDeposit: async (event) => {
    await db.recordChannelDeposit(event.event_id, event.data);
  },
});

createServer((req, res) => {
  if (req.url === "/webhooks/paymos") {
    void paymosWebhook.handleNodeRequest(req, res);
    return;
  }
  res.writeHead(404).end();
}).listen(3000);
```

### Web Fetch (`Request` / `Response`) — Cloudflare Workers / Bun / Deno / Hono

```ts
export default {
  async fetch(request: Request): Promise<Response> {
    return paymosWebhook.handleWebRequest(request);
  },
};
```

---

## `ctx.paymos` Surface

| Method | Paymos API Endpoint | Key Scope |
| --- | --- | --- |
| `ctx.paymos.createInvoice(input)` | `POST /v1/invoices` | Payment (`pk_*`) |
| `ctx.paymos.getInvoice(invoiceId)` | `GET /v1/invoices/{id}` | Payment (`pk_*`) |
| `ctx.paymos.confirmInvoicePayment(id, { currency, network })` | `POST /v1/invoices/{id}/confirm-payment` | Payment (`pk_*`) |
| `ctx.paymos.cancelInvoice(id, reason)` | `POST /v1/invoices/{id}/cancel` | Payment (`pk_*`) |
| `ctx.paymos.listInvoices(query?)` | `GET /v1/invoices` | Payment (`pk_*`) |
| `ctx.paymos.createPaymentChannel(input)` | `POST /v1/payment-channels` | Payment (`pk_*`) |
| `ctx.paymos.getPaymentChannel(channelId)` | `GET /v1/payment-channels/{id}` | Payment (`pk_*`) |
| `ctx.paymos.listPaymentChannels(query?)` | `GET /v1/payment-channels` | Payment (`pk_*`) |
| `ctx.paymos.listPaymentChannelDeposits(query?)` | `GET /v1/payment-channel-deposits` | Payment (`pk_*`) |
| `ctx.paymos.getPaymentChannelDeposit(depositId)` | `GET /v1/payment-channel-deposits/{id}` | Payment (`pk_*`) |
| `ctx.paymos.createRefund(input)` | `POST /v1/refunds` | Payment (`pk_*`) |
| `ctx.paymos.getRefund(refundId)` | `GET /v1/refunds/{id}` | Payment (`pk_*`) |
| `ctx.paymos.listRefunds(query?)` | `GET /v1/refunds` | Payment (`pk_*`) |
| `ctx.paymos.getBalances()` | `GET /v1/balances` | Payout (`rk_*`) only |
| `ctx.paymos.createWithdrawal(input)` | `POST /v1/withdrawals` | Payout (`rk_*`) only |
| `ctx.paymos.getWithdrawal(withdrawalId)` | `GET /v1/withdrawals/{id}` | Payout (`rk_*`) only |
| `ctx.paymos.listWithdrawals(query?)` | `GET /v1/withdrawals` | Payout (`rk_*`) only |
| `ctx.paymos.cancelWithdrawal(id, reason)` | `POST /v1/withdrawals/{id}/cancel` | Payout (`rk_*`) only |
| `ctx.paymos.getTime()` | `GET /v1/time` | Unsigned public |
| `ctx.paymos.createCheckoutKeyboard(invoice, opts?)` | Local helper | Fail-closed Telegram `InlineKeyboardMarkup` |
| `ctx.paymos.formatInvoiceSummary(invoice, opts?)` | Local helper | Scrubbed Telegram summary (`<= 4096` chars) |
| `ctx.paymos.formatProblemMessage(error, opts?)` | Local helper | Scrubbed RFC 9457 error text |

---

## Security & Architecture Guarantees

1. **Key Scope & Environment Isolation**: Payment keys (`pk_live_*`/`pk_test_*`) and Payout keys (`rk_live_*`/`rk_test_*`) both pair with `sk_live_*`/`sk_test_*` signing secrets of the matching environment. Calling `getBalances()` or withdrawal endpoints with only a Payment key fails closed (`403 payout_key_required`), and live/sandbox credentials can never be mixed.
2. **Checkout URL Allowlist**: `createPaymosCheckoutKeyboard` and `validatePaymosCheckoutUrl` accept only `https://checkout.paymos.io/invoice/{invoice_id}` and `https://pay.paymos.io/i/{invoice_id}`, strictly bound to the invoice's own `invoice_id`.
3. **DNS-Pinned SSRF Protection**: Outbound API requests resolve DNS via `node:dns/promises`, verify every returned IPv4/IPv6 address against private/loopback/link-local/CGNAT/ULA/NAT64/6to4/Teredo/IPv4-mapped CIDRs, and pin the verified IP directly into the TLS socket (`servername` preserved for SNI) with 3xx redirects banned.
4. **Webhook Integrity**: Strict HTTP `405` before `413` before reading the request body, Slowloris `408` with `Connection: close`, opaque `401` on invalid `X-Webhook-Signature` (dual-secret constant-time comparison), `403` on `is_test` mismatch before touching storage, two-stage `begin`/`complete`/`release` replay store (`409` duplicate / `503` saturation), and monotonic 9-state invoice reconciliation with reorg rewind (`confirming`/`underpaid_waiting` → `awaiting_payment`) and write-once `invoice.paid_late`.
5. **RFC 9457 Problem Details**: All structured HTTP errors follow `application/problem+json` with static safe `detail` messages and zero raw exception or credential leakage.

See [SECURITY.md](./SECURITY.md) for responsible vulnerability disclosure (`security@paymos.io`).

---

## Documentation & Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Server SDKs & Request Signing](https://paymos.io/docs/server-sdks)
- [Webhooks](https://paymos.io/docs/webhooks) & [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Paymos Pricing](https://paymos.io/pricing)

---

## License

MIT © 2026 Paymos Labs. Contact: `support@paymos.io` · Security: `security@paymos.io`.
