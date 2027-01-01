# Changelog

All notable changes to `grammy-paymos` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- `paymosPlugin` grammY v1 middleware and `PaymosFlavor` context flavor (`ctx.paymos`) with zero hard runtime imports of `grammy`.
- `PaymosClient` supporting Payment (`pk_*`) and optional Payout (`rk_*`) HMAC-SHA256 credentials, DNS-pinned SSRF-hardened `node:https` transport, 3xx redirect ban, wall-clock Slowloris deadlines, bounded `<= 1 MiB` response reading, and contract-compliant retries.
- `createPaymosCheckoutKeyboard` producing pure Telegram `InlineKeyboardMarkup` with fail-closed Hosted Checkout URL allowlist validation bound to `invoice.invoice_id`.
- `formatPaymosInvoiceSummary` and `formatPaymosProblemMessage` Telegram-safe plain-text formatters with automatic secret & control-character scrubbing.
- `createPaymosWebhookHandler` for Node `http.IncomingMessage`/`ServerResponse` and Web Fetch `Request`/`Response` runtimes with grammY bot notification hooks (`onVerifiedEvent`, `onInvoicePaid`, `onInvoicePaidOver`, `onInvoicePaidLate`, `onPaymentChannelDeposit`, `onWithdrawalEvent`), dual-secret constant-time HMAC-SHA256, two-stage replay protection, monotonic 9-state invoice reconciliation, and live TCP Slowloris `408` flush-before-destroy.
- `PaymosRedactor` strictly `O(N)` secret scrubber with stack-based nested SGR collapsing, VT500/ST bridge re-fusion, forward `Authorization:`/`Proxy-Authorization:` tracking, quoted/short-token continuation handling, and recursive `Map`/`Set`/`Error`/`URL`/object-key scrubbing.
- Full Paymos Merchant API v1 domain catalog and validators (`4` stablecoins + gold-backed `XAUT`, `13` deposit vs `11` withdrawal/channel networks, `45` ISO 4217 fiats, signed non-EVM & `TON_TESTNET = -3` chain IDs, pure-JS TRON Base58Check / TON CRC16-CCITT / SOL Base58 / EVM address validation).
