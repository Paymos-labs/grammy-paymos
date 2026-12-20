/**
 * Canonical Paymos Merchant API v1 domain catalog for `grammy-paymos`:
 * - Single shared API host (`https://api.paymos.io`) for Production & Sandbox
 * - 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2dp) strictly separated from gold-backed `XAUT` (6dp)
 * - 13 mainnet deposit networks vs 11 withdrawal & Payment Channel networks (`NEAR`/`SUI` deposit-only)
 * - Positive EVM & Tron (`728126428`), signed negative mainnet non-EVM `chain_id`s
 *   (`-239` TON, `-2` SOL, `-15` NEAR, `-21` SUI), and testnet-only `TON_TESTNET = -3`
 *   (strictly rejected when `isTest !== true`)
 * - 45 ISO 4217 fiat currencies with exact minor-unit decimals (`0`, `2`, `3`)
 * - 9 canonical lowercase wire invoice statuses with strict `awaiting_client`-only cancellation,
 *   reorg rewind support (`confirming`/`underpaid_waiting -> awaiting_payment`), and terminal immutability
 * - 7 canonical withdrawal statuses, 3 payment channel statuses, 2 refund modes, 18 webhook event types
 * - Pure synchronous FIPS 180-4 SHA-256 + TRON Base58Check (`0x41` + 25 bytes + SHA-256d),
 *   TON raw/friendly CRC16-CCITT, Solana 32-byte Base58, and EVM destination address validation
 * - Fixed-decimal monetary amount validation and exact integer-string `formatMinorAmount`
 */

import {
  assertCheckoutUrl,
  isValidCheckoutUrl,
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_PAY_ORIGIN,
  validateCheckoutUrl,
  validatePaymosCheckoutUrl,
  type CheckoutUrlFailureReason,
  type CheckoutUrlValidationResult,
} from "./checkoutUrl.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
} from "./redactor.js";

export {
  assertCheckoutUrl,
  isValidCheckoutUrl,
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_PAY_ORIGIN,
  validateCheckoutUrl,
  validatePaymosCheckoutUrl,
  type CheckoutUrlFailureReason,
  type CheckoutUrlValidationResult,
};

export const PACKAGE_NAME = "grammy-paymos" as const;
export const PACKAGE_VERSION = "1.0.0" as const;

/** Canonical User-Agent header value (prefixed with `paymos-` per contract.json). */
export const PAYMOS_USER_AGENT = `paymos-grammy/${PACKAGE_VERSION}` as const;

/** Single shared Paymos Merchant API host for both Production and Sandbox. */
export const PAYMOS_API_BASE_URL = "https://api.paymos.io" as const;

/** Canonical Paymos Merchant Dashboard origin. */
export const PAYMOS_APP_ORIGIN = "https://app.paymos.io" as const;

/** Canonical Paymos RFC 9457 ProblemDetails `type` base URI. */
export const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#" as const;

/** Canonical unsigned public system-time endpoint path. */
export const PAYMOS_TIME_PATH = "/v1/time" as const;

/** Canonical HTTP Authorization scheme for signed Paymos Merchant API requests. */
export const PAYMOS_AUTH_SCHEME = "HMAC-SHA256" as const;

/** Canonical request Unix timestamp header for signed Paymos Merchant API requests. */
export const PAYMOS_REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;

/** Canonical webhook HMAC signature header (`t={unix},v1={64-lower-hex}[,v1=...]`). */
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;

/** Transport and webhook safety bounds. */
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const MAX_WEBHOOK_HEADER_BYTES = 4_096;
export const MAX_WEBHOOK_SIGNATURES = 16;
export const MAX_PAYLOAD_BYTES = 1_048_576; // 1 MiB
export const MAX_WEBHOOK_PAYLOAD_BYTES = MAX_PAYLOAD_BYTES;
export const MAX_ROTATION_SECRETS = 8;
export const MIN_UNIX_TIMESTAMP_SECONDS = 1;
export const MAX_UNIX_TIMESTAMP_SECONDS = 999_999_999_999; // max 12-digit Unix seconds
export const MAX_LIST_UNIX_TIMESTAMP_SECONDS = 253_402_300_799; // 9999-12-31T23:59:59Z

/**
 * Supported Paymos stablecoins (4 assets, 2 invoice decimal places).
 * Gold-backed `XAUT` is strictly separate in {@link PAYMOS_GOLD_BACKED_ASSETS}.
 */
export const PAYMOS_STABLECOINS = Object.freeze(["USDT", "USDC", "USD1", "DAI"] as const);

/** Supported Paymos gold-backed asset (1 asset, 6 invoice decimal places). */
export const PAYMOS_GOLD_BACKED_ASSETS = Object.freeze(["XAUT"] as const);

/**
 * All 5 accepted Paymos crypto settlement assets:
 * 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.
 */
export const PAYMOS_CRYPTO_ASSETS = Object.freeze([
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const);

/** Canonical invoice decimal precision per crypto asset (2dp stablecoins, 6dp gold-backed XAUT). */
export const PAYMOS_ASSET_DECIMALS = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
} as const);

/** All 13 mainnet networks supported for invoice deposits (`NEAR` and `SUI` are deposit-only). */
export const PAYMOS_DEPOSIT_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
] as const);

/**
 * All 11 mainnet networks supported for withdrawals and Payment Channels.
 * Deposit-only networks (`NEAR`, `SUI`) are excluded.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const);

/** Alias of the 11 canonical mainnet Payment Channel networks (`NEAR` and `SUI` excluded). */
export const PAYMOS_PAYMENT_CHANNEL_NETWORKS = PAYMOS_WITHDRAWAL_NETWORKS;

/** Mainnet networks accepted for invoice deposits only. */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = Object.freeze(["NEAR", "SUI"] as const);

/** EVM-compatible Paymos mainnet networks (0x + 40 hex addresses). */
export const PAYMOS_EVM_NETWORKS = Object.freeze([
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "AVAX",
  "PLASMA",
] as const);

/**
 * Signed negative `chain_id` identifiers used by Paymos for mainnet non-EVM networks
 * (Tron mainnet `TRC20` uses positive `728126428`).
 */
export const PAYMOS_NON_EVM_CHAIN_IDS = Object.freeze({
  TON: -239,
  SOL: -2,
  NEAR: -15,
  SUI: -21,
} as const);

/** Testnet-only `chain_id` identifiers (strictly rejected when `is_test === false`). */
export const PAYMOS_TESTNET_CHAIN_IDS = Object.freeze({
  TON_TESTNET: -3,
} as const);

/** Canonical `chain_id` map across all 13 Paymos mainnet deposit networks. */
export const PAYMOS_NETWORK_CHAIN_IDS = Object.freeze({
  ERC20: 1,
  OPTIMISM: 10,
  BEP20: 56,
  POLYGON: 137,
  BASE: 8453,
  PLASMA: 9745,
  ARBITRUM: 42161,
  AVAX: 43114,
  TRC20: 728126428,
  ...PAYMOS_NON_EVM_CHAIN_IDS,
} as const);

/** Human-readable labels for the 13 canonical mainnet networks. */
export const PAYMOS_NETWORK_DISPLAY_NAMES = Object.freeze({
  TRC20: "Tron (TRC20)",
  ERC20: "Ethereum (ERC20)",
  BEP20: "BNB Smart Chain (BEP20)",
  POLYGON: "Polygon",
  ARBITRUM: "Arbitrum",
  OPTIMISM: "Optimism",
  BASE: "Base",
  TON: "TON",
  AVAX: "Avalanche",
  SOL: "Solana",
  NEAR: "NEAR",
  SUI: "Sui",
  PLASMA: "Plasma",
} as const);

/** Exact mainnet deposit network matrix per crypto settlement asset. */
export const PAYMOS_ASSET_DEPOSIT_NETWORKS: Readonly<
  Record<PaymosCryptoAsset, readonly PaymosDepositNetwork[]>
> = Object.freeze({
  USDT: Object.freeze([
    "TRC20",
    "BEP20",
    "ERC20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "PLASMA",
  ] as const),
  USDC: Object.freeze([
    "ERC20",
    "BASE",
    "ARBITRUM",
    "OPTIMISM",
    "POLYGON",
    "BEP20",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
  ] as const),
  USD1: Object.freeze(["ERC20", "SOL"] as const),
  DAI: Object.freeze(["ERC20"] as const),
  XAUT: Object.freeze(["ERC20"] as const),
});

/** Exact mainnet withdrawal network matrix per crypto settlement asset (NEAR/SUI excluded). */
export const PAYMOS_ASSET_WITHDRAWAL_NETWORKS: Readonly<
  Record<PaymosCryptoAsset, readonly PaymosWithdrawalNetwork[]>
> = Object.freeze({
  USDT: Object.freeze([
    "TRC20",
    "BEP20",
    "ERC20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
  ] as const),
  USDC: Object.freeze([
    "ERC20",
    "BASE",
    "ARBITRUM",
    "OPTIMISM",
    "POLYGON",
    "BEP20",
    "AVAX",
    "SOL",
  ] as const),
  USD1: Object.freeze(["ERC20", "SOL"] as const),
  DAI: Object.freeze(["ERC20"] as const),
  XAUT: Object.freeze(["ERC20"] as const),
});

/**
 * Exact 45 ISO 4217 fiat currencies supported for Paymos invoice pricing,
 * mapped to exact minor-unit decimals (4 zero-decimal, 2 three-decimal, 39 two-decimal).
 */
export const PAYMOS_FIAT_MINOR_UNITS = Object.freeze({
  // Zero-decimal fiat currencies (4)
  JPY: 0,
  KRW: 0,
  VND: 0,
  CLP: 0,
  // Three-decimal fiat currencies (2)
  BHD: 3,
  KWD: 3,
  // Two-decimal fiat currencies (39)
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BMD: 2,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
} as const);

/** All 45 supported ISO 4217 fiat currency codes. */
export const PAYMOS_FIAT_CURRENCIES: readonly PaymosFiatCurrency[] = Object.freeze(
  Object.keys(PAYMOS_FIAT_MINOR_UNITS) as PaymosFiatCurrency[],
);

/** Zero-decimal ISO 4217 fiat currencies (4). */
export const PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES = Object.freeze([
  "JPY",
  "KRW",
  "VND",
  "CLP",
] as const);

/** Three-decimal ISO 4217 fiat currencies (2). */
export const PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES = Object.freeze(["BHD", "KWD"] as const);

/** All 50 supported Paymos invoice pricing currencies (5 crypto assets + 45 ISO 4217 fiats). */
export const PAYMOS_CURRENCIES = Object.freeze([
  ...PAYMOS_CRYPTO_ASSETS,
  ...PAYMOS_FIAT_CURRENCIES,
] as const);

/** Combined minor-unit decimal map for all 50 supported Paymos currencies. */
export const PAYMOS_CURRENCY_DECIMALS = Object.freeze({
  ...PAYMOS_ASSET_DECIMALS,
  ...PAYMOS_FIAT_MINOR_UNITS,
} as const);

/** Exact 9 canonical Paymos wire invoice statuses. */
export const PAYMOS_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Terminal invoice statuses (5) that MUST NEVER transition to another status. */
export const PAYMOS_TERMINAL_INVOICE_STATUSES = Object.freeze([
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Settled terminal invoice statuses (2). */
export const PAYMOS_SETTLED_INVOICE_STATUSES = Object.freeze(["paid", "paid_over"] as const);

/** Non-terminal (open) invoice statuses (4). */
export const PAYMOS_OPEN_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
] as const);

/** Canonical Paymos withdrawal statuses (7). */
export const PAYMOS_WITHDRAWAL_STATUSES = Object.freeze([
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const);

/** Canonical Paymos Payment Channel statuses (3). */
export const PAYMOS_PAYMENT_CHANNEL_STATUSES = Object.freeze([
  "active",
  "blocked",
  "provisioning",
] as const);

/** Canonical Paymos refund modes (2). */
export const PAYMOS_REFUND_MODES = Object.freeze(["full", "overpayment"] as const);

/** Fields explicitly rejected on `POST /v1/refunds` (refund amounts and routing are server-calculated). */
export const PAYMOS_REFUND_FORBIDDEN_FIELDS = Object.freeze([
  "amount",
  "currency",
  "network",
  "destination_address",
  "address",
  "parts",
] as const);

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = Object.freeze([
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
] as const);

/** Withdrawal webhook event types (6 — also emitted for invoice refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = Object.freeze([
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
] as const);

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = Object.freeze([
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const);

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = Object.freeze([
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
] as const);

/** Canonical Paymos HTTP status-to-error category mapping from `contract.json`. */
export const PAYMOS_HTTP_ERROR_CATEGORIES = Object.freeze({
  400: "validation",
  401: "authentication",
  403: "permission",
  404: "not_found",
  409: "conflict",
  410: "gone",
  429: "rate_limit",
  500: "server",
  503: "unavailable",
} as const);

/** Frozen canonical Paymos product and protocol metadata catalog. */
export const PAYMOS_CATALOG = Object.freeze({
  model: "custodial" as const,
  apiBaseUrl: PAYMOS_API_BASE_URL,
  checkoutOrigins: Object.freeze([PAYMOS_CHECKOUT_ORIGIN, PAYMOS_PAY_ORIGIN] as const),
  appOrigin: PAYMOS_APP_ORIGIN,
  authScheme: PAYMOS_AUTH_SCHEME,
  requestTimestampHeader: PAYMOS_REQUEST_TIMESTAMP_HEADER,
  webhookSignatureHeader: PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  problemTypeBase: PAYMOS_PROBLEM_TYPE_BASE,
  fees: Object.freeze({
    incomingStandardPercent: "1.0%" as const,
    incomingHighVolumeFloorPercent: "0.3%" as const,
    payerPassThroughRange: "0-100%" as const,
    withdrawalPaymosCommission:
      "0% Paymos withdrawal commission (disclosed subsidised network fee only)" as const,
  }),
  onboarding:
    "Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up." as const,
  assetsSummary: "4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT" as const,
  stablecoins: PAYMOS_STABLECOINS,
  goldBackedAssets: PAYMOS_GOLD_BACKED_ASSETS,
  cryptoAssets: PAYMOS_CRYPTO_ASSETS,
  assetDecimals: PAYMOS_ASSET_DECIMALS,
  depositNetworks: PAYMOS_DEPOSIT_NETWORKS,
  withdrawalNetworks: PAYMOS_WITHDRAWAL_NETWORKS,
  paymentChannelNetworks: PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  depositOnlyNetworks: PAYMOS_DEPOSIT_ONLY_NETWORKS,
  evmNetworks: PAYMOS_EVM_NETWORKS,
  assetDepositNetworks: PAYMOS_ASSET_DEPOSIT_NETWORKS,
  assetWithdrawalNetworks: PAYMOS_ASSET_WITHDRAWAL_NETWORKS,
  nonEvmChainIds: PAYMOS_NON_EVM_CHAIN_IDS,
  testnetChainIds: PAYMOS_TESTNET_CHAIN_IDS,
  networkChainIds: PAYMOS_NETWORK_CHAIN_IDS,
  fiatCurrencies: PAYMOS_FIAT_CURRENCIES,
  fiatMinorUnits: PAYMOS_FIAT_MINOR_UNITS,
  zeroDecimalFiatCurrencies: PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES,
  threeDecimalFiatCurrencies: PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES,
  currencies: PAYMOS_CURRENCIES,
  currencyDecimals: PAYMOS_CURRENCY_DECIMALS,
  invoiceStatuses: PAYMOS_INVOICE_STATUSES,
  terminalInvoiceStatuses: PAYMOS_TERMINAL_INVOICE_STATUSES,
  settledInvoiceStatuses: PAYMOS_SETTLED_INVOICE_STATUSES,
  openInvoiceStatuses: PAYMOS_OPEN_INVOICE_STATUSES,
  withdrawalStatuses: PAYMOS_WITHDRAWAL_STATUSES,
  paymentChannelStatuses: PAYMOS_PAYMENT_CHANNEL_STATUSES,
  refundModes: PAYMOS_REFUND_MODES,
  webhookEvents: PAYMOS_WEBHOOK_EVENTS,
  invoiceWebhookEvents: PAYMOS_INVOICE_WEBHOOK_EVENTS,
  withdrawalWebhookEvents: PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  paymentChannelWebhookEvents: PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
  httpErrorCategories: PAYMOS_HTTP_ERROR_CATEGORIES,
  docs: Object.freeze({
    homepage: "https://paymos.io" as const,
    pricing: "https://paymos.io/pricing" as const,
    overview: "https://paymos.io/docs/overview" as const,
    serverSdks: "https://paymos.io/docs/server-sdks" as const,
    supportedCurrencies: "https://paymos.io/docs/supported-currencies" as const,
    webhooks: "https://paymos.io/docs/webhooks" as const,
    webhookVerify: "https://paymos.io/docs/webhooks/verify" as const,
    testing: "https://paymos.io/docs/testing" as const,
    errorCodes: "https://paymos.io/docs/errors/codes" as const,
  }),
});

export type PaymosAssetClass = "stablecoin" | "gold_backed" | "fiat";
export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosCryptoAsset = (typeof PAYMOS_CRYPTO_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosPaymentChannelNetwork = PaymosWithdrawalNetwork;
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosEvmNetwork = (typeof PAYMOS_EVM_NETWORKS)[number];
export type PaymosFiatCurrency = keyof typeof PAYMOS_FIAT_MINOR_UNITS;
export type PaymosCurrency = PaymosCryptoAsset | PaymosFiatCurrency;
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number];
export type PaymosTerminalInvoiceStatus = (typeof PAYMOS_TERMINAL_INVOICE_STATUSES)[number];
export type PaymosSettledInvoiceStatus = (typeof PAYMOS_SETTLED_INVOICE_STATUSES)[number];
export type PaymosOpenInvoiceStatus = (typeof PAYMOS_OPEN_INVOICE_STATUSES)[number];
export type PaymosWithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number];
export type PaymosPaymentChannelStatus = (typeof PAYMOS_PAYMENT_CHANNEL_STATUSES)[number];
export type PaymosRefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type PaymosInvoiceWebhookEventType = (typeof PAYMOS_INVOICE_WEBHOOK_EVENTS)[number];
export type PaymosWithdrawalWebhookEventType = (typeof PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS)[number];
export type PaymosPaymentChannelWebhookEventType =
  (typeof PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS)[number];
export type PaymosKnownWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENTS)[number];
export type PaymosWebhookEventType = PaymosKnownWebhookEventType | (string & {});
export type PaymosHttpErrorCategory =
  (typeof PAYMOS_HTTP_ERROR_CATEGORIES)[keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];

const STABLECOIN_SET: ReadonlySet<string> = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET: ReadonlySet<string> = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const EVM_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_EVM_NETWORKS);
const INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_STATUSES);
const TERMINAL_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_TERMINAL_INVOICE_STATUSES);
const SETTLED_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_SETTLED_INVOICE_STATUSES);
const WITHDRAWAL_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_STATUSES);
const PAYMENT_CHANNEL_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_PAYMENT_CHANNEL_STATUSES);
const REFUND_MODE_SET: ReadonlySet<string> = new Set(PAYMOS_REFUND_MODES);
const WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_WEBHOOK_EVENTS);
const INVOICE_WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_WEBHOOK_EVENTS);
const NON_EVM_CHAIN_ID_SET: ReadonlySet<number> = new Set(Object.values(PAYMOS_NON_EVM_CHAIN_IDS));
const TESTNET_CHAIN_ID_SET: ReadonlySet<number> = new Set(Object.values(PAYMOS_TESTNET_CHAIN_IDS));

export function isPaymosStablecoin(value: unknown): value is PaymosStablecoin {
  return typeof value === "string" && STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value: unknown): value is PaymosGoldBackedAsset {
  return typeof value === "string" && GOLD_BACKED_SET.has(value);
}

export function isPaymosCryptoAsset(value: unknown): value is PaymosCryptoAsset {
  return typeof value === "string" && CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value: unknown): value is PaymosFiatCurrency {
  return typeof value === "string" && FIAT_CURRENCY_SET.has(value);
}

export function isPaymosCurrency(value: unknown): value is PaymosCurrency {
  return typeof value === "string" && CURRENCY_SET.has(value);
}

export function getPaymosAssetClass(currency: unknown): PaymosAssetClass | undefined {
  if (isPaymosStablecoin(currency)) return "stablecoin";
  if (isPaymosGoldBackedAsset(currency)) return "gold_backed";
  if (isPaymosFiatCurrency(currency)) return "fiat";
  return undefined;
}

export function isPaymosDepositNetwork(value: unknown): value is PaymosDepositNetwork {
  return typeof value === "string" && DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value: unknown): value is PaymosWithdrawalNetwork {
  return typeof value === "string" && WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosPaymentChannelNetwork(
  value: unknown,
): value is PaymosPaymentChannelNetwork {
  return isPaymosWithdrawalNetwork(value);
}

export function isPaymosDepositOnlyNetwork(value: unknown): value is PaymosDepositOnlyNetwork {
  return typeof value === "string" && DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosEvmNetwork(value: unknown): value is PaymosEvmNetwork {
  return typeof value === "string" && EVM_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value: unknown): value is PaymosInvoiceStatus {
  return typeof value === "string" && INVOICE_STATUS_SET.has(value);
}

export function isPaymosTerminalInvoiceStatus(
  value: unknown,
): value is PaymosTerminalInvoiceStatus {
  return typeof value === "string" && TERMINAL_INVOICE_STATUS_SET.has(value);
}

export function isPaymosSettledInvoiceStatus(
  value: unknown,
): value is PaymosSettledInvoiceStatus {
  return typeof value === "string" && SETTLED_INVOICE_STATUS_SET.has(value);
}

export function isPaymosWithdrawalStatus(value: unknown): value is PaymosWithdrawalStatus {
  return typeof value === "string" && WITHDRAWAL_STATUS_SET.has(value);
}

export function isPaymosPaymentChannelStatus(value: unknown): value is PaymosPaymentChannelStatus {
  return typeof value === "string" && PAYMENT_CHANNEL_STATUS_SET.has(value);
}

export function isPaymosRefundMode(value: unknown): value is PaymosRefundMode {
  return typeof value === "string" && REFUND_MODE_SET.has(value);
}

export function isPaymosWebhookEventType(value: unknown): value is PaymosKnownWebhookEventType {
  return typeof value === "string" && WEBHOOK_EVENT_SET.has(value);
}

export function isPaymosInvoiceWebhookEventType(
  value: unknown,
): value is PaymosInvoiceWebhookEventType {
  return typeof value === "string" && INVOICE_WEBHOOK_EVENT_SET.has(value);
}

export function getPaymosNetworkChainId(network: PaymosDepositNetwork): number {
  return PAYMOS_NETWORK_CHAIN_IDS[network];
}

/**
 * Validates a Paymos `chain_id` integer:
 * - Positive safe integers (EVM networks + Tron mainnet `728126428`)
 * - Signed negative mainnet non-EVM chain IDs (`-239` TON, `-2` SOL, `-15` NEAR, `-21` SUI)
 * - Testnet-only `TON_TESTNET = -3` ONLY when `isTest === true` (strictly rejected on production `is_test === false`).
 */
export function isValidPaymosChainId(
  value: unknown,
  options?: boolean | { readonly isTest?: boolean | undefined },
): value is number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) return false;
  if (value > 0) return true;
  if (NON_EVM_CHAIN_ID_SET.has(value)) return true;
  const isTest = typeof options === "boolean" ? options : options?.isTest === true;
  if (isTest && TESTNET_CHAIN_ID_SET.has(value)) return true;
  return false;
}

export function getCompatibleNetworksForAsset(
  currency: string,
  kind: "deposit" | "withdrawal" = "deposit",
): readonly PaymosDepositNetwork[] {
  if (!isPaymosCryptoAsset(currency)) {
    return Object.freeze([]);
  }
  return kind === "withdrawal"
    ? PAYMOS_ASSET_WITHDRAWAL_NETWORKS[currency]
    : PAYMOS_ASSET_DEPOSIT_NETWORKS[currency];
}

export function isAssetCompatibleWithNetwork(
  currency: string,
  network: string,
  kind: "deposit" | "withdrawal" = "deposit",
): boolean {
  if (!isPaymosCryptoAsset(currency)) return false;
  return getCompatibleNetworksForAsset(currency, kind).includes(network as PaymosDepositNetwork);
}

export function getInvoiceStatusCategory(
  status: string,
): "open" | "settled" | "failed" | "unknown" {
  if (!isPaymosInvoiceStatus(status)) return "unknown";
  if (isPaymosSettledInvoiceStatus(status)) return "settled";
  if (isPaymosTerminalInvoiceStatus(status)) return "failed";
  return "open";
}

/**
 * Reports whether an invoice transition is a legitimate blockchain reorg rewind:
 * `confirming -> awaiting_payment` or `underpaid_waiting -> awaiting_payment`.
 */
export function isReorgRewindTransition(
  current: PaymosInvoiceStatus,
  next: PaymosInvoiceStatus,
): boolean {
  return (
    (current === "confirming" || current === "underpaid_waiting") && next === "awaiting_payment"
  );
}

/**
 * Enforces canonical Paymos 9-state invoice transitions (`Invoice.cs`):
 * - Terminal states (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) NEVER transition to another state.
 * - Cancellation (`-> cancelled`) is strictly allowed ONLY from `awaiting_client` (or idempotently `cancelled -> cancelled`).
 * - Other terminal states (`paid`, `paid_over`, `underpaid`, `expired`) are reachable from any open state.
 * - Once past `awaiting_client`, invoices NEVER regress back to `awaiting_client`.
 * - Reorg rewinds `confirming -> awaiting_payment` and `underpaid_waiting -> awaiting_payment`
 *   are explicitly permitted when unconfirmed transfers are reorganized off-chain.
 */
export function canTransitionInvoiceStatus(
  current: PaymosInvoiceStatus,
  next: PaymosInvoiceStatus,
): boolean {
  if (!isPaymosInvoiceStatus(current) || !isPaymosInvoiceStatus(next)) {
    return false;
  }
  if (current === next) return true;
  if (isPaymosTerminalInvoiceStatus(current)) return false;
  if (next === "cancelled") {
    return current === "awaiting_client";
  }
  if (isPaymosTerminalInvoiceStatus(next)) return true;
  if (next === "awaiting_client") return false;
  return true;
}

export function getPaymosCurrencyDecimals(currency: unknown): 0 | 2 | 3 | 6 | undefined {
  if (typeof currency !== "string") return undefined;
  const trimmed = currency.trim();
  if (!/^[A-Za-z0-9]{3,5}$/.test(trimmed)) return undefined;
  const normalized = trimmed.toUpperCase();
  if (!isPaymosCurrency(normalized)) return undefined;
  return PAYMOS_CURRENCY_DECIMALS[normalized];
}

export function getPaymosHttpErrorCategory(status: number): PaymosHttpErrorCategory | undefined {
  if (Object.prototype.hasOwnProperty.call(PAYMOS_HTTP_ERROR_CATEGORIES, status)) {
    return PAYMOS_HTTP_ERROR_CATEGORIES[status as keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];
  }
  return undefined;
}

const CANONICAL_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.(\d{1,18}))?$/;
const CANONICAL_MINOR_INTEGER_RE = /^(?:0|[1-9]\d{0,25})$/;

export type DecimalAmountValidationResult =
  | {
      readonly valid: true;
      readonly amount: string;
      readonly currency: PaymosCurrency;
      readonly maxDecimals: 0 | 2 | 3 | 6;
    }
  | {
      readonly valid: false;
      readonly message: string;
    };

export function parseDecimalAmount(
  rawAmount: unknown,
  currency: unknown,
): DecimalAmountValidationResult {
  if (typeof currency !== "string" || !isPaymosCurrency(currency)) {
    return Object.freeze({ valid: false, message: "Unsupported Paymos currency." });
  }
  const maxDecimals = PAYMOS_CURRENCY_DECIMALS[currency];
  if (
    typeof rawAmount !== "string" ||
    containsControlChar(rawAmount) ||
    containsLoneSurrogate(rawAmount)
  ) {
    return Object.freeze({
      valid: false,
      message: "amount must be a canonical positive decimal string (never float).",
    });
  }
  const trimmed = rawAmount.trim();
  if (trimmed !== rawAmount) {
    return Object.freeze({
      valid: false,
      message: "amount must not contain leading or trailing whitespace.",
    });
  }
  const match = CANONICAL_DECIMAL_RE.exec(trimmed);
  if (!match || !/[1-9]/.test(trimmed)) {
    return Object.freeze({
      valid: false,
      message:
        'amount must be a canonical positive decimal string without leading zeros (for example "10.50").',
    });
  }
  const fraction = match[1] ?? "";
  if (fraction.length > maxDecimals) {
    return Object.freeze({
      valid: false,
      message: `Currency ${currency} allows at most ${maxDecimals} decimal places.`,
    });
  }
  return Object.freeze({
    valid: true,
    amount: trimmed,
    currency,
    maxDecimals,
  });
}

export function validateDecimalAmount(rawAmount: unknown, currency: string): string {
  const parsed = parseDecimalAmount(rawAmount, currency);
  if (!parsed.valid) {
    throw new RangeError(parsed.message);
  }
  return parsed.amount;
}

export function formatMinorAmount(
  minorUnits: bigint | number | string,
  currency: string,
): string {
  if (typeof currency !== "string" || !isPaymosCurrency(currency)) {
    throw new RangeError(
      "currency must be an exact uppercase supported Paymos currency (4 stablecoins, gold-backed XAUT, or 45 ISO 4217 fiats).",
    );
  }
  let digits: string;
  if (typeof minorUnits === "bigint") {
    if (minorUnits < 0n) {
      throw new RangeError("minorUnits must be a non-negative integer.");
    }
    digits = minorUnits.toString(10);
  } else if (typeof minorUnits === "number") {
    if (!Number.isSafeInteger(minorUnits) || minorUnits < 0) {
      throw new RangeError(
        "minorUnits number must be a non-negative safe integer (never a float).",
      );
    }
    digits = String(minorUnits);
  } else if (typeof minorUnits === "string") {
    if (
      containsControlChar(minorUnits) ||
      containsLoneSurrogate(minorUnits) ||
      !CANONICAL_MINOR_INTEGER_RE.test(minorUnits)
    ) {
      throw new RangeError(
        "minorUnits string must be a canonical non-negative base-10 integer without whitespace or leading zeros.",
      );
    }
    digits = minorUnits;
  } else {
    throw new RangeError(
      "minorUnits must be a bigint, non-negative safe integer, or integer string.",
    );
  }

  if (digits.length > 26) {
    throw new RangeError("minorUnits exceeds maximum supported digit length.");
  }

  const decimals = PAYMOS_CURRENCY_DECIMALS[currency];
  if (decimals === 0) {
    return digits;
  }
  const padded = digits.length <= decimals ? digits.padStart(decimals + 1, "0") : digits;
  const splitIdx = padded.length - decimals;
  return `${padded.slice(0, splitIdx)}.${padded.slice(splitIdx)}`;
}

// ---------------------------------------------------------------------------
// Pure zero-dependency destination address validation (EVM, TRON, TON, SOL)
// ---------------------------------------------------------------------------

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const TRON_ADDRESS_RE = /^T[1-9A-HJ-NP-Za-km-z]{33}$/;
const TON_RAW_ADDRESS_RE = /^0:[0-9a-fA-F]{64}$/;
const TON_B64URL_RE = /^[A-Za-z0-9_-]{48}$/;
const TON_B64STD_RE = /^[A-Za-z0-9+/]{48}$/;
const SOL_BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_LOOKUP: ReadonlyMap<string, bigint> = (() => {
  const map = new Map<string, bigint>();
  for (let i = 0; i < BASE58_ALPHABET.length; i += 1) {
    map.set(BASE58_ALPHABET.charAt(i), BigInt(i));
  }
  return map;
})();

const BASE64_STD_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function decodeTon48Base64(input: string, urlSafe: boolean): Uint8Array | null {
  if (input.length !== 48) return null;
  const alphabet = urlSafe ? BASE64_URL_CHARS : BASE64_STD_CHARS;
  const out = new Uint8Array(36);
  let outIdx = 0;
  for (let i = 0; i < 48; i += 4) {
    const c0 = alphabet.indexOf(input.charAt(i));
    const c1 = alphabet.indexOf(input.charAt(i + 1));
    const c2 = alphabet.indexOf(input.charAt(i + 2));
    const c3 = alphabet.indexOf(input.charAt(i + 3));
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) return null;
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (triple >>> 16) & 0xff;
    out[outIdx++] = (triple >>> 8) & 0xff;
    out[outIdx++] = triple & 0xff;
  }
  return out;
}

function crc16CcittXmodem(bytes: Uint8Array, length: number): number {
  let crc = 0x0000;
  for (let i = 0; i < length; i += 1) {
    crc ^= bytes[i]! << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

// Pure synchronous SHA-256 (FIPS 180-4) for TRON Base58Check verification
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Bytes(input: Uint8Array): Uint8Array {
  const len = input.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const paddedLen = ((len + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(paddedLen);
  padded.set(input);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 =
        ((w[i - 15]! >>> 7) | (w[i - 15]! << 25)) ^
        ((w[i - 15]! >>> 18) | (w[i - 15]! << 14)) ^
        (w[i - 15]! >>> 3);
      const s1 =
        ((w[i - 2]! >>> 17) | (w[i - 2]! << 15)) ^
        ((w[i - 2]! >>> 19) | (w[i - 2]! << 13)) ^
        (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

function decodeBase58Bytes(input: string): Uint8Array | null {
  let leadingZeros = 0;
  while (leadingZeros < input.length && input.charAt(leadingZeros) === "1") {
    leadingZeros += 1;
  }
  let value = 0n;
  for (let i = leadingZeros; i < input.length; i += 1) {
    const digit = BASE58_LOOKUP.get(input.charAt(i));
    if (digit === undefined) return null;
    value = value * 58n + digit;
  }
  const revBytes: number[] = [];
  let remaining = value;
  while (remaining > 0n) {
    revBytes.push(Number(remaining & 0xffn));
    remaining >>= 8n;
  }
  const out = new Uint8Array(leadingZeros + revBytes.length);
  for (let i = 0; i < revBytes.length; i += 1) {
    out[leadingZeros + i] = revBytes[revBytes.length - 1 - i]!;
  }
  return out;
}

export interface DestinationAddressValidationResult {
  readonly valid: boolean;
  readonly family?: "evm" | "tron" | "ton" | "solana" | undefined;
  readonly format?: string | undefined;
  readonly reason?: string | undefined;
}

/**
 * Pure destination address validator matching Paymos backend rules:
 * - EVM (`ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `PLASMA`): `0x` + 40 hex chars
 * - TRON (`TRC20`): `T` + 33 Base58Check chars decoding to 25 bytes (`0x41` prefix + double-SHA-256 checksum)
 * - TON (`TON`): raw workchain-0 (`0:` + 64 hex) OR 48-char mainnet user-friendly Base64/Base64url
 *   with CRC16-CCITT checksum, workchain `0`, and mainnet tag `0x11` (EQ) / `0x51` (UQ)
 * - Solana (`SOL`): Base58 decoding to exactly 32 bytes
 * - Deposit-only networks (`NEAR`, `SUI`): always rejected for withdrawals
 */
export function validateDestinationAddress(
  address: unknown,
  network: string,
): DestinationAddressValidationResult {
  if (typeof address !== "string" || address.length === 0) {
    return Object.freeze({ valid: false, reason: "Destination address is required." });
  }
  if (address !== address.trim() || containsControlChar(address) || containsLoneSurrogate(address)) {
    return Object.freeze({
      valid: false,
      reason: "Destination address must not contain leading/trailing whitespace or control characters.",
    });
  }
  if (containsAnchoredSecretPrefix(address)) {
    return Object.freeze({
      valid: false,
      reason: "Destination address must not look like a Paymos API or webhook credential.",
    });
  }
  if (isPaymosDepositOnlyNetwork(network)) {
    return Object.freeze({
      valid: false,
      reason: `Network ${network} is deposit-only and does not support withdrawals.`,
    });
  }
  if (!isPaymosWithdrawalNetwork(network)) {
    return Object.freeze({
      valid: false,
      reason: `Unsupported Paymos withdrawal network "${network}".`,
    });
  }

  if (isPaymosEvmNetwork(network)) {
    if (!EVM_ADDRESS_RE.test(address)) {
      return Object.freeze({
        valid: false,
        family: "evm",
        reason: `${network} requires a 42-character EVM address starting with "0x" followed by 40 hex characters.`,
      });
    }
    return Object.freeze({ valid: true, family: "evm", format: "hex40" });
  }

  if (network === "TRC20") {
    if (!TRON_ADDRESS_RE.test(address)) {
      return Object.freeze({
        valid: false,
        family: "tron",
        reason: 'TRC20 requires a 34-character TRON Base58Check address starting with "T".',
      });
    }
    const decoded = decodeBase58Bytes(address);
    if (!decoded || decoded.length !== 25 || decoded[0] !== 0x41) {
      return Object.freeze({
        valid: false,
        family: "tron",
        reason:
          "Invalid TRON Base58Check address payload (expected 25 bytes with 0x41 mainnet prefix).",
      });
    }
    const checksum = sha256Bytes(sha256Bytes(decoded.subarray(0, 21)));
    if (
      checksum[0] !== decoded[21] ||
      checksum[1] !== decoded[22] ||
      checksum[2] !== decoded[23] ||
      checksum[3] !== decoded[24]
    ) {
      return Object.freeze({
        valid: false,
        family: "tron",
        reason: "Invalid TRON Base58Check SHA-256d checksum.",
      });
    }
    return Object.freeze({ valid: true, family: "tron", format: "tron_base58check" });
  }

  if (network === "TON") {
    if (TON_RAW_ADDRESS_RE.test(address)) {
      return Object.freeze({ valid: true, family: "ton", format: "ton_raw_wc0" });
    }
    if (address.startsWith("-1:") || /^-?[0-9]+:/.test(address)) {
      return Object.freeze({
        valid: false,
        family: "ton",
        reason: 'TON raw address must be on workchain 0 ("0:" followed by 64 hex characters).',
      });
    }
    const isUrlSafe = TON_B64URL_RE.test(address);
    const isStd = TON_B64STD_RE.test(address);
    if (!isUrlSafe && !isStd) {
      return Object.freeze({
        valid: false,
        family: "ton",
        reason:
          'TON requires either a workchain-0 raw address ("0:" + 64 hex) or a 48-character mainnet user-friendly address (EQ.../UQ...).',
      });
    }
    const decoded = decodeTon48Base64(
      address,
      isUrlSafe && !address.includes("+") && !address.includes("/"),
    );
    if (!decoded) {
      return Object.freeze({
        valid: false,
        family: "ton",
        reason: "Invalid TON user-friendly Base64 encoding.",
      });
    }
    const tag = decoded[0]!;
    const workchain = decoded[1]!;
    if (tag !== 0x11 && tag !== 0x51) {
      return Object.freeze({
        valid: false,
        family: "ton",
        reason:
          "TON user-friendly address must be a mainnet address (EQ... or UQ...; testnet tags are rejected).",
      });
    }
    if (workchain !== 0x00) {
      return Object.freeze({
        valid: false,
        family: "ton",
        reason: "TON user-friendly address must target basechain workchain 0.",
      });
    }
    const expectedCrc = (decoded[34]! << 8) | decoded[35]!;
    const actualCrc = crc16CcittXmodem(decoded, 34);
    if (expectedCrc !== actualCrc) {
      return Object.freeze({
        valid: false,
        family: "ton",
        reason: "Invalid TON user-friendly address CRC16-CCITT checksum.",
      });
    }
    return Object.freeze({
      valid: true,
      family: "ton",
      format: tag === 0x11 ? "ton_mainnet_bounceable" : "ton_mainnet_non_bounceable",
    });
  }

  // SOL
  if (!SOL_BASE58_RE.test(address)) {
    return Object.freeze({
      valid: false,
      family: "solana",
      reason: "SOL requires a 32-byte Base58 Solana public key (32-44 Base58 characters).",
    });
  }
  const decodedSol = decodeBase58Bytes(address);
  if (!decodedSol || decodedSol.length !== 32) {
    return Object.freeze({
      valid: false,
      family: "solana",
      reason: "SOL destination address must decode to exactly 32 bytes.",
    });
  }
  return Object.freeze({ valid: true, family: "solana", format: "solana_base58_32" });
}
