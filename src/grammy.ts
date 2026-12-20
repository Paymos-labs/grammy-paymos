/**
 * Zero-dependency grammY v1 Telegram Bot plugin (`paymosPlugin`), context flavor
 * (`PaymosFlavor`), fail-closed Telegram `InlineKeyboardMarkup` builder
 * (`createPaymosCheckoutKeyboard`), and Telegram-safe plain-text formatters
 * (`formatPaymosInvoiceSummary`, `formatPaymosProblemMessage`) for Paymos.
 *
 * Uses pure structural TypeScript types compatible with real `grammy@1.x` (`Bot`,
 * `Context`, `MiddlewareFn`, `InlineKeyboardMarkup`) under `--strict
 * --exactOptionalPropertyTypes --skipLibCheck false` with ZERO runtime or type
 * imports of `grammy` or `@grammyjs/*`.
 */

import {
  assertCheckoutUrl,
  PAYMOS_NETWORK_DISPLAY_NAMES,
  validatePaymosCheckoutUrl,
  type PaymosCurrency,
  type PaymosDepositNetwork,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import { PaymosClient, type PaymosClientOptions } from "./client.js";
import {
  PaymosHttpError,
  toPaymosProblemSummary,
  type PaymosProblemSummary,
  type ProblemDetailsData,
} from "./problemDetails.js";
import { assertValidInvoiceId } from "./reconcile.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  containsSecretOrCredential,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
} from "./redactor.js";
import type {
  ConfirmPaymosInvoicePaymentInput,
  CreatePaymosInvoiceInput,
  CreatePaymosPaymentChannelInput,
  CreatePaymosRefundInput,
  CreatePaymosWithdrawalInput,
  ListPaymosInvoicesQuery,
  ListPaymosInvoicesResult,
  ListPaymosPaymentChannelDepositsQuery,
  ListPaymosPaymentChannelDepositsResult,
  ListPaymosPaymentChannelsQuery,
  ListPaymosPaymentChannelsResult,
  ListPaymosRefundsQuery,
  ListPaymosRefundsResult,
  ListPaymosWithdrawalsQuery,
  ListPaymosWithdrawalsResult,
  PaymosAssetBalance,
  PaymosInvoiceState,
  PaymosKeyEnvironment,
  PaymosPaymentChannelDepositRecord,
  PaymosPaymentChannelRecord,
  PaymosRefundRecord,
  PaymosSystemTimeResult,
  PaymosWithdrawalRecord,
} from "./types.js";

/** Telegram Bot API URL inline button structurally compatible with `@grammyjs/types`. */
export interface PaymosInlineKeyboardUrlButton {
  text: string;
  url: string;
}

/** Telegram Bot API callback_data inline button structurally compatible with `@grammyjs/types`. */
export interface PaymosInlineKeyboardCallbackButton {
  text: string;
  callback_data: string;
}

/** Union of Telegram Bot API inline buttons supported by `grammy-paymos`. */
export type PaymosInlineKeyboardButton =
  | PaymosInlineKeyboardUrlButton
  | PaymosInlineKeyboardCallbackButton;

/**
 * Pure Telegram `InlineKeyboardMarkup` structurally compatible with `grammy@1.x`
 * (`ctx.reply(text, { reply_markup })`) under `--strict --exactOptionalPropertyTypes`.
 */
export interface PaymosInlineKeyboardMarkup {
  inline_keyboard: PaymosInlineKeyboardButton[][];
}

/** Strict URL-only `InlineKeyboardMarkup` returned by default from `createPaymosCheckoutKeyboard`. */
export interface PaymosCheckoutKeyboardMarkup {
  inline_keyboard: PaymosInlineKeyboardUrlButton[][];
}

/** Minimal invoice shape accepted by `createPaymosCheckoutKeyboard`. */
export interface PaymosCheckoutKeyboardInvoiceInput {
  readonly invoice_id: string;
  readonly hosted_checkout_url?: string | undefined;
  readonly payment_url?: string | undefined;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
}

export interface PaymosCheckoutKeyboardOptions {
  /** Custom button label (`1..64` UTF-8 chars; defaults to `"Pay <amount> <currency>"` or `"Pay with Paymos"`). */
  readonly buttonText?: string | undefined;
  /** Prefer `https://pay.paymos.io/i/{id}` when `payment_url` is present. */
  readonly preferShortUrl?: boolean | undefined;
  /** Optional validated extra button rows appended below the Paymos checkout button. */
  readonly extraRows?: readonly (readonly PaymosInlineKeyboardButton[])[] | undefined;
}

export interface PaymosInvoiceSummaryOptions {
  /** Include the validated Hosted Checkout URL line (default: `false`; use inline keyboard instead). */
  readonly includeCheckoutUrl?: boolean | undefined;
  /** Include settlement network/address details when present (default: `true`). */
  readonly includeNetwork?: boolean | undefined;
  /** Include merchant `external_order_id` when present (default: `true`). */
  readonly includeOrderId?: boolean | undefined;
  /** Maximum Telegram message length (`64..4096`; default `1024`). */
  readonly maxLength?: number | undefined;
}

export interface PaymosProblemMessageOptions {
  /** Optional custom lead prefix (default: `"Payment request failed"`). */
  readonly prefix?: string | undefined;
  /** Maximum message length (`64..4096`; default `512`). */
  readonly maxLength?: number | undefined;
}

/** Structural grammY v1 `NextFunction`. */
export type PaymosNextFunction = () => Promise<void>;

/**
 * Surface attached to `ctx.paymos` by {@link paymosPlugin}.
 */
export interface PaymosContextApi {
  readonly client: PaymosClient;
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;
  createInvoice(input: CreatePaymosInvoiceInput): Promise<PaymosInvoiceState>;
  getInvoice(invoiceId: string): Promise<PaymosInvoiceState>;
  confirmInvoicePayment(
    invoiceId: string,
    payload: ConfirmPaymosInvoicePaymentInput,
  ): Promise<PaymosInvoiceState>;
  cancelInvoice(invoiceId: string, reason: string): Promise<PaymosInvoiceState>;
  listInvoices(query?: ListPaymosInvoicesQuery): Promise<ListPaymosInvoicesResult>;
  createPaymentChannel(
    input: CreatePaymosPaymentChannelInput,
  ): Promise<PaymosPaymentChannelRecord>;
  getPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord>;
  listPaymentChannels(
    query?: ListPaymosPaymentChannelsQuery,
  ): Promise<ListPaymosPaymentChannelsResult>;
  listPaymentChannelDeposits(
    query?: ListPaymosPaymentChannelDepositsQuery,
  ): Promise<ListPaymosPaymentChannelDepositsResult>;
  getPaymentChannelDeposit(depositId: string): Promise<PaymosPaymentChannelDepositRecord>;
  createRefund(input: CreatePaymosRefundInput): Promise<PaymosRefundRecord>;
  getRefund(refundId: string): Promise<PaymosRefundRecord>;
  listRefunds(query?: ListPaymosRefundsQuery): Promise<ListPaymosRefundsResult>;
  getBalances(): Promise<readonly PaymosAssetBalance[]>;
  getTime(): Promise<PaymosSystemTimeResult>;
  createWithdrawal(input: CreatePaymosWithdrawalInput): Promise<PaymosWithdrawalRecord>;
  getWithdrawal(withdrawalId: string): Promise<PaymosWithdrawalRecord>;
  listWithdrawals(query?: ListPaymosWithdrawalsQuery): Promise<ListPaymosWithdrawalsResult>;
  cancelWithdrawal(withdrawalId: string, reason: string): Promise<PaymosWithdrawalRecord>;
  createCheckoutKeyboard(
    invoice: PaymosCheckoutKeyboardInvoiceInput,
    options?: Omit<PaymosCheckoutKeyboardOptions, "extraRows">,
  ): PaymosCheckoutKeyboardMarkup;
  createCheckoutKeyboard(
    invoice: PaymosCheckoutKeyboardInvoiceInput,
    options: PaymosCheckoutKeyboardOptions,
  ): PaymosInlineKeyboardMarkup;
  formatInvoiceSummary(invoice: PaymosInvoiceState, options?: PaymosInvoiceSummaryOptions): string;
  formatProblemMessage(error: unknown, options?: PaymosProblemMessageOptions): string;
}

/**
 * grammY v1 Context Flavor adding `ctx.paymos`.
 *
 * Works with both grammY context composition idioms:
 * - `type MyContext = PaymosFlavor<Context>;`
 * - `type MyContext = Context & PaymosFlavor;`
 */
export type PaymosFlavor<C extends object = object> = C & {
  paymos: PaymosContextApi;
};

/** Structural grammY v1 middleware function returned by {@link paymosPlugin}. */
export type PaymosMiddlewareFn<C extends PaymosFlavor = PaymosFlavor> = (
  ctx: C,
  next: PaymosNextFunction,
) => Promise<void>;

export type PaymosPluginOptions =
  | PaymosClientOptions
  | {
      /** Pre-configured {@link PaymosClient} instance to share across bot updates. */
      readonly client: PaymosClient;
    };

const MAX_BUTTON_TEXT_LENGTH = 64;
const MAX_TELEGRAM_CALLBACK_BYTES = 64;
const MAX_TELEGRAM_MESSAGE_LENGTH = 4_096;
const MAX_EXTRA_ROWS = 16;
const MAX_BUTTONS_PER_ROW = 8;

const STATUS_LABELS: Readonly<Record<PaymosInvoiceStatus, string>> = Object.freeze({
  awaiting_client: "Awaiting currency selection",
  awaiting_payment: "Awaiting payment",
  confirming: "Confirming on-chain",
  underpaid_waiting: "Partially paid (awaiting balance)",
  paid: "Paid",
  paid_over: "Paid (overpaid)",
  underpaid: "Underpaid (expired)",
  expired: "Expired",
  cancelled: "Cancelled",
});

function validateButtonText(rawText: string, fallback: string): string {
  if (
    typeof rawText !== "string" ||
    containsControlChar(rawText) ||
    containsLoneSurrogate(rawText) ||
    containsSecretOrCredential(rawText)
  ) {
    throw new RangeError(
      "Inline keyboard button text must be a clean UTF-8 string without controls or credentials.",
    );
  }
  const trimmed = rawText.trim();
  if (trimmed.length === 0) {
    return fallback;
  }
  if ([...trimmed].length > MAX_BUTTON_TEXT_LENGTH) {
    throw new RangeError(
      `Inline keyboard button text must not exceed ${MAX_BUTTON_TEXT_LENGTH} characters.`,
    );
  }
  return trimmed;
}

function validateExtraButton(btn: unknown): PaymosInlineKeyboardButton {
  if (!btn || typeof btn !== "object" || Array.isArray(btn)) {
    throw new RangeError("Inline keyboard extra button must be a plain object.");
  }
  const rec = btn as Record<string, unknown>;
  if (typeof rec.text !== "string") {
    throw new RangeError("Inline keyboard button requires string text.");
  }
  const text = validateButtonText(rec.text, "");
  if (text.length === 0) {
    throw new RangeError("Inline keyboard button text must be non-empty.");
  }

  const hasUrl = rec.url !== undefined;
  const hasCallback = rec.callback_data !== undefined;
  if (hasUrl === hasCallback) {
    throw new RangeError(
      "Inline keyboard extra button must specify exactly one of url or callback_data.",
    );
  }

  if (hasUrl) {
    if (
      typeof rec.url !== "string" ||
      rec.url.length === 0 ||
      rec.url.length > 2_048 ||
      !rec.url.startsWith("https://") ||
      rec.url.includes("\\") ||
      /\s/.test(rec.url) ||
      containsControlChar(rec.url) ||
      containsLoneSurrogate(rec.url) ||
      containsSecretOrCredential(rec.url)
    ) {
      throw new RangeError(
        'Inline keyboard extra URL button must be a clean "https://" URL without whitespace, controls, or credentials.',
      );
    }
    const afterScheme = rec.url.slice("https://".length);
    const authority = afterScheme.split(/[/?#]/, 1)[0] ?? "";
    if (authority.length === 0 || authority.includes("@")) {
      throw new RangeError(
        'Inline keyboard extra URL button must have a non-empty authority without userinfo ("@").',
      );
    }
    let parsed: URL;
    try {
      parsed = new URL(rec.url);
    } catch {
      throw new RangeError("Inline keyboard extra URL button is malformed.");
    }
    if (
      parsed.protocol !== "https:" ||
      parsed.hostname.length === 0 ||
      parsed.username !== "" ||
      parsed.password !== ""
    ) {
      throw new RangeError('Inline keyboard extra URL button must use "https://" without userinfo.');
    }
    const canonical = parsed.toString();
    if (containsSecretOrCredential(canonical)) {
      throw new RangeError("Inline keyboard extra URL button must not contain credentials.");
    }
    return { text, url: canonical };
  }

  if (
    typeof rec.callback_data !== "string" ||
    rec.callback_data.length === 0 ||
    containsControlChar(rec.callback_data) ||
    containsLoneSurrogate(rec.callback_data) ||
    containsAnchoredSecretPrefix(rec.callback_data) ||
    containsSecretOrCredential(rec.callback_data)
  ) {
    throw new RangeError(
      "Inline keyboard callback_data must be a non-empty clean string without controls or credentials.",
    );
  }
  if (Buffer.byteLength(rec.callback_data, "utf8") > MAX_TELEGRAM_CALLBACK_BYTES) {
    throw new RangeError(
      `Telegram Bot API callback_data must not exceed ${MAX_TELEGRAM_CALLBACK_BYTES} UTF-8 bytes.`,
    );
  }
  return { text, callback_data: rec.callback_data };
}

/**
 * Builds a pure Telegram `InlineKeyboardMarkup` (`{ inline_keyboard: [[{ text, url }]] }`)
 * strictly fail-closed validated against the Paymos Hosted Checkout URL allowlist bound to
 * `invoice.invoice_id`:
 * - `https://checkout.paymos.io/invoice/{invoice_id}`
 * - `https://pay.paymos.io/i/{invoice_id}`
 *
 * Rejects `javascript:`, `data:`, `http:`, protocol-relative (`//evil.com`), backslash tricks
 * (`/\evil.com`), query/fragment/userinfo/port/percent-encoding/traversal, unknown hosts,
 * and mismatched `invoice_id`s.
 */
export function createPaymosCheckoutKeyboard(
  invoice: PaymosCheckoutKeyboardInvoiceInput,
  options?: Omit<PaymosCheckoutKeyboardOptions, "extraRows">,
): PaymosCheckoutKeyboardMarkup;
export function createPaymosCheckoutKeyboard(
  invoice: PaymosCheckoutKeyboardInvoiceInput,
  options: PaymosCheckoutKeyboardOptions,
): PaymosInlineKeyboardMarkup;
export function createPaymosCheckoutKeyboard(
  invoice: PaymosCheckoutKeyboardInvoiceInput,
  options?: PaymosCheckoutKeyboardOptions,
): PaymosInlineKeyboardMarkup {
  if (!invoice || typeof invoice !== "object" || Array.isArray(invoice)) {
    throw new RangeError("createPaymosCheckoutKeyboard requires an invoice object.");
  }

  const invoiceId = assertValidInvoiceId(invoice.invoice_id);
  const preferShort = options?.preferShortUrl === true;
  const rawUrl = preferShort
    ? invoice.payment_url ?? invoice.hosted_checkout_url
    : invoice.hosted_checkout_url ?? invoice.payment_url;

  const validated = assertCheckoutUrl(rawUrl, invoiceId);

  const defaultLabel =
    typeof invoice.amount === "string" &&
    invoice.amount.length > 0 &&
    typeof invoice.currency === "string" &&
    invoice.currency.length > 0
      ? `Pay ${invoice.amount} ${invoice.currency}`
      : "Pay with Paymos";

  const buttonText =
    options?.buttonText !== undefined
      ? validateButtonText(options.buttonText, "Pay with Paymos")
      : validateButtonText(defaultLabel, "Pay with Paymos");

  const primaryRow: PaymosInlineKeyboardButton[] = [{ text: buttonText, url: validated.url }];
  const rows: PaymosInlineKeyboardButton[][] = [primaryRow];

  if (options?.extraRows !== undefined) {
    if (!Array.isArray(options.extraRows) || options.extraRows.length > MAX_EXTRA_ROWS) {
      throw new RangeError(`extraRows must be an array of at most ${MAX_EXTRA_ROWS} button rows.`);
    }
    for (const rawRow of options.extraRows) {
      if (!Array.isArray(rawRow) || rawRow.length === 0 || rawRow.length > MAX_BUTTONS_PER_ROW) {
        throw new RangeError(
          `Each extraRows entry must contain between 1 and ${MAX_BUTTONS_PER_ROW} buttons.`,
        );
      }
      rows.push(rawRow.map((btn) => validateExtraButton(btn)));
    }
  }

  return { inline_keyboard: rows };
}

function cleanTelegramSummaryField(raw: unknown): string {
  if (typeof raw !== "string" || raw.length === 0) return "";
  return sanitizeForDisplay(redactSecrets(raw)).replace(/[\r\n]+/g, " ").trim();
}

/**
 * Formats a Telegram-safe plain-text summary of a {@link PaymosInvoiceState}
 * (strictly secret-scrubbed, newline-spoof-safe, control-scrubbed, bounded to `<= 4096` chars,
 * and re-validating any checkout URL against the Paymos allowlist).
 */
export function formatPaymosInvoiceSummary(
  invoice: PaymosInvoiceState,
  options?: PaymosInvoiceSummaryOptions,
): string {
  if (!invoice || typeof invoice !== "object" || Array.isArray(invoice)) {
    throw new RangeError("formatPaymosInvoiceSummary requires a PaymosInvoiceState object.");
  }

  const maxLength = options?.maxLength ?? 1_024;
  if (!Number.isSafeInteger(maxLength) || maxLength < 64 || maxLength > MAX_TELEGRAM_MESSAGE_LENGTH) {
    throw new RangeError(
      `maxLength must be an integer between 64 and ${MAX_TELEGRAM_MESSAGE_LENGTH}.`,
    );
  }

  const invoiceId = cleanTelegramSummaryField(assertValidInvoiceId(invoice.invoice_id));
  const rawStatusLabel =
    typeof invoice.status === "string" &&
    Object.prototype.hasOwnProperty.call(STATUS_LABELS, invoice.status)
      ? STATUS_LABELS[invoice.status as PaymosInvoiceStatus]
      : typeof invoice.status === "string"
        ? invoice.status
        : "unknown";
  const statusLabel = cleanTelegramSummaryField(rawStatusLabel) || "unknown";
  const lateTag = invoice.paid_late_at !== undefined ? " (late payment received)" : "";
  const envPrefix = invoice.is_test === true ? "[SANDBOX] " : "";

  const lines: string[] = [
    `${envPrefix}Invoice ${invoiceId}`,
    `Status: ${statusLabel}${lateTag}`,
  ];

  const safeAmount = cleanTelegramSummaryField(invoice.amount);
  const safeCurrency = cleanTelegramSummaryField(invoice.currency);
  if (safeAmount.length > 0 && safeCurrency.length > 0) {
    lines.push(`Amount: ${safeAmount} ${safeCurrency}`);
  }

  if (options?.includeOrderId !== false && typeof invoice.external_order_id === "string") {
    const safeOrderId = cleanTelegramSummaryField(invoice.external_order_id);
    if (safeOrderId.length > 0) {
      lines.push(`Order: ${safeOrderId}`);
    }
  }

  if (options?.includeNetwork !== false && invoice.payment !== undefined) {
    const net = invoice.payment.network;
    const rawNetLabel =
      typeof net === "string" &&
      Object.prototype.hasOwnProperty.call(PAYMOS_NETWORK_DISPLAY_NAMES, net)
        ? PAYMOS_NETWORK_DISPLAY_NAMES[net as PaymosDepositNetwork]
        : net;
    const netLabel = cleanTelegramSummaryField(rawNetLabel);
    const safeExpected = cleanTelegramSummaryField(invoice.payment.expected);
    const safePayCurrency = cleanTelegramSummaryField(invoice.payment.currency);
    if (safeExpected.length > 0 && safePayCurrency.length > 0) {
      const dueStr = `${safeExpected} ${safePayCurrency}`;
      lines.push(netLabel.length > 0 ? `Pay: ${dueStr} on ${netLabel}` : `Pay: ${dueStr}`);
    } else if (netLabel.length > 0) {
      lines.push(`Network: ${netLabel}`);
    }
    const safeAddress = cleanTelegramSummaryField(invoice.payment.address);
    if (safeAddress.length > 0) {
      lines.push(`Address: ${safeAddress}`);
    }
  }

  if (options?.includeCheckoutUrl === true) {
    const rawUrl = invoice.hosted_checkout_url ?? invoice.payment_url;
    if (rawUrl !== undefined) {
      const checked = validatePaymosCheckoutUrl(rawUrl, invoiceId);
      if (checked.valid) {
        lines.push(`Checkout: ${checked.url}`);
      }
    }
  }

  // Final defense-in-depth secret redaction across assembled multiline summary.
  const scrubbedLines = redactSecrets(lines.join("\n"))
    .split("\n")
    .map((line) => sanitizeForDisplay(line));
  const joined = scrubbedLines.join("\n");
  if (joined.length <= maxLength) {
    return joined;
  }
  return joined.slice(0, Math.max(0, maxLength - 3)).trimEnd() + "...";
}

function isProblemDetailsLike(value: unknown): value is ProblemDetailsData & {
  readonly retryAfterSeconds?: unknown;
} {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const rec = value as Record<string, unknown>;
  return (
    typeof rec.status === "number" &&
    Number.isInteger(rec.status) &&
    rec.status >= 100 &&
    rec.status <= 599 &&
    typeof rec.title === "string" &&
    typeof rec.detail === "string"
  );
}

/**
 * Formats any Paymos API error, RFC 9457 `ProblemDetails`, or unexpected exception into a
 * concise, secret-scrubbed, control-scrubbed Telegram-safe message.
 */
export function formatPaymosProblemMessage(
  error: unknown,
  options?: PaymosProblemMessageOptions,
): string {
  const maxLength = options?.maxLength ?? 512;
  if (!Number.isSafeInteger(maxLength) || maxLength < 64 || maxLength > MAX_TELEGRAM_MESSAGE_LENGTH) {
    throw new RangeError(
      `maxLength must be an integer between 64 and ${MAX_TELEGRAM_MESSAGE_LENGTH}.`,
    );
  }
  const prefix =
    options?.prefix !== undefined
      ? sanitizeForDisplay(options.prefix) || "Payment request failed"
      : "Payment request failed";

  let summary: PaymosProblemSummary;
  if (error instanceof PaymosHttpError) {
    summary = error.toProblemSummary();
  } else if (isProblemDetailsLike(error)) {
    const retryAfterSeconds =
      typeof error.retryAfterSeconds === "number" &&
      Number.isSafeInteger(error.retryAfterSeconds) &&
      error.retryAfterSeconds > 0 &&
      error.retryAfterSeconds <= 86_400
        ? error.retryAfterSeconds
        : undefined;
    summary = Object.freeze({
      status: error.status,
      code: typeof error.code === "string" ? error.code : "http_error",
      title: sanitizeForDisplay(error.title) || "Error",
      detail: sanitizeForDisplay(error.detail) || "Request failed.",
      ...(retryAfterSeconds !== undefined ? { retryAfterSeconds } : {}),
    });
  } else {
    summary = toPaymosProblemSummary(error);
  }

  const parts: string[] = [`${prefix} (HTTP ${summary.status}): ${summary.detail}`];
  if (summary.retryAfterSeconds !== undefined && summary.retryAfterSeconds > 0) {
    parts.push(`Please retry after ${summary.retryAfterSeconds}s.`);
  }

  return redactAndTruncate(parts.join(" "), maxLength);
}

function createPaymosContextApi(client: PaymosClient): PaymosContextApi {
  return Object.freeze({
    client,
    environment: client.environment,
    isTest: client.isTest,
    createInvoice: (input: CreatePaymosInvoiceInput) => client.createInvoice(input),
    getInvoice: (invoiceId: string) => client.getInvoice(invoiceId),
    confirmInvoicePayment: (invoiceId: string, payload: ConfirmPaymosInvoicePaymentInput) =>
      client.confirmInvoicePayment(invoiceId, payload),
    cancelInvoice: (invoiceId: string, reason: string) => client.cancelInvoice(invoiceId, reason),
    listInvoices: (query?: ListPaymosInvoicesQuery) => client.listInvoices(query),
    createPaymentChannel: (input: CreatePaymosPaymentChannelInput) =>
      client.createPaymentChannel(input),
    getPaymentChannel: (channelId: string) => client.getPaymentChannel(channelId),
    listPaymentChannels: (query?: ListPaymosPaymentChannelsQuery) =>
      client.listPaymentChannels(query),
    listPaymentChannelDeposits: (query?: ListPaymosPaymentChannelDepositsQuery) =>
      client.listPaymentChannelDeposits(query),
    getPaymentChannelDeposit: (depositId: string) => client.getPaymentChannelDeposit(depositId),
    createRefund: (input: CreatePaymosRefundInput) => client.createRefund(input),
    getRefund: (refundId: string) => client.getRefund(refundId),
    listRefunds: (query?: ListPaymosRefundsQuery) => client.listRefunds(query),
    getBalances: () => client.getBalances(),
    getTime: () => client.getTime(),
    createWithdrawal: (input: CreatePaymosWithdrawalInput) => client.createWithdrawal(input),
    getWithdrawal: (withdrawalId: string) => client.getWithdrawal(withdrawalId),
    listWithdrawals: (query?: ListPaymosWithdrawalsQuery) => client.listWithdrawals(query),
    cancelWithdrawal: (withdrawalId: string, reason: string) =>
      client.cancelWithdrawal(withdrawalId, reason),
    createCheckoutKeyboard: createPaymosCheckoutKeyboard,
    formatInvoiceSummary: formatPaymosInvoiceSummary,
    formatProblemMessage: formatPaymosProblemMessage,
  });
}

/**
 * Creates a grammY v1 middleware plugin attaching `ctx.paymos` to every update context.
 *
 * Validates credentials, environment isolation (`live` vs `sandbox`), and API host lock
 * eagerly when registered with `bot.use(paymosPlugin(...))`.
 */
export function paymosPlugin<C extends PaymosFlavor = PaymosFlavor>(
  options: PaymosPluginOptions,
): PaymosMiddlewareFn<C> {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("paymosPlugin requires a PaymosClientOptions object or { client }.");
  }

  let client: PaymosClient;
  if ("client" in options && options.client !== undefined) {
    if (!(options.client instanceof PaymosClient)) {
      throw new TypeError("paymosPlugin options.client must be a PaymosClient instance.");
    }
    client = options.client;
  } else {
    client = new PaymosClient(options as PaymosClientOptions);
  }

  const contextApi = createPaymosContextApi(client);

  return async (ctx: C, next: PaymosNextFunction): Promise<void> => {
    if (!ctx || typeof ctx !== "object") {
      throw new TypeError("grammY context must be an object.");
    }
    ctx.paymos = contextApi;
    await next();
  };
}
