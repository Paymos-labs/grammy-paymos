import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildCanonicalQuery,
  computeBodyHash,
  formatMinorAmount,
  getPaymosAssetClass,
  getPaymosNetworkChainId,
  isAssetCompatibleWithNetwork,
  isValidPaymosChainId,
  PAYMOS_API_BASE_URL,
  PAYMOS_ASSET_DECIMALS,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_NETWORK_CHAIN_IDS,
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_TESTNET_CHAIN_IDS,
  PAYMOS_USER_AGENT,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_WITHDRAWAL_STATUSES,
  PaymosMerchantSigner,
  parseProblemDetails,
  signPaymosRequest,
  validateDestinationAddress,
  validatePaymosCheckoutUrl,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../dist/esm/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CONTRACT_PATH = join(__dirname, "fixtures", "contract.json");
const CANONICAL_CONTRACT_SHA256 =
  "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

const contractText = readFileSync(CONTRACT_PATH, "utf8");
const contractNormalizedBytes = Buffer.from(contractText.replace(/\r\n/g, "\n"), "utf8");
const contract = JSON.parse(contractText);

function readPath(obj, pathSegments) {
  let cur = obj;
  for (const seg of pathSegments) {
    assert.ok(cur && typeof cur === "object", `Expected object at ${seg}`);
    cur = cur[seg];
  }
  return cur;
}

describe("Canonical contract.json conformance", () => {
  it("pins contract.json SHA-256 byte-for-byte", () => {
    const actualHash = createHash("sha256").update(contractNormalizedBytes).digest("hex");
    assert.equal(actualHash, CANONICAL_CONTRACT_SHA256);
    assert.equal(PAYMOS_API_BASE_URL, contract.base_url);
    assert.ok(PAYMOS_USER_AGENT.startsWith(contract.user_agent_prefix));
  });

  it("passes post_signing canonical vector", () => {
    const v = contract.vectors.post_signing;
    assert.equal(computeBodyHash(v.body), v.body_sha256);
    const signed = signPaymosRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      method: v.method,
      path: v.path,
      body: v.body,
      timestamp: Number(v.timestamp),
    });
    assert.equal(signed.signature, v.signature);
    assert.equal(signed.authorization, v.authorization);
    assert.equal(signed.headers["X-Request-Timestamp"], v.timestamp);
    assert.equal(signed.headers.Authorization, v.authorization);
  });

  it("passes post_empty_body_signing canonical vector (empty string body hash, never sha256(''))", () => {
    const v = contract.vectors.post_empty_body_signing;
    assert.equal(computeBodyHash(v.body), "");
    const signer = new PaymosMerchantSigner({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
    });
    const signed = signer.sign({
      method: v.method,
      path: v.path,
      body: "",
      timestamp: Number(v.timestamp),
    });
    assert.equal(signed.bodyHash, "");
    assert.equal(signed.signature, v.signature);
    assert.equal(signed.authorization, v.authorization);
  });

  it("passes get_query_signing canonical vector with RFC 3986 sorted repeated params", () => {
    const v = contract.vectors.get_query_signing;
    const canonical = buildCanonicalQuery([
      ["status", "paid_over"],
      ["project_id", "prj/a"],
      ["limit", "50"],
      ["status", "paid"],
    ]);
    assert.equal(canonical, v.query);
    const signed = signPaymosRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      method: v.method,
      path: v.path,
      query: [
        ["status", "paid_over"],
        ["project_id", "prj/a"],
        ["limit", "50"],
        ["status", "paid"],
      ],
      timestamp: Number(v.timestamp),
    });
    assert.equal(signed.query, v.query);
    assert.equal(signed.signature, v.signature);
  });

  it("passes canonical webhook multi-v1 signature vector", () => {
    const v = contract.vectors.webhook;
    const res = verifyPaymosWebhookSignature({
      secret: v.secret,
      signatureHeader: v.header,
      rawBody: v.raw_body,
      nowSeconds: v.now,
      toleranceSeconds: v.tolerance_seconds,
    });
    assert.equal(res.valid, true);
    assert.equal(res.timestamp, v.timestamp);
    assert.equal(res.matchedSecretIndex, 0);

    const verified = verifyPaymosWebhook({
      secret: v.secret,
      signatureHeader: v.header,
      rawBody: v.raw_body,
      nowSeconds: v.now,
      toleranceSeconds: v.tolerance_seconds,
    });
    assert.equal(verified.ok, true);
    assert.equal(verified.event.event_id, "evt_123");
    assert.equal(verified.event.event_type, "invoice.paid");
  });

  it("verifies all 16 synthetic TON webhook vectors (raw, friendly, v1, v2)", () => {
    const ton = contract.vectors.ton_webhooks;
    assert.ok(ton.vectors.length >= 12);
    for (const vec of ton.vectors) {
      const verified = verifyPaymosWebhook({
        secret: ton.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: ton.now,
        toleranceSeconds: 300,
      });
      assert.equal(verified.ok, true, `TON vector ${vec.name} must verify`);
      assert.equal(verified.event.event_id, vec.event_id);
      assert.equal(verified.event.event_type, vec.event_type);
      assert.equal(verified.event.version, vec.version);
      for (const exp of vec.expect) {
        assert.deepEqual(
          readPath(verified.event.data, exp.path),
          exp.value,
          `TON vector ${vec.name} path ${exp.path.join(".")}`,
        );
      }
    }
  });

  it("parses RFC 9457 flat and multi-error ProblemDetails vectors", () => {
    const flat = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
    assert.equal(flat.status, 409);
    assert.equal(flat.code, "conflict");
    assert.equal(flat.field, "client_request_id");

    const multi = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.multi));
    assert.equal(multi.status, 400);
    assert.equal(multi.code, "validation_failed");
    assert.equal(multi.errors?.length, 1);
    assert.equal(multi.errors?.at(0)?.field, "address");
  });
});

describe("Paymos Catalog & Cryptographic Validators", () => {
  it("enforces exact asset separation (4 stablecoins 2dp vs gold-backed XAUT 6dp, 45 fiats)", () => {
    assert.deepEqual([...PAYMOS_STABLECOINS], ["USDT", "USDC", "USD1", "DAI"]);
    assert.deepEqual([...PAYMOS_GOLD_BACKED_ASSETS], ["XAUT"]);
    assert.equal(PAYMOS_CRYPTO_ASSETS.length, 5);
    assert.equal(PAYMOS_ASSET_DECIMALS.USDT, 2);
    assert.equal(PAYMOS_ASSET_DECIMALS.XAUT, 6);
    assert.equal(getPaymosAssetClass("USDT"), "stablecoin");
    assert.equal(getPaymosAssetClass("XAUT"), "gold_backed");
    assert.equal(getPaymosAssetClass("USD"), "fiat");
    assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
    assert.equal(PAYMOS_INVOICE_STATUSES.length, 9);
    assert.equal(PAYMOS_WITHDRAWAL_STATUSES.length, 7);
    assert.deepEqual([...PAYMOS_PAYMENT_CHANNEL_STATUSES], ["active", "blocked", "provisioning"]);
    assert.equal(PAYMOS_WEBHOOK_EVENTS.length, 18);
  });

  it("enforces 13 deposit networks vs 11 withdrawal networks and exact chain IDs incl. TON_TESTNET=-3", () => {
    assert.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
    assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
    assert.deepEqual([...PAYMOS_DEPOSIT_ONLY_NETWORKS], ["NEAR", "SUI"]);

    assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TRC20, 728126428);
    assert.equal(PAYMOS_NETWORK_CHAIN_IDS.SOL, -2);
    assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TON, -239);
    assert.equal(PAYMOS_NETWORK_CHAIN_IDS.NEAR, -15);
    assert.equal(PAYMOS_NETWORK_CHAIN_IDS.SUI, -21);
    assert.equal(PAYMOS_TESTNET_CHAIN_IDS.TON_TESTNET, -3);

    assert.equal(getPaymosNetworkChainId("TRC20"), 728126428);
    assert.equal(isValidPaymosChainId(728126428, false), true);
    assert.equal(isValidPaymosChainId(-239, false), true);
    assert.equal(isValidPaymosChainId(-2, false), true);
    assert.equal(isValidPaymosChainId(-15, false), true);
    assert.equal(isValidPaymosChainId(-21, false), true);

    // TON_TESTNET (-3) MUST be rejected on live (is_test=false) and accepted ONLY on sandbox (is_test=true)
    assert.equal(isValidPaymosChainId(-3, false), false);
    assert.equal(isValidPaymosChainId(-3), false);
    assert.equal(isValidPaymosChainId(-3, true), true);

    // Asset/network compatibility
    assert.equal(isAssetCompatibleWithNetwork("XAUT", "ERC20", "deposit"), true);
    assert.equal(isAssetCompatibleWithNetwork("XAUT", "TRC20", "deposit"), false);
    assert.equal(isAssetCompatibleWithNetwork("USDT", "NEAR", "deposit"), true);
    assert.equal(isAssetCompatibleWithNetwork("USDT", "NEAR", "withdrawal"), false);
    assert.equal(isAssetCompatibleWithNetwork("USDC", "SUI", "deposit"), true);
    assert.equal(isAssetCompatibleWithNetwork("USDC", "SUI", "withdrawal"), false);
  });

  it("validates TRON Base58Check (0x41 + 25B + SHA-256d), TON raw/friendly CRC16, SOL Base58, EVM", () => {
    // Valid mainnet TRON USDT contract address (known valid Base58Check with 0x41 prefix)
    assert.equal(
      validateDestinationAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRC20").valid,
      true,
    );
    // Corrupted TRON checksum (last char flipped) MUST fail
    assert.equal(
      validateDestinationAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u", "TRC20").valid,
      false,
    );
    // Valid TON raw & mainnet friendly addresses from contract.json
    assert.equal(
      validateDestinationAddress(
        "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
        "TON",
      ).valid,
      true,
    );
    assert.equal(
      validateDestinationAddress("UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA", "TON").valid,
      true,
    );
    assert.equal(
      validateDestinationAddress("EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs", "TON").valid,
      true,
    );
    // Corrupted TON CRC16 checksum MUST fail
    assert.equal(
      validateDestinationAddress("UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwB", "TON").valid,
      false,
    );
    // Valid EVM & SOL
    assert.equal(
      validateDestinationAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7", "ERC20").valid,
      true,
    );
    assert.equal(validateDestinationAddress("0x1234", "ERC20").valid, false);
    assert.equal(
      validateDestinationAddress("Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", "SOL").valid,
      true,
    );
    assert.equal(validateDestinationAddress("not-a-solana-addr-0OIl", "SOL").valid, false);
  });

  it("formats exact minor units for 0dp, 2dp, 3dp, and 6dp assets", () => {
    assert.equal(formatMinorAmount(1050n, "USD"), "10.50");
    assert.equal(formatMinorAmount(1500, "JPY"), "1500");
    assert.equal(formatMinorAmount("12345", "KWD"), "12.345");
    assert.equal(formatMinorAmount(1_000_000n, "XAUT"), "1.000000");
    assert.equal(formatMinorAmount(0n, "USDT"), "0.00");
  });

  it("strictly allowlists Paymos Hosted Checkout URLs bound to invoice_id", () => {
    assert.equal(
      validatePaymosCheckoutUrl("https://checkout.paymos.io/invoice/inv_123", "inv_123").valid,
      true,
    );
    assert.equal(
      validatePaymosCheckoutUrl("https://pay.paymos.io/i/inv_123", "inv_123").valid,
      true,
    );
    for (const bad of [
      "https://checkout.paymos.io/invoice/inv_other",
      "https://pay.paymos.io/i/inv_123?redirect=https://evil.test",
      "https://pay.paymos.io/i/inv_123#frag",
      "http://pay.paymos.io/i/inv_123",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "//evil.test/i/inv_123",
      "/\\evil.test/i/inv_123",
      "https://checkout.paymos.io:443/invoice/inv_123",
      "https://user@checkout.paymos.io/invoice/inv_123",
      "https://checkout.paymos.io/invoice/inv_123%2f..%2fevil",
    ]) {
      assert.equal(
        validatePaymosCheckoutUrl(bad, "inv_123").valid,
        false,
        `URL must be rejected: ${bad}`,
      );
    }
  });
});
