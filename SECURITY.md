# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Reporting a Vulnerability

Please report security vulnerabilities responsibly to **security@paymos.io**.
Do **not** open public GitHub issues for security bugs, credential leaks, or cryptographic verification bypasses.

Include:
- Affected version of `grammy-paymos` and Node.js / runtime version
- Minimal reproduction case (with synthetic test values only — never include live API keys, signing secrets, or webhook secrets)
- Potential impact and suggested remediation, if known

## Built-In Security Guarantees

- **Zero runtime dependencies**: uses only Node.js built-ins (`node:crypto`, `node:dns/promises`, `node:http`, `node:https`, `node:net`).
- **Strict host lock & DNS-pinned SSRF protection**: defaults exclusively to `https://api.paymos.io`, validates every resolved IPv4/IPv6 address against a full 32-bit/128-bit BigInt non-public CIDR denylist, pins the verified IP into socket connect, bans 3xx redirects, enforces wall-clock Slowloris deadlines, and caps upstream responses at 1 MiB.
- **Branchless constant-time dual-secret webhook HMAC-SHA256**: verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`), enforces strict HTTP framing (`405` before `413` before body read, Slowloris `408` with `Connection: close` flushed before socket destroy), environment isolation (`is_test`), two-stage TTL replay protection, and monotonic 9-state invoice lifecycle reconciliation.
- **Fail-closed Telegram Hosted Checkout URL validation**: `createPaymosCheckoutKeyboard` allows ONLY `https://checkout.paymos.io/invoice/{invoice_id}` and `https://pay.paymos.io/i/{invoice_id}` bound to `invoice.invoice_id`.
- **Linear-time `O(N)` secret redactor**: scrubs API keys, signing secrets, webhook secrets, authorization headers, URL userinfo, webhook signatures, ANSI/C1/nested-SGR evasion sequences, and recursive objects/Maps/Sets/Errors/URLs.
