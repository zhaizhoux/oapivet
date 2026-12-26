# oapivet

Zero-dependency OpenAPI 3.x static security (OWASP API Top 10) and SDK/AI-tool hygiene linter — single Go binary, YAML & JSON native with exact line numbers, Table / JSON / SARIF 2.1.0 output.

[中文文档](./README_CN.md)

## Features

- **14 OWASP API Security & codegen hygiene rules (`OA001`–`OA014`)**: detects hardcoded credentials in `example`/`default`, cleartext `http://` servers, API keys in URL query strings, HTTP Basic auth, unauthenticated endpoints, deprecated OAuth2 `implicit`/`password` flows, missing `401`/`403`/`429` responses, `additionalProperties: true`, unbounded strings/arrays, and missing/duplicate `operationId`.
- **Native YAML & JSON parser with exact 1-based line numbers**: audits both `.yaml`/`.yml` and `.json` OpenAPI 3.0/3.1 specs without external dependencies.
- **CI-native output**: human-readable Table, machine-readable JSON, and **SARIF 2.1.0** for GitHub Code Scanning with `--fail-on` severity gates.
- **Flexible suppressions**: silence intentional exceptions with `# oapivet:ignore=OA002`, `# oapivet:ignore-file=OA011`, or `--ignore OA011,OA014`.
- **Zero external dependencies**: pure Go 1.22+ standard library, instant startup, one-command install.

## Install

```bash
go install github.com/zhaizhoux/oapivet@latest
```

Try it immediately on the built-in vulnerable OpenAPI sample:

```bash
oapivet --demo
```

## Quick Start

```bash
# Recursively audit OpenAPI / Swagger specs in the current repository
oapivet .

# Audit specific YAML or JSON specs, or read from stdin
oapivet openapi.yaml docs/billing.openapi.json
cat openapi.yaml | oapivet -

# Emit SARIF 2.1.0 for GitHub Code Scanning and fail on critical findings
oapivet --format sarif --fail-on critical . > oapivet.sarif

# Ignore rate-limit response rule for internal services
oapivet --ignore OA011 .
```

## Real CLI Output

```text
$ oapivet --demo
SEV      RULE   LOCATION                   SCOPE                  MESSAGE
--------------------------------------------------------------------------------------------------------
CRITICAL OA002  demo/openapi.yaml:6        servers[0]             server URL "http://api.payments.example.com/v1" uses insecure cleartext http://
         fix: Use https:// for all non-local server URLs.
CRITICAL OA003  demo/openapi.yaml:11       securitySchemes.Query… security scheme "QueryApiKey" sends API key in URL query string
         fix: Move API keys and tokens to the Authorization or custom request header (in: header).
CRITICAL OA004  demo/openapi.yaml:15       securitySchemes.Basic… security scheme "BasicAuth" uses insecure HTTP Basic authentication
         fix: Use short-lived Bearer tokens (OAuth2 / OIDC) or mTLS instead of HTTP Basic authentication.
HIGH     OA008  demo/openapi.yaml:19       schemas.TransferReque… schema sets additionalProperties: true, permitting unconstrained extra fields
         fix: Set additionalProperties: false (or specify a typed schema map) on request object schemas.
MEDIUM   OA009  demo/openapi.yaml:22       schemas.TransferReque… string property "memo" omits maxLength bound
         fix: Add an explicit maxLength constraint (or use enum / pattern / bounded format).
CRITICAL OA001  demo/openapi.yaml:26       schemas.TransferReque… secret-like field "api_key" contains a hardcoded example/default value
         fix: Replace literal credentials with non-sensitive placeholders (e.g. '<your-api-key>') or omit the example/default.
MEDIUM   OA010  demo/openapi.yaml:28       schemas.TransferReque… array property "recipients" omits maxItems bound
         fix: Add a reasonable maxItems bound to array schemas.
HIGH     OA005  demo/openapi.yaml:35       POST /transfers        operation has no security requirement (neither global nor operation-level)
         fix: Declare a global security requirement or attach a security scheme to the operation.
MEDIUM   OA012  demo/openapi.yaml:35       POST /transfers        operation is missing operationId
         fix: Add a unique camelCase or snake_case operationId to every operation.
LOW      OA014  demo/openapi.yaml:35       POST /transfers        operation has neither summary nor description
         fix: Add a concise summary or description explaining what the operation does.
MEDIUM   OA011  demo/openapi.yaml:41       POST /transfers        operation omits 429 Too Many Requests rate-limit response
         fix: Document a 429 response (or suppress with # oapivet:ignore-file=OA011 for internal-only specs).

Summary: 11 finding(s) across 1 file(s), 1 operation(s) (critical=4, high=2, medium=4, low=1)
```

## Built-in Rules

| Rule | Severity | Title |
|------|----------|-------|
| `OA001` | CRITICAL | Hardcoded secret or credential in `example`/`default` |
| `OA002` | CRITICAL | Insecure cleartext `http://` server URL (non-localhost) |
| `OA003` | CRITICAL | API key or secret passed in URL query string (`in: query`) |
| `OA004` | CRITICAL | Insecure HTTP Basic authentication scheme |
| `OA005` | HIGH | Operation missing authentication security requirement |
| `OA006` | HIGH | Deprecated OAuth2 `implicit` or `password` flow (RFC 9700) |
| `OA007` | HIGH | Secured operation missing `401`/`403` error responses |
| `OA008` | HIGH | Unconstrained `additionalProperties: true` in request schema |
| `OA009` | MEDIUM | Unbounded `string` property or parameter (missing `maxLength`) |
| `OA010` | MEDIUM | Unbounded `array` schema (missing `maxItems`) |
| `OA011` | MEDIUM | Missing `429` Too Many Requests response |
| `OA012` | MEDIUM | Missing `operationId` |
| `OA013` | LOW | Duplicate `operationId` |
| `OA014` | LOW | Missing operation `summary` and `description` |

## Comparison

| Tool | Runtime / Deps | Built-in OWASP API Security Rules | Config Required | Recursive Repo Scan | SARIF 2.1.0 |
|------|----------------|-----------------------------------|-----------------|---------------------|-------------|
| **oapivet** | Single Go binary (0 deps) | Yes (14 rules out of the box) | None | Yes | Yes |
| Spectral | Node.js + npm tree | Requires custom ruleset | `.spectral.yaml` | Glob wrapper | Via plugin |
| vacuum | Go + heavy dependency tree | Style-first (Spectral rulesets) | Optional | Partial | Yes |

## Inline Suppression

```yaml
# oapivet:ignore-file=OA011
openapi: "3.1.0"
servers:
  # oapivet:ignore=OA002
  - url: http://internal.corp.example.com
```

## License

[MIT](./LICENSE)
