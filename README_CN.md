# oapivet

零依赖的 OpenAPI 3.x 安全（OWASP API Top 10）与 SDK/AI 工具代码生成卫生静态审计 CLI —— 单一 Go 二进制，原生支持 YAML 与 JSON 行号追踪，内置 Table / JSON / SARIF 2.1.0 输出。

[English Documentation](./README.md)

## 核心特性

- **14 条 OWASP API 安全与工程卫生规则（`OA001`–`OA014`）**：覆盖 `example`/`default` 硬编码密钥、明文 `http://` 服务地址、Query 参数传 API Key、HTTP Basic 认证、无鉴权端点、已废弃 OAuth2 `implicit`/`password` 流程、缺失 `401`/`403`/`429` 响应、`additionalProperties: true`、无界字符串/数组以及缺失或重复 `operationId`。
- **原生 YAML 与 JSON 行号解析器**：无需任何第三方依赖，精准定位 `.yaml` / `.yml` / `.json` 规范中的违规行号。
- **CI 原生输出**：支持人类可读表格、JSON 以及 **GitHub Code Scanning SARIF 2.1.0**，可通过 `--fail-on` 灵活配置门禁阈值。
- **灵活抑制机制**：支持行内 `# oapivet:ignore=OA002`、文件级 `# oapivet:ignore-file=OA011` 与命令行 `--ignore`。
- **零外部依赖**：纯 Go 1.22+ 标准库实现，一行命令安装，毫秒级执行。

## 一键安装

```bash
go install github.com/zhaizhoux/oapivet@latest
```

无需准备规范文件，直接运行内置示例：

```bash
oapivet --demo
```

## 快速上手

```bash
# 递归审计当前仓库中的所有 OpenAPI / Swagger 规范
oapivet .

# 审计指定 YAML / JSON 文件或从标准输入读取
oapivet openapi.yaml docs/billing.openapi.json
cat openapi.yaml | oapivet -

# 输出 SARIF 2.1.0 供 GitHub Code Scanning 上传，仅在 critical 级别失败
oapivet --format sarif --fail-on critical . > oapivet.sarif

# 忽略内部服务的 429 限流响应规则
oapivet --ignore OA011 .
```

## 真实运行输出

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

## 许可证

[MIT](./LICENSE)
