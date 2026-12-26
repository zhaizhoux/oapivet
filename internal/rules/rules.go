package rules

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/zhaizhoux/oapivet/internal/spec"
)

// Severity represents finding criticality in ascending order.
type Severity int

const (
	SeverityLow Severity = iota + 1
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "critical"
	case SeverityHigh:
		return "high"
	case SeverityMedium:
		return "medium"
	case SeverityLow:
		return "low"
	default:
		return "unknown"
	}
}

// ParseSeverity converts a severity name into a Severity value.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return SeverityLow, true
	case "medium":
		return SeverityMedium, true
	case "high":
		return SeverityHigh, true
	case "critical":
		return SeverityCritical, true
	default:
		return 0, false
	}
}

// Rule describes one built-in oapivet rule.
type Rule struct {
	ID          string
	Severity    Severity
	Title       string
	Description string
	Remediation string
}

// Finding represents a single rule violation detected in an OpenAPI specification.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Severity    string   `json:"severity"`
	SeverityLvl Severity `json:"-"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Location    string   `json:"location,omitempty"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
}

// Catalog lists all 14 built-in oapivet rules (OA001-OA014).
var Catalog = []Rule{
	{
		ID:          "OA001",
		Severity:    SeverityCritical,
		Title:       "Hardcoded secret or credential in example/default",
		Description: "A secret-like field or parameter includes a literal credential in example or default, risking credential leaks in docs and SDKs.",
		Remediation: "Replace literal credentials with non-sensitive placeholders (e.g. '<your-api-key>') or omit the example/default.",
	},
	{
		ID:          "OA002",
		Severity:    SeverityCritical,
		Title:       "Insecure HTTP server URL",
		Description: "servers[].url uses unencrypted http:// for a non-localhost host, exposing tokens and payloads in transit.",
		Remediation: "Use https:// for all non-local server URLs.",
	},
	{
		ID:          "OA003",
		Severity:    SeverityCritical,
		Title:       "API key or secret passed in URL query string",
		Description: "Passing credentials in query parameters leaks secrets into access logs, browser history, proxies, and Referer headers.",
		Remediation: "Move API keys and tokens to the Authorization or custom request header (in: header).",
	},
	{
		ID:          "OA004",
		Severity:    SeverityCritical,
		Title:       "Insecure HTTP Basic authentication scheme",
		Description: "HTTP Basic auth transmits static base64-encoded credentials on every request without token expiration or scoping.",
		Remediation: "Use short-lived Bearer tokens (OAuth2 / OIDC) or mTLS instead of HTTP Basic authentication.",
	},
	{
		ID:          "OA005",
		Severity:    SeverityHigh,
		Title:       "Operation missing authentication security requirement",
		Description: "An operation has neither global nor operation-level security (or disables security via security: [] on a write method).",
		Remediation: "Declare a global security requirement or attach a security scheme to the operation.",
	},
	{
		ID:          "OA006",
		Severity:    SeverityHigh,
		Title:       "Deprecated OAuth2 implicit or password flow",
		Description: "OAuth2 implicit and resource-owner password flows are deprecated by RFC 9700 due to token leakage and credential exposure.",
		Remediation: "Use authorizationCode with PKCE or clientCredentials instead.",
	},
	{
		ID:          "OA007",
		Severity:    SeverityHigh,
		Title:       "Secured operation missing 401/403 error responses",
		Description: "A secured operation omits 401 and 403 responses, obscuring auth failure contracts for API clients and gateways.",
		Remediation: "Document 401 Unauthorized and/or 403 Forbidden (or a default error response) under responses.",
	},
	{
		ID:          "OA008",
		Severity:    SeverityHigh,
		Title:       "Unconstrained additionalProperties: true in request schema",
		Description: "Allowing arbitrary extra properties in request payloads increases mass-assignment / OWASP API3 BOPLA risk.",
		Remediation: "Set additionalProperties: false (or specify a typed schema map) on request object schemas.",
	},
	{
		ID:          "OA009",
		Severity:    SeverityMedium,
		Title:       "Unbounded string property or parameter",
		Description: "A free-form string schema omits maxLength, leaving endpoints vulnerable to oversized payload abuse (OWASP API4).",
		Remediation: "Add an explicit maxLength constraint (or use enum / pattern / bounded format).",
	},
	{
		ID:          "OA010",
		Severity:    SeverityMedium,
		Title:       "Unbounded array schema",
		Description: "An array schema omits maxItems, allowing unbounded list payloads (OWASP API4 Unrestricted Resource Consumption).",
		Remediation: "Add a reasonable maxItems bound to array schemas.",
	},
	{
		ID:          "OA011",
		Severity:    SeverityMedium,
		Title:       "Missing 429 Too Many Requests response",
		Description: "Operation omits a 429 response contract, indicating missing rate-limit documentation/enforcement (OWASP API4).",
		Remediation: "Document a 429 response (or suppress with # oapivet:ignore-file=OA011 for internal-only specs).",
	},
	{
		ID:          "OA012",
		Severity:    SeverityMedium,
		Title:       "Missing operationId",
		Description: "Operation omits operationId, breaking deterministic SDK generation, API gateway routing, and AI/MCP tool wrappers.",
		Remediation: "Add a unique camelCase or snake_case operationId to every operation.",
	},
	{
		ID:          "OA013",
		Severity:    SeverityLow,
		Title:       "Duplicate operationId",
		Description: "Two operations share the same operationId, causing collisions in generated clients and tool registries.",
		Remediation: "Ensure every operationId is unique across the entire OpenAPI specification.",
	},
	{
		ID:          "OA014",
		Severity:    SeverityLow,
		Title:       "Missing operation summary and description",
		Description: "Operation has neither summary nor description, degrading API docs and LLM/agent tool selection accuracy.",
		Remediation: "Add a concise summary or description explaining what the operation does.",
	},
}

var catalogByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Catalog))
	for _, r := range Catalog {
		m[r.ID] = r
	}
	return m
}()

// Options configures auditing behavior.
type Options struct {
	IgnoreRules map[string]bool
}

var (
	httpMethods = map[string]bool{
		"get":     true,
		"post":    true,
		"put":     true,
		"patch":   true,
		"delete":  true,
		"options": true,
		"head":    true,
		"trace":   true,
	}
	writeMethods = map[string]bool{
		"post":   true,
		"put":    true,
		"patch":  true,
		"delete": true,
	}
	boundedStringFormats = map[string]bool{
		"uuid":      true,
		"date":      true,
		"date-time": true,
		"time":      true,
		"email":     true,
		"idn-email": true,
		"ipv4":      true,
		"ipv6":      true,
		"uri":       true,
		"hostname":  true,
		"boolean":   true,
	}
	reSecretKey = regexp.MustCompile(`(?i)(^|[_\-.])(password|passwd|secret|api[_\-]?key|access[_\-]?token|refresh[_\-]?token|auth[_\-]?token|private[_\-]?key|client[_\-]?secret|bearer[_\-]?token)($|[_\-.])`)
	reAuthValue = regexp.MustCompile(`(?i)^(bearer\s+[a-z0-9._\-]{8,}|basic\s+[a-z0-9+/=]{8,}|-----BEGIN )`)
)

// Audit parses and audits an OpenAPI 3.x document, returning sorted findings and operation count.
func Audit(filename, src string, opts Options) ([]Finding, int, error) {
	doc, err := spec.Parse(src)
	if err != nil {
		return nil, 0, err
	}
	root := doc.Root

	// Validate this looks like an OpenAPI or Swagger spec.
	if root.Get("openapi") == nil && root.Get("swagger") == nil && root.Get("paths") == nil {
		return nil, 0, fmt.Errorf("%s does not appear to be an OpenAPI specification (missing openapi/paths)", filename)
	}

	var findings []Finding
	emit := func(ruleID string, line int, loc, msg string) {
		if isSuppressed(ruleID, line, doc, opts.IgnoreRules) {
			return
		}
		rule := catalogByID[ruleID]
		findings = append(findings, Finding{
			RuleID:      ruleID,
			Severity:    rule.Severity.String(),
			SeverityLvl: rule.Severity,
			File:        filename,
			Line:        line,
			Location:    loc,
			Message:     msg,
			Remediation: rule.Remediation,
		})
	}

	// 1. Audit servers[] (OA002)
	if servers := root.Get("servers"); servers != nil && servers.Kind == spec.KindSequence {
		for i, srv := range servers.Items {
			uNode := srv.Get("url")
			if uNode == nil {
				continue
			}
			rawURL := strings.TrimSpace(uNode.StringVal())
			if isInsecureHTTPServer(rawURL) {
				emit("OA002", uNode.Line, fmt.Sprintf("servers[%d]", i),
					fmt.Sprintf("server URL %q uses insecure cleartext http://", rawURL))
			}
		}
	}

	// 2. Audit components.securitySchemes (OA003, OA004, OA006)
	if comp := root.Get("components"); comp != nil {
		if schemes := comp.Get("securitySchemes"); schemes != nil && schemes.Kind == spec.KindMapping {
			for _, name := range schemes.Keys {
				sch := schemes.Get(name)
				if sch == nil {
					continue
				}
				loc := "securitySchemes." + name
				sType := strings.ToLower(sch.Get("type").StringVal())
				switch sType {
				case "apikey":
					if inNode := sch.Get("in"); inNode != nil && strings.EqualFold(inNode.StringVal(), "query") {
						emit("OA003", inNode.Line, loc,
							fmt.Sprintf("security scheme %q sends API key in URL query string", name))
					}
				case "http":
					if schemeNode := sch.Get("scheme"); schemeNode != nil && strings.EqualFold(schemeNode.StringVal(), "basic") {
						emit("OA004", schemeNode.Line, loc,
							fmt.Sprintf("security scheme %q uses insecure HTTP Basic authentication", name))
					}
				case "basic":
					emit("OA004", sch.Line, loc,
						fmt.Sprintf("security scheme %q uses legacy HTTP Basic authentication", name))
				case "oauth2":
					if flows := sch.Get("flows"); flows != nil && flows.Kind == spec.KindMapping {
						if imp := flows.Get("implicit"); imp != nil {
							emit("OA006", imp.Line, loc,
								fmt.Sprintf("security scheme %q enables deprecated OAuth2 implicit flow", name))
						}
						if pwd := flows.Get("password"); pwd != nil {
							emit("OA006", pwd.Line, loc,
								fmt.Sprintf("security scheme %q enables deprecated OAuth2 password flow", name))
						}
					}
				}
			}
		}

		// Audit reusable schemas under components.schemas (OA001, OA008, OA009, OA010)
		if schemas := comp.Get("schemas"); schemas != nil && schemas.Kind == spec.KindMapping {
			for _, sName := range schemas.Keys {
				auditSchema(schemas.Get(sName), "schemas."+sName, true, emit)
			}
		}
	}

	// Determine whether global security is configured and non-empty.
	globalSec := root.Get("security")
	hasGlobalSecurity := globalSec != nil && globalSec.Kind == spec.KindSequence && len(globalSec.Items) > 0

	// 3. Audit paths & operations
	opsCount := 0
	seenOpIDs := make(map[string]string) // operationId -> first endpoint

	if paths := root.Get("paths"); paths != nil && paths.Kind == spec.KindMapping {
		for _, pKey := range paths.Keys {
			pathItem := paths.Get(pKey)
			if pathItem == nil || pathItem.Kind != spec.KindMapping {
				continue
			}

			// Path-level parameters
			auditParameters(pathItem.Get("parameters"), pKey, emit)

			for _, method := range pathItem.Keys {
				lowerMethod := strings.ToLower(method)
				if !httpMethods[lowerMethod] {
					continue
				}
				op := pathItem.Get(method)
				if op == nil || op.Kind != spec.KindMapping {
					continue
				}
				opsCount++
				endpoint := strings.ToUpper(lowerMethod) + " " + pKey

				// OA012 & OA013: operationId presence and uniqueness
				opIDNode := op.Get("operationId")
				opID := strings.TrimSpace(opIDNode.StringVal())
				if opID == "" {
					emit("OA012", op.Line, endpoint, "operation is missing operationId")
				} else if first, exists := seenOpIDs[opID]; exists {
					emit("OA013", opIDNode.Line, endpoint,
						fmt.Sprintf("duplicate operationId %q (already used by %s)", opID, first))
				} else {
					seenOpIDs[opID] = endpoint
				}

				// OA014: summary or description
				if strings.TrimSpace(op.Get("summary").StringVal()) == "" &&
					strings.TrimSpace(op.Get("description").StringVal()) == "" {
					emit("OA014", op.Line, endpoint, "operation has neither summary nor description")
				}

				// OA005: security requirement check
				opSec := op.Get("security")
				secured := false
				if opSec != nil && opSec.Kind == spec.KindSequence {
					if len(opSec.Items) > 0 {
						secured = true
					} else if writeMethods[lowerMethod] {
						// Explicit security: [] on a state-changing write endpoint
						emit("OA005", opSec.Line, endpoint,
							"state-changing operation explicitly disables authentication with security: []")
					}
				} else if hasGlobalSecurity {
					secured = true
				} else {
					emit("OA005", op.Line, endpoint,
						"operation has no security requirement (neither global nor operation-level)")
				}

				// Operation-level parameters (OA001, OA003, OA009)
				auditParameters(op.Get("parameters"), endpoint, emit)

				// Request body schemas (OA001, OA008, OA009, OA010)
				if reqBody := op.Get("requestBody"); reqBody != nil {
					if content := reqBody.Get("content"); content != nil && content.Kind == spec.KindMapping {
						for _, mt := range content.Keys {
							media := content.Get(mt)
							if media != nil {
								if sc := media.Get("schema"); sc != nil {
									auditSchema(sc, endpoint, true, emit)
								}
							}
						}
					}
				}

				// Responses (OA007, OA011)
				responses := op.Get("responses")
				if responses != nil && responses.Kind == spec.KindMapping {
					has401 := responses.Get("401") != nil
					has403 := responses.Get("403") != nil
					hasDefault := responses.Get("default") != nil
					has429 := responses.Get("429") != nil

					if secured && !has401 && !has403 && !hasDefault {
						emit("OA007", responses.Line, endpoint,
							"secured operation omits 401/403 authentication error responses")
					}
					if !has429 && !hasDefault {
						emit("OA011", responses.Line, endpoint,
							"operation omits 429 Too Many Requests rate-limit response")
					}
				}
			}
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].SeverityLvl != findings[j].SeverityLvl {
			return findings[i].SeverityLvl > findings[j].SeverityLvl
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	return findings, opsCount, nil
}

func auditParameters(params *spec.Node, loc string, emit func(string, int, string, string)) {
	if params == nil || params.Kind != spec.KindSequence {
		return
	}
	for _, p := range params.Items {
		if p == nil || p.Kind != spec.KindMapping {
			continue
		}
		pName := p.Get("name").StringVal()
		pIn := strings.ToLower(p.Get("in").StringVal())

		// OA003: secret-like parameter in query string
		if pIn == "query" && reSecretKey.MatchString(pName) {
			emit("OA003", p.Line, loc,
				fmt.Sprintf("query parameter %q passes a secret-like credential in the URL", pName))
		}

		// OA001: hardcoded secret in parameter example/default
		checkExampleSecret(pName, p.Get("example"), loc, emit)
		if sc := p.Get("schema"); sc != nil {
			checkExampleSecret(pName, sc.Get("example"), loc, emit)
			checkExampleSecret(pName, sc.Get("default"), loc, emit)
			if strings.EqualFold(sc.Get("type").StringVal(), "string") && isUnboundedString(sc) && pIn != "path" {
				emit("OA009", sc.Line, loc,
					fmt.Sprintf("string parameter %q omits maxLength bound", pName))
			}
		}
	}
}

func auditSchema(sc *spec.Node, loc string, checkBounds bool, emit func(string, int, string, string)) {
	if sc == nil || sc.Kind != spec.KindMapping {
		return
	}

	// OA008: additionalProperties: true
	if ap := sc.Get("additionalProperties"); ap != nil {
		if val, ok := ap.BoolVal(); ok && val {
			emit("OA008", ap.Line, loc,
				"schema sets additionalProperties: true, permitting unconstrained extra fields")
		}
	}

	// OA010: unbounded array
	if checkBounds && strings.EqualFold(sc.Get("type").StringVal(), "array") && sc.Get("maxItems") == nil {
		emit("OA010", sc.Line, loc, "array schema omits maxItems bound")
	}

	// Recurse into items
	if items := sc.Get("items"); items != nil {
		auditSchema(items, loc+"[]", checkBounds, emit)
	}

	// Recurse into properties
	if props := sc.Get("properties"); props != nil && props.Kind == spec.KindMapping {
		for _, propName := range props.Keys {
			prop := props.Get(propName)
			if prop == nil || prop.Kind != spec.KindMapping {
				continue
			}
			checkExampleSecret(propName, prop.Get("example"), loc, emit)
			checkExampleSecret(propName, prop.Get("default"), loc, emit)

			pType := strings.ToLower(prop.Get("type").StringVal())
			if checkBounds && pType == "string" && isUnboundedString(prop) {
				emit("OA009", prop.Line, loc,
					fmt.Sprintf("string property %q omits maxLength bound", propName))
			}
			if checkBounds && pType == "array" && prop.Get("maxItems") == nil {
				emit("OA010", prop.Line, loc,
					fmt.Sprintf("array property %q omits maxItems bound", propName))
			}
			if prop.Get("properties") != nil || prop.Get("additionalProperties") != nil {
				auditSchema(prop, loc+"."+propName, checkBounds, emit)
			} else if items := prop.Get("items"); items != nil {
				auditSchema(items, loc+"."+propName+"[]", checkBounds, emit)
			}
		}
	}
}

func checkExampleSecret(fieldName string, valNode *spec.Node, loc string, emit func(string, int, string, string)) {
	if valNode == nil || valNode.Kind != spec.KindScalar {
		return
	}
	v := strings.TrimSpace(valNode.Value)
	if v == "" || isPlaceholderValue(v) {
		return
	}
	if reAuthValue.MatchString(v) {
		emit("OA001", valNode.Line, loc,
			fmt.Sprintf("field %q contains a hardcoded authorization token or private key", fieldName))
		return
	}
	if reSecretKey.MatchString(fieldName) && len(v) >= 6 {
		emit("OA001", valNode.Line, loc,
			fmt.Sprintf("secret-like field %q contains a hardcoded example/default value", fieldName))
	}
}

func isPlaceholderValue(v string) bool {
	lower := strings.ToLower(v)
	if strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return true
	}
	if strings.HasPrefix(v, "${") || strings.HasPrefix(v, "{{") || strings.HasPrefix(v, "$") {
		return true
	}
	for _, marker := range []string{"example", "placeholder", "your_", "your-", "replace_me", "xxx", "****"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isUnboundedString(sc *spec.Node) bool {
	if sc.Get("maxLength") != nil || sc.Get("enum") != nil || sc.Get("pattern") != nil || sc.Get("const") != nil {
		return false
	}
	if f := strings.ToLower(strings.TrimSpace(sc.Get("format").StringVal())); f != "" && boundedStringFormats[f] {
		return false
	}
	return true
}

func isInsecureHTTPServer(raw string) bool {
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "http://") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "localhost", "127.0.0.1", "::1", "0.0.0.0":
		return false
	}
	if strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
		return false
	}
	return true
}

func isSuppressed(ruleID string, line int, doc *spec.Document, cliIgnore map[string]bool) bool {
	if cliIgnore[ruleID] || cliIgnore["*"] {
		return true
	}
	if doc.FileIgnores[ruleID] || doc.FileIgnores["*"] {
		return true
	}
	if m := doc.LineIgnores[line]; m != nil && (m[ruleID] || m["*"]) {
		return true
	}
	return false
}
