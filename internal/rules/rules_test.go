package rules

import (
	"testing"
)

func TestAuditDetectsAll14Rules(t *testing.T) {
	src := `openapi: "3.1.0"
info:
  title: Vulnerable API
  version: "1.0.0"
servers:
  - url: http://api.prod.example.com/v1
components:
  securitySchemes:
    QueryKey:
      type: apiKey
      in: query
      name: api_key
    BasicAuth:
      type: http
      scheme: basic
    LegacyOAuth:
      type: oauth2
      flows:
        implicit:
          authorizationUrl: https://auth.example.com/authorize
          scopes: {}
  schemas:
    CreateUserRequest:
      type: object
      additionalProperties: true
      properties:
        username:
          type: string
        password:
          type: string
          maxLength: 128
          example: "hunter2-dev-pass"
        roles:
          type: array
          items:
            type: string
paths:
  /users:
    post:
      parameters:
        - name: api_key
          in: query
          schema:
            type: string
            maxLength: 64
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                note:
                  type: string
      responses:
        "201":
          description: Created
  /orders:
    get:
      operationId: dupOp
      security:
        - BasicAuth: []
      responses:
        "200":
          description: OK
  /invoices:
    get:
      operationId: dupOp
      summary: List invoices
      security:
        - BasicAuth: []
      responses:
        "200":
          description: OK
        "401":
          description: Unauthorized
        "429":
          description: Too Many Requests
`
	findings, ops, err := Audit("openapi.yaml", src, Options{})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if ops != 3 {
		t.Fatalf("expected 3 operations, got %d", ops)
	}

	got := make(map[string]bool)
	for _, f := range findings {
		got[f.RuleID] = true
	}

	for _, r := range Catalog {
		if !got[r.ID] {
			t.Errorf("expected rule %s (%s) to trigger, but it did not; got=%v", r.ID, r.Title, got)
		}
	}
}

func TestAuditHardenedSpecIsClean(t *testing.T) {
	src := `openapi: "3.1.0"
info:
  title: Hardened API
  version: "1.0.0"
servers:
  - url: https://api.example.com/v1
  - url: http://localhost:8080/v1
security:
  - BearerAuth: []
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
  schemas:
    UserInput:
      type: object
      additionalProperties: false
      properties:
        id:
          type: string
          format: uuid
        password:
          type: string
          maxLength: 128
          example: "<your-password>"
        tags:
          type: array
          maxItems: 20
          items:
            type: string
            maxLength: 32
paths:
  /users:
    post:
      operationId: createUser
      summary: Create a user account
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/UserInput"
      responses:
        "201":
          description: Created
        "401":
          description: Unauthorized
        "429":
          description: Rate limited
`
	findings, ops, err := Audit("hardened.yaml", src, Options{})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if ops != 1 {
		t.Fatalf("expected 1 operation, got %d", ops)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on hardened spec, got %+v", findings)
	}
}

func TestAuditInlineAndFileSuppressions(t *testing.T) {
	src := `# oapivet:ignore-file=OA011,OA014
openapi: "3.0.3"
info:
  title: Suppressed
  version: "1.0.0"
servers:
  # oapivet:ignore=OA002
  - url: http://internal.corp.example.com
security:
  - BearerAuth: []
paths:
  /ping:
    get:
      operationId: ping
      responses:
        "200":
          description: OK
        "401":
          description: Unauthorized
`
	findings, _, err := Audit("suppressed.yaml", src, Options{})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings with suppressions, got %+v", findings)
	}
}
