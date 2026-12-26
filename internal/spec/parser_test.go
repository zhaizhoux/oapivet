package spec

import "testing"

func TestParseYAMLAndDirectives(t *testing.T) {
	src := `# oapivet:ignore-file=OA011
openapi: "3.1.0"
info:
  title: Demo API
  version: "1.0.0"
servers:
  - url: https://api.example.com # oapivet:ignore=OA002
paths:
  /users:
    post:
      operationId: createUser
      security: []
      responses:
        "201":
          description: Created
`
	doc, err := Parse(src)
	if err != nil {
		t.Fatalf("Parse YAML failed: %v", err)
	}
	if got := doc.Root.Get("openapi").StringVal(); got != "3.1.0" {
		t.Fatalf("openapi = %q, want 3.1.0", got)
	}
	if !doc.FileIgnores["OA011"] {
		t.Fatalf("expected file ignore OA011")
	}
	if !doc.LineIgnores[7]["OA002"] {
		t.Fatalf("expected line ignore OA002 at line 7, got %+v", doc.LineIgnores)
	}
	servers := doc.Root.Get("servers")
	if servers == nil || servers.Kind != KindSequence || len(servers.Items) != 1 {
		t.Fatalf("expected 1 server item, got %+v", servers)
	}
	if u := servers.Items[0].Get("url").StringVal(); u != "https://api.example.com" {
		t.Fatalf("server url = %q", u)
	}
	post := doc.Root.Get("paths").Get("/users").Get("post")
	if post == nil || post.Get("operationId").StringVal() != "createUser" {
		t.Fatalf("unexpected post node: %+v", post)
	}
	sec := post.Get("security")
	if sec == nil || sec.Kind != KindSequence || len(sec.Items) != 0 {
		t.Fatalf("expected empty security array, got %+v", sec)
	}
}

func TestParseJSONWithLineNumbers(t *testing.T) {
	src := `{
  "openapi": "3.0.3",
  "servers": [
    {
      "url": "http://api.example.com"
    }
  ],
  "paths": {
    "/items": {
      "get": {
        "operationId": "listItems",
        "responses": {
          "200": { "description": "ok" }
        }
      }
    }
  }
}`
	doc, err := Parse(src)
	if err != nil {
		t.Fatalf("Parse JSON failed: %v", err)
	}
	urlNode := doc.Root.Get("servers").Items[0].Get("url")
	if urlNode.StringVal() != "http://api.example.com" || urlNode.Line != 5 {
		t.Fatalf("expected url at line 5, got %q line %d", urlNode.StringVal(), urlNode.Line)
	}
	op := doc.Root.Get("paths").Get("/items").Get("get")
	if op.Get("operationId").StringVal() != "listItems" || op.Line != 10 {
		t.Fatalf("expected get op at line 10, got line %d", op.Line)
	}
}
