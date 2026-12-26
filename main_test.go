package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIVersionAndListRules(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "oapivet "+version) {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if code := run([]string{"--list-rules"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for --list-rules, got %d", code)
	}
	for _, id := range []string{"OA001", "OA007", "OA014"} {
		if !strings.Contains(out.String(), id) {
			t.Errorf("missing rule %s in --list-rules output", id)
		}
	}
}

func TestCLIDemoFormats(t *testing.T) {
	for _, tc := range []struct {
		format   string
		failOn   string
		wantCode int
		contains string
	}{
		{"table", "high", 1, "OA002"},
		{"table", "none", 0, "Summary:"},
		{"json", "high", 1, `"rule_id": "OA002"`},
		{"sarif", "critical", 1, `"version": "2.1.0"`},
	} {
		var out, errBuf bytes.Buffer
		code := run([]string{"--demo", "--format", tc.format, "--fail-on", tc.failOn}, strings.NewReader(""), &out, &errBuf)
		if code != tc.wantCode {
			t.Errorf("demo %s/%s: got exit %d, want %d (stderr=%s)", tc.format, tc.failOn, code, tc.wantCode, errBuf.String())
		}
		if !strings.Contains(out.String(), tc.contains) {
			t.Errorf("demo %s/%s: expected output containing %q, got:\n%s", tc.format, tc.failOn, tc.contains, out.String())
		}
	}
}

func TestCLIStdinJSONAndDirectoryWalk(t *testing.T) {
	cleanJSON := `{
  "openapi": "3.1.0",
  "servers": [{"url": "https://api.example.com"}],
  "security": [{"BearerAuth": []}],
  "paths": {
    "/health": {
      "get": {
        "operationId": "getHealth",
        "summary": "Health check",
        "responses": {
          "200": {"description": "OK"},
          "401": {"description": "Unauthorized"},
          "429": {"description": "Too Many Requests"}
        }
      }
    }
  }
}`
	var out, errBuf bytes.Buffer
	code := run([]string{"-"}, strings.NewReader(cleanJSON), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 for clean JSON spec, got %d:\n%s\n%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "OK: 0 findings") {
		t.Fatalf("expected OK line, got: %s", out.String())
	}

	dir := t.TempDir()
	apiDir := filepath.Join(dir, "docs")
	skipDir := filepath.Join(dir, "node_modules", "pkg")
	if err := os.MkdirAll(apiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(skipDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "openapi.json"), []byte(cleanJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(apiDir, "billing.openapi.yaml"), []byte(demoSpec), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skipDir, "openapi.yaml"), []byte(demoSpec), 0o644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	code = run([]string{"--format", "json", dir}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d (stderr=%s)", code, errBuf.String())
	}
	var decoded struct {
		Summary struct {
			FilesScanned int `json:"files_scanned"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded.Summary.FilesScanned != 2 {
		t.Fatalf("expected 2 specs scanned (skipping node_modules), got %d", decoded.Summary.FilesScanned)
	}
}

func TestCLIInvalidFlags(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--format", "xml", "--demo"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for invalid format, got %d", code)
	}
	if code := run([]string{"--fail-on", "bogus", "--demo"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for invalid fail-on, got %d", code)
	}
}
