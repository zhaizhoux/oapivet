package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zhaizhoux/oapivet/internal/rules"
)

func sampleFindings() []rules.Finding {
	return []rules.Finding{
		{
			RuleID:      "OA002",
			Severity:    "critical",
			SeverityLvl: rules.SeverityCritical,
			File:        "openapi.yaml",
			Line:        6,
			Location:    "servers[0]",
			Message:     `server URL "http://api.example.com" uses insecure cleartext http://`,
			Remediation: "Use https:// for all non-local server URLs.",
		},
		{
			RuleID:      "OA012",
			Severity:    "medium",
			SeverityLvl: rules.SeverityMedium,
			File:        "openapi.yaml",
			Line:        12,
			Location:    "POST /users",
			Message:     "operation is missing operationId",
			Remediation: "Add a unique camelCase or snake_case operationId to every operation.",
		},
	}
}

func TestWriteTableJSONAndSARIF(t *testing.T) {
	findings := sampleFindings()
	summary := BuildSummary(1, 2, findings)

	var table bytes.Buffer
	if err := WriteTable(&table, findings, summary); err != nil {
		t.Fatalf("WriteTable error: %v", err)
	}
	for _, want := range []string{"CRITICAL", "OA002", "openapi.yaml:6", "servers[0]", "Summary: 2 finding(s)"} {
		if !strings.Contains(table.String(), want) {
			t.Errorf("table missing %q:\n%s", want, table.String())
		}
	}

	var empty bytes.Buffer
	if err := WriteTable(&empty, nil, BuildSummary(1, 1, nil)); err != nil {
		t.Fatalf("WriteTable empty error: %v", err)
	}
	if !strings.Contains(empty.String(), "OK: 0 findings") {
		t.Errorf("expected OK line, got: %s", empty.String())
	}

	var js bytes.Buffer
	if err := WriteJSON(&js, "0.1.0", findings, summary); err != nil {
		t.Fatalf("WriteJSON error: %v", err)
	}
	var decoded JSONReport
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded.Tool != "oapivet" || decoded.Summary.TotalFindings != 2 {
		t.Fatalf("unexpected JSON payload: %+v", decoded)
	}

	var sarif bytes.Buffer
	if err := WriteSARIF(&sarif, "0.1.0", findings); err != nil {
		t.Fatalf("WriteSARIF error: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarif.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid SARIF: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
	}
	run := parsed["runs"].([]any)[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if len(driver["rules"].([]any)) != len(rules.Catalog) {
		t.Fatalf("unexpected SARIF rules count")
	}
	if len(run["results"].([]any)) != 2 {
		t.Fatalf("unexpected SARIF results count")
	}
}
