package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/zhaizhoux/oapivet/internal/rules"
)

// Summary aggregates scan statistics across all scanned OpenAPI files.
type Summary struct {
	FilesScanned      int            `json:"files_scanned"`
	OperationsScanned int            `json:"operations_scanned"`
	TotalFindings     int            `json:"total_findings"`
	BySeverity        map[string]int `json:"by_severity"`
}

// BuildSummary computes summary counts from findings.
func BuildSummary(filesScanned, opsScanned int, findings []rules.Finding) Summary {
	bySev := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
	}
	for _, f := range findings {
		bySev[f.Severity]++
	}
	return Summary{
		FilesScanned:      filesScanned,
		OperationsScanned: opsScanned,
		TotalFindings:     len(findings),
		BySeverity:        bySev,
	}
}

// WriteTable renders findings in a compact human-readable table.
func WriteTable(w io.Writer, findings []rules.Finding, summary Summary) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintf(w, "OK: 0 findings across %d file(s), %d operation(s).\n",
			summary.FilesScanned, summary.OperationsScanned)
		return err
	}

	if _, err := fmt.Fprintf(w, "%-8s %-6s %-26s %-22s %s\n", "SEV", "RULE", "LOCATION", "SCOPE", "MESSAGE"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, strings.Repeat("-", 104)); err != nil {
		return err
	}

	for _, f := range findings {
		loc := fmt.Sprintf("%s:%d", f.File, f.Line)
		if len(loc) > 26 {
			loc = "..." + loc[len(loc)-23:]
		}
		scope := f.Location
		if scope == "" {
			scope = "root"
		}
		if len(scope) > 22 {
			scope = scope[:21] + "…"
		}
		if _, err := fmt.Fprintf(w, "%-8s %-6s %-26s %-22s %s\n",
			strings.ToUpper(f.Severity), f.RuleID, loc, scope, f.Message); err != nil {
			return err
		}
		if f.Remediation != "" {
			if _, err := fmt.Fprintf(w, "         fix: %s\n", f.Remediation); err != nil {
				return err
			}
		}
	}

	_, err := fmt.Fprintf(w, "\nSummary: %d finding(s) across %d file(s), %d operation(s) (critical=%d, high=%d, medium=%d, low=%d)\n",
		summary.TotalFindings,
		summary.FilesScanned,
		summary.OperationsScanned,
		summary.BySeverity["critical"],
		summary.BySeverity["high"],
		summary.BySeverity["medium"],
		summary.BySeverity["low"],
	)
	return err
}

// JSONReport is the machine-readable JSON output payload.
type JSONReport struct {
	Tool     string          `json:"tool"`
	Version  string          `json:"version"`
	Summary  Summary         `json:"summary"`
	Findings []rules.Finding `json:"findings"`
}

// WriteJSON renders findings as formatted JSON.
func WriteJSON(w io.Writer, version string, findings []rules.Finding, summary Summary) error {
	if findings == nil {
		findings = []rules.Finding{}
	}
	payload := JSONReport{
		Tool:     "oapivet",
		Version:  version,
		Summary:  summary,
		Findings: findings,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
	FullDescription  sarifMessage `json:"fullDescription"`
	Help             sarifMessage `json:"help"`
	DefaultConfig    sarifConfig  `json:"defaultConfiguration"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func sarifLevel(sev rules.Severity) string {
	switch sev {
	case rules.SeverityCritical, rules.SeverityHigh:
		return "error"
	case rules.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// WriteSARIF renders findings in SARIF 2.1.0 format for GitHub Code Scanning.
func WriteSARIF(w io.Writer, version string, findings []rules.Finding) error {
	sRules := make([]sarifRule, 0, len(rules.Catalog))
	for _, r := range rules.Catalog {
		sRules = append(sRules, sarifRule{
			ID:               r.ID,
			ShortDescription: sarifMessage{Text: r.Title},
			FullDescription:  sarifMessage{Text: r.Description},
			Help:             sarifMessage{Text: r.Remediation},
			DefaultConfig:    sarifConfig{Level: sarifLevel(r.Severity)},
		})
	}

	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		line := f.Line
		if line < 1 {
			line = 1
		}
		msg := f.Message
		if f.Location != "" {
			msg = fmt.Sprintf("[%s] %s", f.Location, f.Message)
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.SeverityLvl),
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: f.File},
						Region:           sarifRegion{StartLine: line},
					},
				},
			},
		})
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "oapivet",
						Version:        version,
						InformationURI: "https://github.com/zhaizhoux/oapivet",
						Rules:          sRules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
