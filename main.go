package main

import (
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zhaizhoux/oapivet/internal/report"
	"github.com/zhaizhoux/oapivet/internal/rules"
)

const version = "0.1.0"

const demoSpec = `openapi: "3.1.0"
info:
  title: Payments API
  version: "1.0.0"
servers:
  - url: http://api.payments.example.com/v1
components:
  securitySchemes:
    QueryApiKey:
      type: apiKey
      in: query
      name: api_key
    BasicAuth:
      type: http
      scheme: basic
  schemas:
    TransferRequest:
      type: object
      additionalProperties: true
      properties:
        memo:
          type: string
        api_key:
          type: string
          maxLength: 64
          example: "demo-static-key-999"
        recipients:
          type: array
          items:
            type: string
            maxLength: 64
paths:
  /transfers:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/TransferRequest"
      responses:
        "201":
          description: Created
`

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"venv":         true,
	"dist":         true,
	"build":        true,
	"target":       true,
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("oapivet", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)

	format := fsFlags.String("format", "table", "output format: table, json, sarif")
	failOn := fsFlags.String("fail-on", "high", "fail threshold: low, medium, high, critical, none")
	ignoreStr := fsFlags.String("ignore", "", "comma-separated rule IDs to ignore (e.g. OA011,OA014)")
	listRules := fsFlags.Bool("list-rules", false, "list all built-in rules and exit")
	demo := fsFlags.Bool("demo", false, "run audit against a built-in vulnerable sample OpenAPI spec")
	showVersion := fsFlags.Bool("version", false, "print version and exit")

	fsFlags.Usage = func() {
		fmt.Fprintf(stderr, "oapivet %s - Zero-dependency OpenAPI 3.x security & SDK hygiene linter\n\n", version)
		fmt.Fprintf(stderr, "Usage:\n  oapivet [flags] [file-or-dir ...]\n  oapivet [flags] -          (read OpenAPI YAML/JSON from stdin)\n  oapivet --demo             (audit built-in sample OpenAPI spec)\n\nFlags:\n")
		fsFlags.PrintDefaults()
	}

	if err := fsFlags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "oapivet %s\n", version)
		return 0
	}

	if *listRules {
		fmt.Fprintf(stdout, "%-6s %-8s %s\n", "RULE", "SEV", "TITLE")
		fmt.Fprintln(stdout, strings.Repeat("-", 76))
		for _, r := range rules.Catalog {
			fmt.Fprintf(stdout, "%-6s %-8s %s\n", r.ID, strings.ToUpper(r.Severity.String()), r.Title)
		}
		return 0
	}

	outFmt := strings.ToLower(strings.TrimSpace(*format))
	if outFmt != "table" && outFmt != "json" && outFmt != "sarif" {
		fmt.Fprintf(stderr, "error: invalid --format %q (expected table, json, or sarif)\n", *format)
		return 2
	}

	failMode := strings.ToLower(strings.TrimSpace(*failOn))
	var failThreshold rules.Severity
	checkThreshold := false
	if failMode != "none" {
		sev, ok := rules.ParseSeverity(failMode)
		if !ok {
			fmt.Fprintf(stderr, "error: invalid --fail-on %q (expected low, medium, high, critical, or none)\n", *failOn)
			return 2
		}
		failThreshold = sev
		checkThreshold = true
	}

	ignoreMap := make(map[string]bool)
	for _, raw := range strings.Split(*ignoreStr, ",") {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id != "" {
			ignoreMap[id] = true
		}
	}
	opts := rules.Options{IgnoreRules: ignoreMap}

	var allFindings []rules.Finding
	filesScanned := 0
	opsScanned := 0

	if *demo {
		findings, ops, err := rules.Audit("demo/openapi.yaml", demoSpec, opts)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		allFindings = append(allFindings, findings...)
		filesScanned = 1
		opsScanned = ops
	} else {
		targets := fsFlags.Args()
		if len(targets) == 0 {
			targets = []string{"."}
		}

		for _, target := range targets {
			if target == "-" {
				data, err := io.ReadAll(stdin)
				if err != nil {
					fmt.Fprintf(stderr, "error reading stdin: %v\n", err)
					return 2
				}
				findings, ops, err := rules.Audit("<stdin>", string(data), opts)
				if err != nil {
					fmt.Fprintf(stderr, "error auditing stdin: %v\n", err)
					return 2
				}
				allFindings = append(allFindings, findings...)
				filesScanned++
				opsScanned += ops
				continue
			}

			files, err := collectSpecs(target)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 2
			}
			for _, f := range files {
				data, err := os.ReadFile(f)
				if err != nil {
					fmt.Fprintf(stderr, "error reading %s: %v\n", f, err)
					return 2
				}
				findings, ops, err := rules.Audit(filepath.ToSlash(f), string(data), opts)
				if err != nil {
					fmt.Fprintf(stderr, "error auditing %s: %v\n", f, err)
					return 2
				}
				allFindings = append(allFindings, findings...)
				filesScanned++
				opsScanned += ops
			}
		}

		if filesScanned == 0 {
			fmt.Fprintf(stderr, "error: no OpenAPI specification files found\n")
			return 2
		}
	}

	sort.Slice(allFindings, func(i, j int) bool {
		if allFindings[i].File != allFindings[j].File {
			return allFindings[i].File < allFindings[j].File
		}
		if allFindings[i].Line != allFindings[j].Line {
			return allFindings[i].Line < allFindings[j].Line
		}
		if allFindings[i].SeverityLvl != allFindings[j].SeverityLvl {
			return allFindings[i].SeverityLvl > allFindings[j].SeverityLvl
		}
		return allFindings[i].RuleID < allFindings[j].RuleID
	})

	summary := report.BuildSummary(filesScanned, opsScanned, allFindings)

	var writeErr error
	switch outFmt {
	case "table":
		writeErr = report.WriteTable(stdout, allFindings, summary)
	case "json":
		writeErr = report.WriteJSON(stdout, version, allFindings, summary)
	case "sarif":
		writeErr = report.WriteSARIF(stdout, version, allFindings)
	}
	if writeErr != nil {
		fmt.Fprintf(stderr, "error writing report: %v\n", writeErr)
		return 2
	}

	if checkThreshold {
		for _, f := range allFindings {
			if f.SeverityLvl >= failThreshold {
				return 1
			}
		}
	}
	return 0
}

func collectSpecs(target string) ([]string, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{target}, nil
	}

	var matched []string
	err = filepath.WalkDir(target, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != target && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if isOpenAPIName(d.Name()) {
			matched = append(matched, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(matched)
	return matched, nil
}

func isOpenAPIName(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "openapi.yaml", "openapi.yml", "openapi.json",
		"swagger.yaml", "swagger.yml", "swagger.json":
		return true
	}
	return strings.HasSuffix(lower, ".openapi.yaml") ||
		strings.HasSuffix(lower, ".openapi.yml") ||
		strings.HasSuffix(lower, ".openapi.json")
}
