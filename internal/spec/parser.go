package spec

import (
	"fmt"
	"strconv"
	"strings"
)

// Kind identifies the AST node type.
type Kind int

const (
	KindScalar Kind = iota
	KindMapping
	KindSequence
)

// Node is a line-tracked OpenAPI YAML/JSON AST node.
type Node struct {
	Kind  Kind
	Value string
	Line  int
	Keys  []string         // preserved insertion order for KindMapping
	Map   map[string]*Node // key -> value for KindMapping
	Items []*Node          // elements for KindSequence
}

// Get returns a child node by key if n is a mapping.
func (n *Node) Get(key string) *Node {
	if n == nil || n.Kind != KindMapping {
		return nil
	}
	return n.Map[key]
}

// StringVal returns the scalar string value of n, or "" if not a scalar.
func (n *Node) StringVal() string {
	if n == nil || n.Kind != KindScalar {
		return ""
	}
	return n.Value
}

// BoolVal parses a boolean scalar, returning (val, ok).
func (n *Node) BoolVal() (bool, bool) {
	if n == nil || n.Kind != KindScalar {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(n.Value)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

// Document holds a parsed OpenAPI document along with inline suppression directives.
type Document struct {
	Root        *Node
	LineIgnores map[int]map[string]bool
	FileIgnores map[string]bool
}

// Parse parses an OpenAPI document in either JSON or YAML format with 1-based line tracking.
func Parse(src string) (*Document, error) {
	doc := &Document{
		LineIgnores: make(map[int]map[string]bool),
		FileIgnores: make(map[string]bool),
	}

	normalized := strings.ReplaceAll(src, "\r\n", "\n")
	trimmed := strings.TrimSpace(normalized)
	if trimmed == "" {
		return nil, fmt.Errorf("empty specification")
	}

	if strings.HasPrefix(trimmed, "{") {
		p := &jsonParser{src: normalized, line: 1}
		root, err := p.parseValue()
		if err != nil {
			return nil, fmt.Errorf("json parse error: %w", err)
		}
		if root == nil || root.Kind != KindMapping {
			return nil, fmt.Errorf("expected top-level JSON object")
		}
		doc.Root = root
		return doc, nil
	}

	root, err := parseYAML(normalized, doc)
	if err != nil {
		return nil, fmt.Errorf("yaml parse error: %w", err)
	}
	if root == nil || root.Kind != KindMapping {
		return nil, fmt.Errorf("expected top-level YAML mapping")
	}
	doc.Root = root
	return doc, nil
}

// --- Line-tracked JSON parser ---

type jsonParser struct {
	src  string
	pos  int
	line int
}

func (p *jsonParser) skipWS() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\r':
			p.pos++
		case '\n':
			p.line++
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) parseValue() (*Node, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, fmt.Errorf("line %d: unexpected EOF", p.line)
	}
	switch p.src[p.pos] {
	case '{':
		return p.parseObject()
	case '[':
		return p.parseArray()
	case '"':
		line := p.line
		s, err := p.parseString()
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KindScalar, Value: s, Line: line}, nil
	default:
		return p.parseLiteral()
	}
}

func (p *jsonParser) parseObject() (*Node, error) {
	startLine := p.line
	p.pos++ // '{'
	node := &Node{Kind: KindMapping, Line: startLine, Map: make(map[string]*Node)}
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '}' {
		p.pos++
		return node, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return nil, fmt.Errorf("line %d: expected string key", p.line)
		}
		keyLine := p.line
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, fmt.Errorf("line %d: expected ':' after key %q", p.line, key)
		}
		p.pos++
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		if val.Line == 0 {
			val.Line = keyLine
		}
		if _, exists := node.Map[key]; !exists {
			node.Keys = append(node.Keys, key)
		}
		node.Map[key] = val
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, fmt.Errorf("line %d: unterminated object", p.line)
		}
		if p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return node, nil
		}
		return nil, fmt.Errorf("line %d: expected ',' or '}'", p.line)
	}
}

func (p *jsonParser) parseArray() (*Node, error) {
	startLine := p.line
	p.pos++ // '['
	node := &Node{Kind: KindSequence, Line: startLine}
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == ']' {
		p.pos++
		return node, nil
	}
	for {
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		node.Items = append(node.Items, val)
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, fmt.Errorf("line %d: unterminated array", p.line)
		}
		if p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return node, nil
		}
		return nil, fmt.Errorf("line %d: expected ',' or ']'", p.line)
	}
}

func (p *jsonParser) parseString() (string, error) {
	start := p.pos
	p.pos++ // opening '"'
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if ch == '\\' {
			p.pos += 2
			continue
		}
		if ch == '\n' {
			p.line++
		}
		if ch == '"' {
			p.pos++
			raw := p.src[start:p.pos]
			unq, err := strconv.Unquote(raw)
			if err != nil {
				return raw[1 : len(raw)-1], nil
			}
			return unq, nil
		}
		p.pos++
	}
	return "", fmt.Errorf("line %d: unterminated string", p.line)
}

func (p *jsonParser) parseLiteral() (*Node, error) {
	startLine := p.line
	start := p.pos
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if ch == ',' || ch == '}' || ch == ']' || ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			break
		}
		p.pos++
	}
	if p.pos == start {
		return nil, fmt.Errorf("line %d: unexpected token %q", p.line, p.src[p.pos])
	}
	return &Node{Kind: KindScalar, Value: p.src[start:p.pos], Line: startLine}, nil
}

// --- Line-tracked YAML parser ---

type yamlLine struct {
	num    int
	indent int
	text   string // trimmed content without trailing comment
}

func parseYAML(src string, doc *Document) (*Node, error) {
	rawLines := strings.Split(src, "\n")
	lines := make([]yamlLine, 0, len(rawLines))

	for i, raw := range rawLines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			extractIgnoreDirectives(trimmed, lineNum, doc)
			continue
		}
		// Extract inline comments while respecting quotes.
		content, comment := splitInlineComment(raw)
		if comment != "" {
			extractIgnoreDirectives(comment, lineNum, doc)
		}
		indent := countIndent(content)
		text := strings.TrimSpace(content)
		if text == "" {
			continue
		}
		lines = append(lines, yamlLine{num: lineNum, indent: indent, text: text})
	}

	if len(lines) == 0 {
		return nil, fmt.Errorf("no YAML content found")
	}

	idx := 0
	return parseYAMLBlock(lines, &idx, lines[0].indent)
}

func parseYAMLBlock(lines []yamlLine, idx *int, minIndent int) (*Node, error) {
	if *idx >= len(lines) {
		return &Node{Kind: KindScalar, Value: ""}, nil
	}
	cur := lines[*idx]
	if strings.HasPrefix(cur.text, "- ") || cur.text == "-" {
		return parseYAMLSequence(lines, idx, cur.indent)
	}
	return parseYAMLMapping(lines, idx, cur.indent)
}

func parseYAMLSequence(lines []yamlLine, idx *int, seqIndent int) (*Node, error) {
	seq := &Node{Kind: KindSequence, Line: lines[*idx].num}
	for *idx < len(lines) {
		cur := lines[*idx]
		if cur.indent < seqIndent {
			break
		}
		if cur.indent > seqIndent {
			break
		}
		if !strings.HasPrefix(cur.text, "- ") && cur.text != "-" {
			break
		}
		rest := strings.TrimSpace(strings.TrimPrefix(cur.text, "-"))
		itemLine := cur.num
		*idx++

		if rest == "" {
			if *idx < len(lines) && lines[*idx].indent > seqIndent {
				child, err := parseYAMLBlock(lines, idx, lines[*idx].indent)
				if err != nil {
					return nil, err
				}
				seq.Items = append(seq.Items, child)
			} else {
				seq.Items = append(seq.Items, &Node{Kind: KindScalar, Value: "", Line: itemLine})
			}
			continue
		}

		// Inline flow value
		if strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, "[") {
			child, err := parseFlowValue(rest, itemLine)
			if err != nil {
				return nil, err
			}
			seq.Items = append(seq.Items, child)
			continue
		}

		// Inline mapping item (`- name: id`)
		if k, v, ok := splitYAMLKeyVal(rest); ok {
			m := &Node{Kind: KindMapping, Line: itemLine, Map: make(map[string]*Node)}
			itemIndent := seqIndent + 2
			valNode, err := parseYAMLMapValue(v, itemLine, lines, idx, itemIndent)
			if err != nil {
				return nil, err
			}
			m.Keys = append(m.Keys, k)
			m.Map[k] = valNode
			// Parse additional sibling keys indented at >= itemIndent
			if *idx < len(lines) && lines[*idx].indent >= itemIndent {
				sibIndent := lines[*idx].indent
				for *idx < len(lines) && lines[*idx].indent == sibIndent {
					next := lines[*idx]
					if strings.HasPrefix(next.text, "- ") || next.text == "-" {
						break
					}
					nk, nv, nok := splitYAMLKeyVal(next.text)
					if !nok {
						break
					}
					*idx++
					nval, err := parseYAMLMapValue(nv, next.num, lines, idx, sibIndent)
					if err != nil {
						return nil, err
					}
					if _, exists := m.Map[nk]; !exists {
						m.Keys = append(m.Keys, nk)
					}
					m.Map[nk] = nval
				}
			}
			seq.Items = append(seq.Items, m)
			continue
		}

		seq.Items = append(seq.Items, &Node{Kind: KindScalar, Value: unquoteYAML(rest), Line: itemLine})
	}
	return seq, nil
}

func parseYAMLMapping(lines []yamlLine, idx *int, mapIndent int) (*Node, error) {
	m := &Node{Kind: KindMapping, Line: lines[*idx].num, Map: make(map[string]*Node)}
	for *idx < len(lines) {
		cur := lines[*idx]
		if cur.indent < mapIndent {
			break
		}
		if cur.indent > mapIndent {
			// Skip stray over-indented continuation lines (e.g. multiline plain scalar).
			*idx++
			continue
		}
		if strings.HasPrefix(cur.text, "- ") || cur.text == "-" {
			break
		}
		k, v, ok := splitYAMLKeyVal(cur.text)
		if !ok {
			*idx++
			continue
		}
		*idx++
		valNode, err := parseYAMLMapValue(v, cur.num, lines, idx, mapIndent)
		if err != nil {
			return nil, err
		}
		if _, exists := m.Map[k]; !exists {
			m.Keys = append(m.Keys, k)
		}
		m.Map[k] = valNode
	}
	return m, nil
}

func parseYAMLMapValue(valStr string, line int, lines []yamlLine, idx *int, parentIndent int) (*Node, error) {
	valStr = strings.TrimSpace(valStr)
	if valStr == "|" || valStr == ">" || valStr == "|-" || valStr == ">-" || valStr == "|+" || valStr == ">+" {
		var block []string
		for *idx < len(lines) && lines[*idx].indent > parentIndent {
			block = append(block, lines[*idx].text)
			*idx++
		}
		return &Node{Kind: KindScalar, Value: strings.Join(block, "\n"), Line: line}, nil
	}
	if valStr == "" {
		if *idx < len(lines) && lines[*idx].indent > parentIndent {
			return parseYAMLBlock(lines, idx, lines[*idx].indent)
		}
		// Sequence directly aligned at parentIndent (common in YAML: `items:\n- a`)
		if *idx < len(lines) && lines[*idx].indent == parentIndent &&
			(strings.HasPrefix(lines[*idx].text, "- ") || lines[*idx].text == "-") {
			return parseYAMLSequence(lines, idx, parentIndent)
		}
		return &Node{Kind: KindScalar, Value: "", Line: line}, nil
	}
	if strings.HasPrefix(valStr, "{") || strings.HasPrefix(valStr, "[") {
		return parseFlowValue(valStr, line)
	}
	return &Node{Kind: KindScalar, Value: unquoteYAML(valStr), Line: line}, nil
}

func parseFlowValue(s string, line int) (*Node, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		node := &Node{Kind: KindSequence, Line: line}
		if inner == "" {
			return node, nil
		}
		for _, part := range splitFlowItems(inner) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.HasPrefix(part, "{") || strings.HasPrefix(part, "[") {
				child, err := parseFlowValue(part, line)
				if err != nil {
					return nil, err
				}
				node.Items = append(node.Items, child)
			} else {
				node.Items = append(node.Items, &Node{Kind: KindScalar, Value: unquoteYAML(part), Line: line})
			}
		}
		return node, nil
	}
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		node := &Node{Kind: KindMapping, Line: line, Map: make(map[string]*Node)}
		if inner == "" {
			return node, nil
		}
		for _, part := range splitFlowItems(inner) {
			k, v, ok := splitYAMLKeyVal(strings.TrimSpace(part))
			if !ok {
				continue
			}
			var valNode *Node
			if strings.HasPrefix(v, "{") || strings.HasPrefix(v, "[") {
				var err error
				valNode, err = parseFlowValue(v, line)
				if err != nil {
					return nil, err
				}
			} else {
				valNode = &Node{Kind: KindScalar, Value: unquoteYAML(v), Line: line}
			}
			if _, exists := node.Map[k]; !exists {
				node.Keys = append(node.Keys, k)
			}
			node.Map[k] = valNode
		}
		return node, nil
	}
	return &Node{Kind: KindScalar, Value: unquoteYAML(s), Line: line}, nil
}

func splitFlowItems(s string) []string {
	var parts []string
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
		case '{', '[':
			depth++
		case '}', ']':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func splitYAMLKeyVal(s string) (string, string, bool) {
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			key := unquoteYAML(strings.TrimSpace(s[:i]))
			val := strings.TrimSpace(s[i+1:])
			return key, val, true
		}
	}
	return "", "", false
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			if u, err := strconv.Unquote(s); err == nil {
				return u
			}
			return s[1 : len(s)-1]
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
		}
	}
	return s
}

func countIndent(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func splitInlineComment(raw string) (string, string) {
	var quote byte
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '#' && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			return raw[:i], raw[i:]
		}
	}
	return raw, ""
}

func extractIgnoreDirectives(comment string, lineNum int, doc *Document) {
	body := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(comment), "#"))
	lower := strings.ToLower(body)
	if idx := strings.Index(lower, "oapivet:ignore-file="); idx >= 0 {
		rest := body[idx+len("oapivet:ignore-file="):]
		if sp := strings.IndexAny(rest, " \t"); sp >= 0 {
			rest = rest[:sp]
		}
		for _, id := range strings.Split(rest, ",") {
			id = strings.ToUpper(strings.TrimSpace(id))
			if id != "" {
				doc.FileIgnores[id] = true
			}
		}
		return
	}
	if idx := strings.Index(lower, "oapivet:ignore="); idx >= 0 {
		rest := body[idx+len("oapivet:ignore="):]
		if sp := strings.IndexAny(rest, " \t"); sp >= 0 {
			rest = rest[:sp]
		}
		// Apply to both this line (inline) and the next line (comment-above).
		for _, target := range []int{lineNum, lineNum + 1} {
			if doc.LineIgnores[target] == nil {
				doc.LineIgnores[target] = make(map[string]bool)
			}
			for _, id := range strings.Split(rest, ",") {
				id = strings.ToUpper(strings.TrimSpace(id))
				if id != "" {
					doc.LineIgnores[target][id] = true
				}
			}
		}
	}
}
