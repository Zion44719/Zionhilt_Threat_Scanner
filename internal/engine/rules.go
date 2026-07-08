package engine

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Rule is a single YARA-style detection rule.
//
// Supported source syntax (deliberately small subset of real YARA):
//
//	rule Suspicious_Packer {
//	    meta:
//	        severity = "high"
//	        description = "Packed binary with suspicious markers"
//	    strings:
//	        $a = "This program cannot be run in DOS mode"
//	        $b = "UPX!"
//	        $c = { 4D 5A 90 00 }
//	    condition:
//	        $a and $b
//	}
//
// Condition grammar supports: and / or / not, parentheses, individual
// $string references, "any of them", "all of them", and "N of ($a,$b,...)"
// or "N of them".
type Rule struct {
	Name        string
	Description string
	Severity    Severity
	Strings     []RuleString
	Condition   conditionNode
	allNames    []string // every $name declared in this rule, for "of them"
	rawCond     string
}

// RuleString is one named string/hex pattern declared in a rule's strings: block.
type RuleString struct {
	Name  string // e.g. "$a"
	IsHex bool
	Text  string         // raw text pattern (for IsHex == false, no wildcard)
	Hex   []byte         // decoded literal bytes (for IsHex == true, no wildcard)
	re    *regexp.Regexp // compiled if a TEXT pattern uses "*" or "nocase"

	hexPattern []byte // for IsHex == true with a "??" wildcard
	hexMask    []bool // parallel to hexPattern; true = wildcard position
}

// RuleSet is a loaded collection of rules ready for evaluation.
type RuleSet struct {
	Rules []*Rule
}

// LoadRuleSet reads rules from a file on disk.
func LoadRuleSet(path string) (*RuleSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open rule set: %w", err)
	}
	defer f.Close()
	return LoadRuleSetBytes(f)
}

// LoadRuleSetBytes reads rules from any io.Reader of raw bytes, allowing the
// GUI to embed its rule file directly in the binary.
func LoadRuleSetBytes(r io.Reader) (*RuleSet, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read rule set: %w", err)
	}
	rules, err := parseRules(string(data))
	if err != nil {
		return nil, err
	}
	return &RuleSet{Rules: rules}, nil
}

// --- Parsing ---------------------------------------------------------------

var ruleBlockRe = regexp.MustCompile(`(?s)rule\s+(\w+)\s*\{(.*?)\n\}`)

func parseRules(src string) ([]*Rule, error) {
	matches := ruleBlockRe.FindAllStringSubmatch(src, -1)
	if matches == nil {
		return nil, fmt.Errorf("no rules found in rule set source")
	}
	var rules []*Rule
	for _, m := range matches {
		rule, err := parseOneRule(m[1], m[2])
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", m[1], err)
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

var (
	metaSevRe  = regexp.MustCompile(`severity\s*=\s*"([^"]*)"`)
	metaDescRe = regexp.MustCompile(`description\s*=\s*"([^"]*)"`)
	stringRe   = regexp.MustCompile(`(\$\w+)\s*=\s*(.+)`)
)

func parseOneRule(name, body string) (*Rule, error) {
	rule := &Rule{Name: name, Severity: SeverityMedium}

	sections := splitSections(body)

	if meta, ok := sections["meta"]; ok {
		if m := metaSevRe.FindStringSubmatch(meta); m != nil {
			sev := Severity(strings.ToLower(strings.TrimSpace(m[1])))
			if _, valid := severityRank[sev]; valid {
				rule.Severity = sev
			}
		}
		if m := metaDescRe.FindStringSubmatch(meta); m != nil {
			rule.Description = m[1]
		}
	}

	stringsSec, hasStrings := sections["strings"]
	if hasStrings {
		for _, line := range strings.Split(stringsSec, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			m := stringRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			rs, err := parseRuleString(m[1], strings.TrimSpace(m[2]))
			if err != nil {
				return nil, err
			}
			rule.Strings = append(rule.Strings, rs)
			rule.allNames = append(rule.allNames, rs.Name)
		}
	}

	condSec, ok := sections["condition"]
	if !ok {
		return nil, fmt.Errorf("missing condition: block")
	}
	condSec = strings.TrimSpace(condSec)
	rule.rawCond = condSec
	node, err := parseCondition(condSec, rule.allNames)
	if err != nil {
		return nil, fmt.Errorf("parsing condition %q: %w", condSec, err)
	}
	rule.Condition = node

	return rule, nil
}

// splitSections splits a rule body into its meta:/strings:/condition: sections.
func splitSections(body string) map[string]string {
	out := make(map[string]string)
	sectionRe := regexp.MustCompile(`(?m)^\s*(meta|strings|condition)\s*:\s*$`)
	locs := sectionRe.FindAllStringSubmatchIndex(body, -1)
	if locs == nil {
		return out
	}
	for i, loc := range locs {
		secName := body[loc[2]:loc[3]]
		start := loc[1]
		end := len(body)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		out[secName] = body[start:end]
	}
	return out
}

func parseRuleString(name, def string) (RuleString, error) {
	rs := RuleString{Name: name}
	switch {
	case strings.HasPrefix(def, `"`):
		// Quoted text string, possibly with a "wide"/"nocase"/"ascii" modifier appended.
		end := strings.LastIndex(def, `"`)
		if end <= 0 {
			return rs, fmt.Errorf("unterminated string literal for %s", name)
		}
		rs.Text = def[1:end]
		rs.IsHex = false
		modifiers := strings.Fields(def[end+1:])
		nocase := false
		for _, mod := range modifiers {
			if mod == "nocase" {
				nocase = true
			}
		}
		if strings.Contains(rs.Text, "*") || nocase {
			pattern := regexp.QuoteMeta(rs.Text)
			pattern = strings.ReplaceAll(pattern, `\*`, `.*`)
			flags := ""
			if nocase {
				flags = "(?i)"
			}
			re, err := regexp.Compile(flags + pattern)
			if err != nil {
				return rs, fmt.Errorf("compiling wildcard string %s: %w", name, err)
			}
			rs.re = re
		}
		return rs, nil
	case strings.HasPrefix(def, "{"):
		// Hex byte pattern, e.g. { 4D 5A 90 00 } or with ?? wildcard nibbles.
		end := strings.Index(def, "}")
		if end <= 0 {
			return rs, fmt.Errorf("unterminated hex pattern for %s", name)
		}
		hexBody := def[1:end]
		rs.IsHex = true
		decoded, hasWildcard, err := decodeHexPattern(hexBody)
		if err != nil {
			return rs, fmt.Errorf("decoding hex pattern for %s: %w", name, err)
		}
		if hasWildcard {
			rs.hexPattern = decoded.pattern
			rs.hexMask = decoded.wildcardMask
		} else {
			rs.Hex = decoded.literal
		}
		return rs, nil
	default:
		return rs, fmt.Errorf("unrecognized string definition for %s: %q", name, def)
	}
}

type decodedHex struct {
	literal      []byte // used when there's no wildcard
	pattern      []byte // used when there IS a wildcard: byte value per position
	wildcardMask []bool // true at positions that are "??" (match any byte)
}

// decodeHexPattern parses a YARA-style hex byte sequence. Supports plain hex
// bytes and "??" as a single-byte wildcard. Returns hasWildcard=true if any
// "??" was present.
func decodeHexPattern(body string) (decodedHex, bool, error) {
	tokens := strings.Fields(body)
	if len(tokens) == 0 {
		return decodedHex{}, false, fmt.Errorf("empty hex pattern")
	}
	hasWildcard := false
	for _, t := range tokens {
		if t == "??" {
			hasWildcard = true
			break
		}
	}
	if !hasWildcard {
		clean := strings.Join(tokens, "")
		b, err := hex.DecodeString(clean)
		if err != nil {
			return decodedHex{}, false, err
		}
		return decodedHex{literal: b}, false, nil
	}
	// Build a literal byte-value-per-position pattern plus a parallel
	// wildcard mask. We deliberately avoid Go's regexp package for this:
	// RE2 treats \xHH as a Unicode codepoint escape (which can expand to
	// multiple UTF-8 bytes), not a raw byte literal, so it cannot reliably
	// match arbitrary single bytes against binary data. Direct byte
	// comparison is both correct and simpler here.
	pattern := make([]byte, len(tokens))
	mask := make([]bool, len(tokens))
	for i, t := range tokens {
		if t == "??" {
			mask[i] = true
			continue
		}
		b, err := hex.DecodeString(t)
		if err != nil || len(b) != 1 {
			return decodedHex{}, false, fmt.Errorf("invalid hex byte token %q", t)
		}
		pattern[i] = b[0]
	}
	return decodedHex{pattern: pattern, wildcardMask: mask}, true, nil
}

// matchWildcardPattern reports whether pattern (with wildcardMask marking
// "any byte" positions) occurs anywhere in data.
func matchWildcardPattern(data, pattern []byte, wildcardMask []bool) bool {
	if len(pattern) == 0 || len(pattern) > len(data) {
		return false
	}
	for start := 0; start <= len(data)-len(pattern); start++ {
		match := true
		for i, want := range pattern {
			if wildcardMask[i] {
				continue
			}
			if data[start+i] != want {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// --- Condition expression parsing ------------------------------------------
//
// Small recursive-descent parser for the condition: grammar described above.
// Grammar (lowest to highest precedence):
//
//	expr    := orExpr
//	orExpr  := andExpr ("or" andExpr)*
//	andExpr := unary ("and" unary)*
//	unary   := "not" unary | atom
//	atom    := "(" expr ")" | countOf | "$" IDENT
//	countOf := (NUMBER | "any" | "all") "of" ("them" | "(" idlist ")")

type conditionNode interface {
	eval(hits map[string]bool) bool
}

type stringRefNode struct{ name string }

func (n stringRefNode) eval(hits map[string]bool) bool { return hits[n.name] }

type notNode struct{ inner conditionNode }

func (n notNode) eval(hits map[string]bool) bool { return !n.inner.eval(hits) }

type binNode struct {
	op    string // "and" / "or"
	left  conditionNode
	right conditionNode
}

func (n binNode) eval(hits map[string]bool) bool {
	if n.op == "and" {
		return n.left.eval(hits) && n.right.eval(hits)
	}
	return n.left.eval(hits) || n.right.eval(hits)
}

// countOfNode implements "any of them", "all of them", "N of them", and
// "N of ($a,$b,...)". targets is always the fully-resolved list of $names
// this node ranges over (resolved at parse time, including for "them").
type countOfNode struct {
	min     int // required number of matches; -1 means "all"
	targets []string
}

func (n countOfNode) eval(hits map[string]bool) bool {
	count := 0
	for _, t := range n.targets {
		if hits[t] {
			count++
		}
	}
	if n.min == -1 {
		return count == len(n.targets) && len(n.targets) > 0
	}
	return count >= n.min
}

type condParser struct {
	toks []string
	pos  int
	all  []string // every $name declared in the rule, for resolving "them"
}

var condTokenRe = regexp.MustCompile(`\$\w+|\w+|\(|\)|,`)

func parseCondition(src string, allNames []string) (conditionNode, error) {
	toks := condTokenRe.FindAllString(src, -1)
	p := &condParser{toks: toks, all: allNames}
	node, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected trailing tokens starting at %q", p.peek())
	}
	return node, nil
}

func (p *condParser) peek() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos]
}

func (p *condParser) next() string {
	t := p.peek()
	p.pos++
	return t
}

func (p *condParser) parseExpr() (conditionNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = binNode{op: "or", left: left, right: right}
	}
	return left, nil
}

func (p *condParser) parseAnd() (conditionNode, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = binNode{op: "and", left: left, right: right}
	}
	return left, nil
}

func (p *condParser) parseUnary() (conditionNode, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.next()
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return notNode{inner: inner}, nil
	}
	return p.parseAtom()
}

func (p *condParser) parseAtom() (conditionNode, error) {
	tok := p.peek()
	switch {
	case tok == "":
		return nil, fmt.Errorf("unexpected end of condition")
	case tok == "(":
		p.next()
		node, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("expected ')', got %q", p.peek())
		}
		p.next()
		return node, nil
	case strings.HasPrefix(tok, "$"):
		p.next()
		return stringRefNode{name: tok}, nil
	case strings.EqualFold(tok, "any"), strings.EqualFold(tok, "all"), isNumberTok(tok):
		return p.parseCountOf()
	default:
		return nil, fmt.Errorf("unexpected token %q", tok)
	}
}

func isNumberTok(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

func (p *condParser) parseCountOf() (conditionNode, error) {
	quant := p.next() // "any" / "all" / number
	if !strings.EqualFold(p.peek(), "of") {
		return nil, fmt.Errorf("expected 'of' after %q, got %q", quant, p.peek())
	}
	p.next() // consume "of"

	var min int
	switch {
	case strings.EqualFold(quant, "any"):
		min = 1
	case strings.EqualFold(quant, "all"):
		min = -1
	default:
		n, err := strconv.Atoi(quant)
		if err != nil {
			return nil, fmt.Errorf("invalid count %q", quant)
		}
		min = n
	}

	var targets []string
	if strings.EqualFold(p.peek(), "them") {
		p.next()
		// Resolve "them" against every $name declared in the rule, not just
		// whichever strings happen to match at evaluation time.
		targets = append([]string{}, p.all...)
	} else if p.peek() == "(" {
		p.next()
		for {
			t := p.peek()
			if strings.HasPrefix(t, "$") {
				targets = append(targets, t)
				p.next()
			} else {
				return nil, fmt.Errorf("expected $name in count-of list, got %q", t)
			}
			if p.peek() == "," {
				p.next()
				continue
			}
			break
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("expected ')' to close count-of list, got %q", p.peek())
		}
		p.next()
	} else {
		return nil, fmt.Errorf("expected 'them' or '(' after 'of', got %q", p.peek())
	}

	return countOfNode{min: min, targets: targets}, nil
}

// --- Evaluation --------------------------------------------------------

// Match checks data against all strings declared in the rule and returns
// whether the rule's condition is satisfied, plus the names of strings that
// actually matched (for reporting purposes only — condition evaluation uses
// the full hits map, not this slice).
func (r *Rule) Match(data []byte) (bool, []string) {
	hits := make(map[string]bool, len(r.Strings))
	var matchedNames []string
	for _, rs := range r.Strings {
		matched := rs.matches(data)
		hits[rs.Name] = matched
		if matched {
			matchedNames = append(matchedNames, rs.Name)
		}
	}
	if r.Condition == nil {
		return false, matchedNames
	}
	return r.Condition.eval(hits), matchedNames
}

func (rs RuleString) matches(data []byte) bool {
	if rs.IsHex {
		if rs.hexPattern != nil {
			return matchWildcardPattern(data, rs.hexPattern, rs.hexMask)
		}
		return len(rs.Hex) > 0 && strings.Contains(string(data), string(rs.Hex))
	}
	if rs.re != nil {
		return rs.re.Match(data)
	}
	return strings.Contains(string(data), rs.Text)
}

// EvaluateAll runs every rule in the set against data and returns Findings
// for every rule whose condition matched.
func (rs *RuleSet) EvaluateAll(data []byte) []Finding {
	var findings []Finding
	for _, rule := range rs.Rules {
		matched, hitNames := rule.Match(data)
		if !matched {
			continue
		}
		desc := rule.Description
		if desc == "" {
			desc = fmt.Sprintf("Matched rule %s", rule.Name)
		}
		detail := fmt.Sprintf("%s (rule: %s, strings: %s)", desc, rule.Name, strings.Join(hitNames, ", "))
		findings = append(findings, Finding{
			Source:   "rule:" + rule.Name,
			Detail:   detail,
			Severity: rule.Severity,
		})
	}
	return findings
}
