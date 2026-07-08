package engine

import "testing"

func TestHexWildcardMatchesBinaryData(t *testing.T) {
	rs, err := parseRuleString("$marker", "{ DE AD BE EF ?? ?? CA FE }")
	if err != nil {
		t.Fatalf("parseRuleString failed: %v", err)
	}
	// Bytes that satisfy the pattern: DE AD BE EF <any> <any> CA FE
	data := []byte{0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0xCA, 0xFE, 0x00}
	if !rs.matches(data) {
		t.Fatalf("expected hex wildcard pattern to match binary data, got no match")
	}
	nonMatch := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0xCA, 0xFF}
	if rs.matches(nonMatch) {
		t.Fatalf("expected hex wildcard pattern NOT to match this data, but it matched")
	}
}

func TestHexLiteralNoWildcard(t *testing.T) {
	rs, err := parseRuleString("$mz", "{ 4D 5A }")
	if err != nil {
		t.Fatalf("parseRuleString failed: %v", err)
	}
	if !rs.matches([]byte{0x4D, 0x5A, 0x90, 0x00}) {
		t.Fatalf("expected MZ header match")
	}
	if rs.matches([]byte{0x50, 0x4B, 0x03, 0x04}) {
		t.Fatalf("expected no match against ZIP header bytes")
	}
}
