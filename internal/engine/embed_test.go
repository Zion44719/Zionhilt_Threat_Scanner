package engine

import (
	"os"
	"testing"
)

func TestNewEngineFromBytesMatchesDiskEngine(t *testing.T) {
	sigBytes, err := os.ReadFile("../../data/signatures.db")
	if err != nil {
		t.Fatalf("reading signatures.db: %v", err)
	}
	rulesBytes, err := os.ReadFile("../../data/rules.yar")
	if err != nil {
		t.Fatalf("reading rules.yar: %v", err)
	}
	blBytes, err := os.ReadFile("../../data/blacklist.csv")
	if err != nil {
		t.Fatalf("reading blacklist.csv: %v", err)
	}

	eng, err := NewEngineFromBytes(EngineDataBytes{
		Signatures: sigBytes,
		Rules:      rulesBytes,
		Blacklist:  blBytes,
	})
	if err != nil {
		t.Fatalf("NewEngineFromBytes failed: %v", err)
	}

	// EICAR string should trip both the signature and the rule, exactly like
	// the disk-loaded engine does (verified separately via the CLI).
	eicar := []byte("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
	result := eng.ScanBytes("eicar.com", eicar)
	if result.Verdict != VerdictMalicious {
		t.Fatalf("expected malicious verdict for EICAR via bytes-loaded engine, got %s", result.Verdict)
	}
	foundSig, foundRule := false, false
	for _, f := range result.Findings {
		if f.Source == "signature" {
			foundSig = true
		}
		if f.Source == "rule:EICAR_Test_String" {
			foundRule = true
		}
	}
	if !foundSig || !foundRule {
		t.Fatalf("expected both signature and rule hits, got findings: %+v", result.Findings)
	}

	// Blacklist should also work identically.
	urlResult := eng.ScanURL("http://sub.malware-test-payload.invalid/x")
	if urlResult.Verdict != VerdictMalicious {
		t.Fatalf("expected malicious verdict for blacklisted URL via bytes-loaded engine, got %s", urlResult.Verdict)
	}
}
