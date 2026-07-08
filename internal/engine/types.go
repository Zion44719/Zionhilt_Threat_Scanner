// Package engine implements Zionhilt's detection core: hash-based signature
// matching, a YARA-style rule engine, heuristic checks, and URL reputation
// checks. It is designed to be used identically from the CLI (loading data
// files from disk) and from the GUI (loading data embedded in the binary).
package engine

import (
	"encoding/json"
	"time"
)

// Severity expresses how serious a finding is.
type Severity string

const (
	SeverityClean    Severity = "clean"
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// severityRank lets us compare severities ("is A worse than B?").
var severityRank = map[Severity]int{
	SeverityClean:    0,
	SeverityInfo:     1,
	SeverityLow:      2,
	SeverityMedium:   3,
	SeverityHigh:     4,
	SeverityCritical: 5,
}

// Worse returns true if s is strictly more severe than other.
func (s Severity) Worse(other Severity) bool {
	return severityRank[s] > severityRank[other]
}

// Verdict is the final classification of a scanned file or URL.
type Verdict string

const (
	VerdictClean      Verdict = "clean"
	VerdictSuspicious Verdict = "suspicious"
	VerdictMalicious  Verdict = "malicious"
)

// Finding is a single piece of evidence discovered during a scan
// (a signature hit, a matched rule, a triggered heuristic, etc).
type Finding struct {
	Source   string   `json:"source"` // e.g. "signature", "rule:Suspicious_Packer", "heuristic"
	Detail   string   `json:"detail"` // human-readable description
	Severity Severity `json:"severity"`
}

// FileResult is the outcome of scanning a single file.
type FileResult struct {
	Path      string    `json:"path"`
	SizeBytes int64     `json:"size_bytes"`
	SHA256    string    `json:"sha256"`
	MD5       string    `json:"md5"`
	ScannedAt time.Time `json:"scanned_at"`
	Verdict   Verdict   `json:"verdict"`
	Findings  []Finding `json:"findings"`
}

// URLResult is the outcome of checking a single URL.
type URLResult struct {
	URL       string    `json:"url"`
	ScannedAt time.Time `json:"scanned_at"`
	Verdict   Verdict   `json:"verdict"`
	Findings  []Finding `json:"findings"`
}

// ScanSummary aggregates results from a multi-file (directory) scan.
type ScanSummary struct {
	RootPath    string       `json:"root_path"`
	StartedAt   time.Time    `json:"started_at"`
	FinishedAt  time.Time    `json:"finished_at"`
	FilesTotal  int          `json:"files_total"`
	FilesClean  int          `json:"files_clean"`
	FilesSus    int          `json:"files_suspicious"`
	FilesMal    int          `json:"files_malicious"`
	FilesErrors int          `json:"files_errors"`
	Results     []FileResult `json:"results"`
}

// MarshalJSON ensures Findings serializes as [] rather than null when empty,
// since GUI/JS consumers of this JSON generally expect an array they can
// iterate without a null-check.
func (r FileResult) MarshalJSON() ([]byte, error) {
	type alias FileResult // avoid infinite recursion through MarshalJSON
	a := alias(r)
	if a.Findings == nil {
		a.Findings = []Finding{}
	}
	return json.Marshal(a)
}

// MarshalJSON ensures Findings serializes as [] rather than null when empty.
func (r URLResult) MarshalJSON() ([]byte, error) {
	type alias URLResult
	a := alias(r)
	if a.Findings == nil {
		a.Findings = []Finding{}
	}
	return json.Marshal(a)
}

// MarshalJSON ensures Results serializes as [] rather than null when empty.
func (s ScanSummary) MarshalJSON() ([]byte, error) {
	type alias ScanSummary
	a := alias(s)
	if a.Results == nil {
		a.Results = []FileResult{}
	}
	return json.Marshal(a)
}

// addFinding appends a finding and bumps the verdict if warranted.
func (r *FileResult) addFinding(f Finding) {
	r.Findings = append(r.Findings, f)
	r.recomputeVerdict()
}

func (r *FileResult) recomputeVerdict() {
	v := VerdictClean
	for _, f := range r.Findings {
		switch {
		case f.Severity == SeverityCritical || f.Severity == SeverityHigh:
			v = VerdictMalicious
		case f.Severity == SeverityMedium && v != VerdictMalicious:
			v = VerdictSuspicious
		case f.Severity == SeverityLow && v == VerdictClean:
			v = VerdictSuspicious
		}
	}
	r.Verdict = v
}

func (r *URLResult) addFinding(f Finding) {
	r.Findings = append(r.Findings, f)
	v := VerdictClean
	for _, ff := range r.Findings {
		switch {
		case ff.Severity == SeverityCritical || ff.Severity == SeverityHigh:
			v = VerdictMalicious
		case ff.Severity == SeverityMedium && v != VerdictMalicious:
			v = VerdictSuspicious
		case ff.Severity == SeverityLow && v == VerdictClean:
			v = VerdictSuspicious
		}
	}
	r.Verdict = v
}
