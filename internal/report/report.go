// Package report renders engine scan results as human-readable text or JSON,
// for use by both the CLI (terminal output) and the GUI (export-to-file).
package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/zionhilt/zionhilt/internal/engine"
)

// Banner is the ASCII logo shared by the CLI's startup banner and the GUI's
// "about" panel, so both surfaces present the same identity.
const Banner = `
 ________ ___  _   _ _   _ ___ _   _____
|__  /_ _/ _ \| \ | | | | |_ _| | |_   _|
  / / | | | | |  \| | |_| || || |   | |
 / /_ | | |_| | |\  |  _  || || |___| |
/____|___\___/|_| \_|_| |_|___|_____|_|

        threat scanner · file & url security
`

func verdictLabel(v engine.Verdict) string {
	switch v {
	case engine.VerdictMalicious:
		return "MALICIOUS"
	case engine.VerdictSuspicious:
		return "SUSPICIOUS"
	default:
		return "CLEAN"
	}
}

// FileText renders a single FileResult as plain text for the terminal.
func FileText(r engine.FileResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "File:     %s\n", r.Path)
	fmt.Fprintf(&sb, "Size:     %d bytes\n", r.SizeBytes)
	fmt.Fprintf(&sb, "SHA-256:  %s\n", r.SHA256)
	fmt.Fprintf(&sb, "MD5:      %s\n", r.MD5)
	fmt.Fprintf(&sb, "Verdict:  %s\n", verdictLabel(r.Verdict))
	if len(r.Findings) == 0 {
		sb.WriteString("Findings: none\n")
	} else {
		sb.WriteString("Findings:\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&sb, "  - [%s] %s: %s\n", strings.ToUpper(string(f.Severity)), f.Source, f.Detail)
		}
	}
	return sb.String()
}

// URLText renders a single URLResult as plain text for the terminal.
func URLText(r engine.URLResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "URL:      %s\n", r.URL)
	fmt.Fprintf(&sb, "Verdict:  %s\n", verdictLabel(r.Verdict))
	if len(r.Findings) == 0 {
		sb.WriteString("Findings: none\n")
	} else {
		sb.WriteString("Findings:\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&sb, "  - [%s] %s: %s\n", strings.ToUpper(string(f.Severity)), f.Source, f.Detail)
		}
	}
	return sb.String()
}

// SummaryText renders a directory ScanSummary as plain text, listing only
// non-clean files in detail (clean files are just counted) to keep CLI
// output readable on large scans.
func SummaryText(s engine.ScanSummary) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Scanned root: %s\n", s.RootPath)
	fmt.Fprintf(&sb, "Duration:     %s\n", s.FinishedAt.Sub(s.StartedAt).Round(1).String())
	fmt.Fprintf(&sb, "Files seen:   %d (clean: %d, suspicious: %d, malicious: %d, errors: %d)\n\n",
		s.FilesTotal, s.FilesClean, s.FilesSus, s.FilesMal, s.FilesErrors)

	for _, r := range s.Results {
		if r.Verdict == engine.VerdictClean {
			continue
		}
		sb.WriteString(FileText(r))
		sb.WriteString("\n")
	}
	if s.FilesSus == 0 && s.FilesMal == 0 {
		sb.WriteString("No suspicious or malicious files found.\n")
	}
	return sb.String()
}

// FileJSON renders a FileResult as indented JSON.
func FileJSON(r engine.FileResult) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// URLJSON renders a URLResult as indented JSON.
func URLJSON(r engine.URLResult) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// SummaryJSON renders a full ScanSummary (including clean files) as indented JSON.
func SummaryJSON(s engine.ScanSummary) ([]byte, error) {
	return json.MarshalIndent(s, "", "  ")
}
