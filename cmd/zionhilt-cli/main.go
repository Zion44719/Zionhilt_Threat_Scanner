// Command zionhilt-cli is the command-line interface to the Zionhilt
// detection engine. It loads its signature database, rule set, and URL
// blacklist from data files on disk (see -data-dir), so a technician can
// edit those files directly without recompiling.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zionhilt/zionhilt/internal/engine"
	"github.com/zionhilt/zionhilt/internal/report"
)

// Exit codes are deliberately stable so the CLI can be used in scripts/CI:
//
//	0 = clean, no findings
//	1 = usage or runtime error (couldn't complete the scan)
//	2 = malicious content found
//	3 = suspicious (but not malicious) content found
const (
	exitClean      = 0
	exitError      = 1
	exitMalicious  = 2
	exitSuspicious = 3
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return exitError
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "file":
		return runFile(rest)
	case "folder":
		return runFolder(rest)
	case "url":
		return runURL(rest)
	case "version", "-v", "--version":
		fmt.Print(report.Banner)
		return exitClean
	case "-h", "--help", "help":
		printUsage()
		return exitClean
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", sub)
		printUsage()
		return exitError
	}
}

func printUsage() {
	fmt.Print(report.Banner)
	fmt.Println(`Usage:
  zionhilt-cli file   -path <file>    [-data-dir <dir>] [-json]
  zionhilt-cli folder -path <dir>     [-data-dir <dir>] [-json]
  zionhilt-cli url    -u <url>        [-data-dir <dir>] [-json]
  zionhilt-cli version
  zionhilt-cli help

Flags:
  -data-dir   Directory containing signatures.db, rules.yar, blacklist.csv
              (default "data")
  -json       Emit JSON instead of human-readable text

Exit codes:
  0 clean   1 error   2 malicious   3 suspicious`)
}

func defaultDataPaths(dataDir string) engine.EngineDataPaths {
	return engine.EngineDataPaths{
		SignaturesPath: filepath.Join(dataDir, "signatures.db"),
		RulesPath:      filepath.Join(dataDir, "rules.yar"),
		BlacklistPath:  filepath.Join(dataDir, "blacklist.csv"),
	}
}

func buildEngine(dataDir string) (*engine.Engine, error) {
	return engine.NewEngine(defaultDataPaths(dataDir))
}

func runFile(args []string) int {
	fs := flag.NewFlagSet("file", flag.ContinueOnError)
	path := fs.String("path", "", "path to the file to scan")
	dataDir := fs.String("data-dir", "data", "directory containing signature/rule/blacklist data files")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if *path == "" {
		fmt.Fprintln(os.Stderr, "file: -path is required")
		return exitError
	}

	eng, err := buildEngine(*dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return exitError
	}

	result, err := eng.ScanFile(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return exitError
	}

	if *asJSON {
		b, err := report.FileJSON(result)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return exitError
		}
		fmt.Println(string(b))
	} else {
		fmt.Print(report.FileText(result))
	}

	return exitCodeForVerdict(result.Verdict)
}

func runFolder(args []string) int {
	fs := flag.NewFlagSet("folder", flag.ContinueOnError)
	path := fs.String("path", "", "path to the directory to scan")
	dataDir := fs.String("data-dir", "data", "directory containing signature/rule/blacklist data files")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if *path == "" {
		fmt.Fprintln(os.Stderr, "folder: -path is required")
		return exitError
	}

	eng, err := buildEngine(*dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return exitError
	}

	summary, err := eng.ScanDirectory(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return exitError
	}

	if *asJSON {
		b, err := report.SummaryJSON(summary)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return exitError
		}
		fmt.Println(string(b))
	} else {
		fmt.Print(report.SummaryText(summary))
	}

	switch {
	case summary.FilesMal > 0:
		return exitMalicious
	case summary.FilesSus > 0:
		return exitSuspicious
	default:
		return exitClean
	}
}

func runURL(args []string) int {
	fs := flag.NewFlagSet("url", flag.ContinueOnError)
	target := fs.String("u", "", "URL to check")
	dataDir := fs.String("data-dir", "data", "directory containing signature/rule/blacklist data files")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if *target == "" {
		fmt.Fprintln(os.Stderr, "url: -u is required")
		return exitError
	}

	eng, err := buildEngine(*dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return exitError
	}

	result := eng.ScanURL(*target)

	if *asJSON {
		b, err := report.URLJSON(result)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return exitError
		}
		fmt.Println(string(b))
	} else {
		fmt.Print(report.URLText(result))
	}

	return exitCodeForVerdict(result.Verdict)
}

func exitCodeForVerdict(v engine.Verdict) int {
	switch v {
	case engine.VerdictMalicious:
		return exitMalicious
	case engine.VerdictSuspicious:
		return exitSuspicious
	default:
		return exitClean
	}
}
