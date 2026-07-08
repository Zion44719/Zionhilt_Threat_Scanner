package engine

import (
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Engine bundles all loaded detection data and exposes scan operations.
// The CLI builds one via NewEngine (loading data files from disk so techs
// can tweak signatures/rules/blacklist without recompiling). The GUI builds
// one via NewEngineFromBytes (loading data embedded in the binary via
// go:embed, for a single self-contained executable).
type Engine struct {
	Signatures *SignatureDB
	Rules      *RuleSet
	Blacklist  *URLBlacklist

	// MaxFileSize caps how much of a file is read into memory for rule
	// matching. 0 means "use the default" (32 MiB).
	MaxFileSize int64
}

const defaultMaxFileSize = 32 * 1024 * 1024 // 32 MiB

// EngineDataPaths points at the three on-disk data files used by NewEngine.
type EngineDataPaths struct {
	SignaturesPath string
	RulesPath      string
	BlacklistPath  string
}

// NewEngine builds an Engine by loading its three data files from disk.
// This is the path the CLI uses, so a technician can edit data/signatures.db,
// data/rules.yar, or data/blacklist.csv directly and rerun without recompiling.
func NewEngine(paths EngineDataPaths) (*Engine, error) {
	sigs, err := LoadSignatureDB(paths.SignaturesPath)
	if err != nil {
		return nil, fmt.Errorf("loading signatures: %w", err)
	}
	rules, err := LoadRuleSet(paths.RulesPath)
	if err != nil {
		return nil, fmt.Errorf("loading rules: %w", err)
	}
	bl, err := LoadURLBlacklist(paths.BlacklistPath)
	if err != nil {
		return nil, fmt.Errorf("loading blacklist: %w", err)
	}
	return &Engine{Signatures: sigs, Rules: rules, Blacklist: bl, MaxFileSize: defaultMaxFileSize}, nil
}

// EngineDataBytes holds the three data files as raw bytes, for embedding.
type EngineDataBytes struct {
	Signatures []byte
	Rules      []byte
	Blacklist  []byte
}

// NewEngineFromBytes builds an Engine entirely from in-memory byte slices.
// This is what the GUI uses: it embeds data/signatures.db, data/rules.yar,
// and data/blacklist.csv into the binary with go:embed and passes the
// resulting []byte slices here, producing a single self-contained executable
// with no external data file dependencies.
func NewEngineFromBytes(data EngineDataBytes) (*Engine, error) {
	sigs, err := LoadSignatureDBBytes(bytesReader(data.Signatures))
	if err != nil {
		return nil, fmt.Errorf("loading embedded signatures: %w", err)
	}
	rules, err := LoadRuleSetBytes(bytesReader(data.Rules))
	if err != nil {
		return nil, fmt.Errorf("loading embedded rules: %w", err)
	}
	bl, err := LoadURLBlacklistBytes(bytesReader(data.Blacklist))
	if err != nil {
		return nil, fmt.Errorf("loading embedded blacklist: %w", err)
	}
	return &Engine{Signatures: sigs, Rules: rules, Blacklist: bl, MaxFileSize: defaultMaxFileSize}, nil
}

func (e *Engine) maxFileSize() int64 {
	if e.MaxFileSize > 0 {
		return e.MaxFileSize
	}
	return defaultMaxFileSize
}

// --- File scanning ------------------------------------------------------

// suspiciousExtensions flags double-extension and script-disguised-as-doc tricks.
var suspiciousExtensions = map[string]bool{
	".exe.pdf": true, ".exe.doc": true, ".exe.jpg": true, ".exe.txt": true,
	".pdf.exe": true, ".doc.exe": true, ".jpg.exe": true, ".scr": true,
	".pif": true, ".vbs": true, ".js.exe": true, ".bat.exe": true,
}

// ScanFile scans a single file on disk and returns a populated FileResult.
func (e *Engine) ScanFile(path string) (FileResult, error) {
	info, err := os.Stat(path)
	if err != nil {
		return FileResult{}, fmt.Errorf("stat file: %w", err)
	}
	result := FileResult{
		Path:      path,
		SizeBytes: info.Size(),
		ScannedAt: time.Now().UTC(),
		Verdict:   VerdictClean,
	}

	sha256Hex, md5Hex, _, err := HashFile(path)
	if err != nil {
		return FileResult{}, fmt.Errorf("hash file: %w", err)
	}
	result.SHA256 = sha256Hex
	result.MD5 = md5Hex

	checkHashStrings(e.Signatures, sha256Hex, md5Hex, &result)
	e.checkDoubleExtension(path, &result)

	// Rule matching and content heuristics need the file's bytes in memory.
	// Cap how much we read so a multi-GB file can't blow up GUI memory.
	if info.Size() <= e.maxFileSize() {
		data, err := os.ReadFile(path)
		if err != nil {
			return FileResult{}, fmt.Errorf("read file: %w", err)
		}
		for _, f := range e.Rules.EvaluateAll(data) {
			result.addFinding(f)
		}
		e.checkContentHeuristics(data, &result)
	} else {
		result.addFinding(Finding{
			Source:   "heuristic",
			Detail:   fmt.Sprintf("File exceeds %d MiB scan limit; only hash/signature and extension checks were run", e.maxFileSize()/(1024*1024)),
			Severity: SeverityInfo,
		})
	}

	return result, nil
}

// ScanBytes scans in-memory content as if it were a file with the given
// display name (used by the GUI for drag-and-drop without writing to disk
// first, and useful for the CLI's stdin mode too).
func (e *Engine) ScanBytes(displayName string, data []byte) FileResult {
	sha256Hex, md5Hex, size := HashBytes(data)
	result := FileResult{
		Path:      displayName,
		SizeBytes: size,
		SHA256:    sha256Hex,
		MD5:       md5Hex,
		ScannedAt: time.Now().UTC(),
		Verdict:   VerdictClean,
	}
	checkHashStrings(e.Signatures, sha256Hex, md5Hex, &result)
	e.checkDoubleExtension(displayName, &result)
	for _, f := range e.Rules.EvaluateAll(data) {
		result.addFinding(f)
	}
	e.checkContentHeuristics(data, &result)
	return result
}

func (e *Engine) checkDoubleExtension(path string, result *FileResult) {
	lower := strings.ToLower(path)
	for ext := range suspiciousExtensions {
		if strings.HasSuffix(lower, ext) {
			result.addFinding(Finding{
				Source:   "heuristic",
				Detail:   fmt.Sprintf("Filename uses a disguised/double extension (%s), a common malware trick", ext),
				Severity: SeverityMedium,
			})
			return
		}
	}
}

// checkContentHeuristics looks for low-confidence-but-worth-flagging signals
// that aren't precise enough to be a "rule" but are cheap and useful:
// embedded PE headers inside non-executable extensions, suspiciously high
// entropy (packed/encrypted payload), and macro markers in Office files.
func (e *Engine) checkContentHeuristics(data []byte, result *FileResult) {
	if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		lower := strings.ToLower(result.Path)
		if !strings.HasSuffix(lower, ".exe") && !strings.HasSuffix(lower, ".dll") && !strings.HasSuffix(lower, ".sys") {
			result.addFinding(Finding{
				Source:   "heuristic",
				Detail:   "File contains a Windows executable (MZ) header despite its extension suggesting otherwise",
				Severity: SeverityHigh,
			})
		}
	}

	if strings.Contains(string(data), "vbaProject.bin") || strings.Contains(string(data), "Macros") && strings.Contains(string(data), "VBA") {
		result.addFinding(Finding{
			Source:   "heuristic",
			Detail:   "Document contains embedded macro code, a common phishing/malware delivery vector",
			Severity: SeverityMedium,
		})
	}

	if len(data) >= 256 {
		ent := shannonEntropy(data)
		if ent > 7.5 {
			result.addFinding(Finding{
				Source:   "heuristic",
				Detail:   fmt.Sprintf("File has very high byte entropy (%.2f/8.0), consistent with packed or encrypted payloads", ent),
				Severity: SeverityLow,
			})
		}
	}
}

func shannonEntropy(data []byte) float64 {
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	total := float64(len(data))
	var entropy float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// --- Directory scanning --------------------------------------------------

// ScanDirectory walks root and scans every regular file found within it.
func (e *Engine) ScanDirectory(root string) (ScanSummary, error) {
	summary := ScanSummary{RootPath: root, StartedAt: time.Now().UTC()}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			summary.FilesErrors++
			return nil // keep walking despite a single bad entry
		}
		if d.IsDir() {
			return nil
		}
		summary.FilesTotal++
		res, scanErr := e.ScanFile(path)
		if scanErr != nil {
			summary.FilesErrors++
			return nil
		}
		summary.Results = append(summary.Results, res)
		switch res.Verdict {
		case VerdictClean:
			summary.FilesClean++
		case VerdictSuspicious:
			summary.FilesSus++
		case VerdictMalicious:
			summary.FilesMal++
		}
		return nil
	})

	summary.FinishedAt = time.Now().UTC()
	if err != nil {
		return summary, fmt.Errorf("walk directory: %w", err)
	}
	return summary, nil
}

// --- URL scanning ---------------------------------------------------------

// ScanURL checks a single URL against the blacklist and heuristics.
func (e *Engine) ScanURL(rawURL string) URLResult {
	return CheckURL(rawURL, e.Blacklist)
}

// ScanURLs checks a batch of URLs.
func (e *Engine) ScanURLs(urls []string) []URLResult {
	results := make([]URLResult, 0, len(urls))
	for _, u := range urls {
		results = append(results, e.ScanURL(u))
	}
	return results
}
