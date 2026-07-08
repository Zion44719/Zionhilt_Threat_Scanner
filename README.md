# Zionhilt Threat Scanner

A combined file + URL security scanner: hash-based signature matching, a
small YARA-style rule engine, content/filename heuristics, and a URL
blacklist + phishing-pattern heuristic checker.

This package contains the **engine** (`internal/engine`), **report
formatting** (`internal/report`), and the **CLI** (`cmd/zionhilt-cli`). The
GUI layer (Wails desktop app) is a separate next step — the engine already
exposes `NewEngineFromBytes` for that, so the GUI can embed its data files
directly into the binary via `go:embed` instead of reading from disk.

## Requirements

- Go 1.22 or newer

## Build

```bash
go build -o zionhilt-cli ./cmd/zionhilt-cli
```

## Run

```bash
# Scan a single file (uses ./data/{signatures.db,rules.yar,blacklist.csv} by default)
./zionhilt-cli file -path /path/to/file

# Scan a directory recursively
./zionhilt-cli folder -path /path/to/folder

# Check a URL
./zionhilt-cli url -u "http://example.com/path"

# JSON output (for scripting/CI)
./zionhilt-cli file -path /path/to/file -json

# Point at a different data directory
./zionhilt-cli file -path /path/to/file -data-dir /custom/data/path
```

### Exit codes

| Code | Meaning              |
|------|----------------------|
| 0    | Clean                |
| 1    | Usage/runtime error  |
| 2    | Malicious            |
| 3    | Suspicious           |

## Data files (`data/`)

- **`signatures.db`** — `hash,threat-name` pairs (SHA-256 or MD5, one per line). Ships with the canonical EICAR antivirus test file signature for safe end-to-end testing.
- **`rules.yar`** — YARA-style rules. Supports quoted text strings (`nocase`, `*` wildcard) and hex byte patterns (`{ 4D 5A ?? ?? }`), with conditions supporting `and`/`or`/`not`, parentheses, `N of (...)`, and `any`/`all of them`.
- **`blacklist.csv`** — `host,reason` pairs. Subdomains of a listed host also match (e.g. listing `evil.tk` also blocks `login.evil.tk`).

Edit these directly to customize detections — no recompiling needed for the CLI.

## Testing it safely

The repo includes the **real EICAR test string** (the industry-standard,
harmless file every antivirus vendor uses to verify detection pipelines).
To generate it yourself:

```bash
echo -n 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.com
./zionhilt-cli file -path eicar.com
```

This should report `MALICIOUS`, hit both the hash signature and the
`EICAR_Test_String` rule, and exit with code `2`.

## Running the test suite

```bash
go test ./...
```

## Project layout

```
cmd/zionhilt-cli/    CLI entry point
internal/engine/     Detection engine (hashing, rules, heuristics, URL checks)
internal/report/     Text/JSON report rendering + shared ASCII banner
data/                 Signature DB, rule set, URL blacklist (CLI loads these from disk)
```
