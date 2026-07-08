package engine

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
)

// SignatureDB maps a lowercase hex hash (SHA-256 or MD5) to a known threat name.
type SignatureDB struct {
	byHash map[string]string
}

// LoadSignatureDB reads a signature database from a file on disk.
// Used by the CLI, which loads its data files from disk for easy customization.
func LoadSignatureDB(path string) (*SignatureDB, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open signature db: %w", err)
	}
	defer f.Close()
	return LoadSignatureDBBytes(f)
}

// LoadSignatureDBBytes reads a signature database from any io.Reader of raw
// bytes. This is what lets the GUI embed its signature data directly into the
// binary (via go:embed) and load it without touching disk.
func LoadSignatureDBBytes(r io.Reader) (*SignatureDB, error) {
	db := &SignatureDB{byHash: make(map[string]string)}
	scanner := bufio.NewScanner(r)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Format: <hash>,<threat name>
		parts := strings.SplitN(line, ",", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("signature db line %d: malformed entry %q", lineNo, line)
		}
		hash := strings.ToLower(strings.TrimSpace(parts[0]))
		name := strings.TrimSpace(parts[1])
		if hash == "" || name == "" {
			return nil, fmt.Errorf("signature db line %d: empty hash or name", lineNo)
		}
		db.byHash[hash] = name
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read signature db: %w", err)
	}
	return db, nil
}

// Lookup checks a hex hash against the database and returns the threat name if found.
func (db *SignatureDB) Lookup(hash string) (string, bool) {
	name, ok := db.byHash[strings.ToLower(hash)]
	return name, ok
}

// Len returns the number of loaded signatures.
func (db *SignatureDB) Len() int {
	return len(db.byHash)
}

// HashFile computes the SHA-256 and MD5 of a file on disk.
func HashFile(path string) (sha256Hex, md5Hex string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", 0, fmt.Errorf("open file: %w", err)
	}
	defer f.Close()
	return HashReader(f)
}

// HashBytes computes the SHA-256 and MD5 of an in-memory byte slice.
func HashBytes(data []byte) (sha256Hex, md5Hex string, size int64) {
	s256 := sha256.Sum256(data)
	m5 := md5.Sum(data)
	return hex.EncodeToString(s256[:]), hex.EncodeToString(m5[:]), int64(len(data))
}

// HashReader computes the SHA-256 and MD5 of any io.Reader, streaming so large
// files don't need to be fully buffered in memory.
func HashReader(r io.Reader) (sha256Hex, md5Hex string, size int64, err error) {
	h256 := sha256.New()
	hM5 := md5.New()
	mw := io.MultiWriter(h256, hM5)
	n, err := io.Copy(mw, r)
	if err != nil {
		return "", "", 0, fmt.Errorf("hash reader: %w", err)
	}
	return hex.EncodeToString(h256.Sum(nil)), hex.EncodeToString(hM5.Sum(nil)), n, nil
}

// CheckSignatures hashes the given content and checks both hashes against db,
// appending a Finding to result for any match. content is the full file bytes,
// already loaded — callers that streamed the hash separately can skip this and
// call checkHashStrings directly.
func checkHashStrings(db *SignatureDB, sha256Hex, md5Hex string, result *FileResult) {
	if name, ok := db.Lookup(sha256Hex); ok {
		result.addFinding(Finding{
			Source:   "signature",
			Detail:   fmt.Sprintf("Matches known threat signature (SHA-256): %s", name),
			Severity: SeverityCritical,
		})
		return // one signature hit is enough, avoid double-reporting the same file
	}
	if name, ok := db.Lookup(md5Hex); ok {
		result.addFinding(Finding{
			Source:   "signature",
			Detail:   fmt.Sprintf("Matches known threat signature (MD5): %s", name),
			Severity: SeverityCritical,
		})
	}
}

// bytesReader is a small helper so callers with an in-memory []byte can reuse
// the io.Reader-based hashing path without an extra dependency.
func bytesReader(b []byte) io.Reader {
	return bytes.NewReader(b)
}
