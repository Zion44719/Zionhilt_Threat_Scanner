package engine

import (
	"bufio"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// URLBlacklist is a set of known-bad domains/hosts.
type URLBlacklist struct {
	hosts map[string]string // host -> reason/category
}

// LoadURLBlacklist reads a blacklist from a file on disk.
func LoadURLBlacklist(path string) (*URLBlacklist, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open url blacklist: %w", err)
	}
	defer f.Close()
	return LoadURLBlacklistBytes(f)
}

// LoadURLBlacklistBytes reads a blacklist from any io.Reader of raw bytes,
// allowing the GUI to embed its blacklist directly in the binary.
func LoadURLBlacklistBytes(r io.Reader) (*URLBlacklist, error) {
	bl := &URLBlacklist{hosts: make(map[string]string)}
	scanner := bufio.NewScanner(r)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Format: <host>,<reason>
		parts := strings.SplitN(line, ",", 2)
		host := strings.ToLower(strings.TrimSpace(parts[0]))
		reason := "known malicious host"
		if len(parts) == 2 {
			reason = strings.TrimSpace(parts[1])
		}
		if host == "" {
			return nil, fmt.Errorf("url blacklist line %d: empty host", lineNo)
		}
		bl.hosts[host] = reason
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read url blacklist: %w", err)
	}
	return bl, nil
}

// Lookup checks a hostname (and its parent domains) against the blacklist.
func (bl *URLBlacklist) Lookup(host string) (string, bool) {
	host = strings.ToLower(host)
	if reason, ok := bl.hosts[host]; ok {
		return reason, true
	}
	// Walk up parent domains: a.b.evil.com should match if evil.com is listed.
	labels := strings.Split(host, ".")
	for i := 1; i < len(labels)-1; i++ {
		parent := strings.Join(labels[i:], ".")
		if reason, ok := bl.hosts[parent]; ok {
			return reason, true
		}
	}
	return "", false
}

// Len returns the number of loaded blacklist entries.
func (bl *URLBlacklist) Len() int {
	return len(bl.hosts)
}

// --- URL heuristics ---------------------------------------------------

var (
	ipHostRe       = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$`)
	suspiciousTLDs = map[string]bool{
		"zip": true, "mov": true, "xyz": true, "top": true,
		"tk": true, "click": true, "work": true, "loan": true,
	}
	credentialLureWords = []string{
		"login", "signin", "verify", "account", "secure", "update",
		"confirm", "password", "billing", "support",
	}
	knownBrands = []string{
		"paypal", "apple", "microsoft", "google", "amazon", "facebook",
		"netflix", "bank", "irs", "dhl", "fedex",
	}
)

// CheckURL evaluates a single URL against the blacklist and a set of
// lightweight phishing/typosquatting heuristics, returning a populated result.
func CheckURL(rawURL string, bl *URLBlacklist) URLResult {
	result := URLResult{URL: rawURL, Verdict: VerdictClean, ScannedAt: time.Now().UTC()}

	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		// Try a best-effort prepend of scheme for bare-domain input like "evil.com/path"
		if u2, err2 := url.Parse("http://" + rawURL); err2 == nil && u2.Host != "" {
			u = u2
		} else {
			result.addFinding(Finding{
				Source:   "heuristic",
				Detail:   "Could not parse URL",
				Severity: SeverityLow,
			})
			return result
		}
	}
	host := u.Hostname()

	if reason, hit := bl.Lookup(host); hit {
		result.addFinding(Finding{
			Source:   "blacklist",
			Detail:   fmt.Sprintf("Host %q is on the known-malicious blacklist (%s)", host, reason),
			Severity: SeverityCritical,
		})
	}

	if ipHostRe.MatchString(host) {
		result.addFinding(Finding{
			Source:   "heuristic",
			Detail:   "URL uses a raw IP address instead of a domain name",
			Severity: SeverityMedium,
		})
	}

	if strings.Count(host, "-") >= 3 {
		result.addFinding(Finding{
			Source:   "heuristic",
			Detail:   "Domain contains an unusually high number of hyphens, common in lookalike domains",
			Severity: SeverityLow,
		})
	}

	labels := strings.Split(host, ".")
	if len(labels) > 0 {
		tld := strings.ToLower(labels[len(labels)-1])
		if suspiciousTLDs[tld] {
			result.addFinding(Finding{
				Source:   "heuristic",
				Detail:   fmt.Sprintf("Top-level domain %q is frequently abused for phishing/malware delivery", tld),
				Severity: SeverityLow,
			})
		}
	}

	// Brand impersonation: a known brand name appears in the host but the
	// host isn't that brand's actual domain. This catches both subdomain
	// abuse (paypal.com.security-check.ru) and the more common single-label
	// hyphenated typosquat (paypal-secure-login-verify-account.tk) — neither
	// pattern depends on how many dot-separated labels the host has, so
	// there's no label-count gate here.
	for _, brand := range knownBrands {
		if strings.Contains(host, brand) && !strings.HasSuffix(host, brand+".com") {
			result.addFinding(Finding{
				Source:   "heuristic",
				Detail:   fmt.Sprintf("Domain references brand %q but is not that brand's actual domain — possible impersonation", brand),
				Severity: SeverityHigh,
			})
			break
		}
	}

	lowerFull := strings.ToLower(rawURL)
	credHits := 0
	for _, w := range credentialLureWords {
		if strings.Contains(lowerFull, w) {
			credHits++
		}
	}
	if credHits >= 2 {
		result.addFinding(Finding{
			Source:   "heuristic",
			Detail:   "URL contains multiple credential-related keywords often used in phishing lures",
			Severity: SeverityMedium,
		})
	}

	if hasMixedScriptHomoglyph(host) {
		result.addFinding(Finding{
			Source:   "heuristic",
			Detail:   "Domain mixes character scripts (possible homoglyph/punycode spoofing)",
			Severity: SeverityHigh,
		})
	}

	if strings.HasPrefix(host, "xn--") || strings.Contains(host, ".xn--") {
		result.addFinding(Finding{
			Source:   "heuristic",
			Detail:   "Domain uses punycode encoding, sometimes used to spoof lookalike characters",
			Severity: SeverityLow,
		})
	}

	return result
}

// hasMixedScriptHomoglyph does a cheap check for hostnames mixing Latin
// letters with other alphabets that contain visually-similar glyphs
// (a common homoglyph attack vector).
func hasMixedScriptHomoglyph(host string) bool {
	hasLatin, hasOther := false, false
	for _, r := range host {
		switch {
		case unicode.Is(unicode.Latin, r):
			hasLatin = true
		case unicode.IsLetter(r) && !unicode.Is(unicode.Common, r):
			hasOther = true
		}
	}
	return hasLatin && hasOther
}
