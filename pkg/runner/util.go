package runner

import (
	"strings"

	"golang.org/x/net/idna"

	fileutil "github.com/projectdiscovery/utils/file"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

const (
	dohPrefix  = "doh:"
	trimCutset = "\n\t\"'` "
)

func loadFromFile(file string) ([]string, error) {
	var items []string
	for item, err := range fileutil.Lines(file) {
		if err != nil {
			return nil, err
		}
		item = preprocessResolver(item)
		if item == "" {
			continue
		}
		items = append(items, item)
	}
	return items, nil
}

// preprocessResolver keeps the URL of a DoH resolver
// ("doh:https://1.1.1.1/dns-query"): dnsx needs all of it, and its path and
// query are case-sensitive. Domains do not get this, because a domain becomes a
// file name in the output directory.
func preprocessResolver(s string) string {
	s = trimEntry(s)
	if len(s) >= len(dohPrefix) && strings.EqualFold(s[:len(dohPrefix)], dohPrefix) {
		return dohPrefix + s[len(dohPrefix):]
	}
	return preprocessDomain(s)
}

// trimEntry removes comments and surrounding quotes and spaces from a line of a list.
func trimEntry(s string) string {
	// Strip a UTF-8 BOM that editors on Windows prepend to list files so it
	// does not break comments, scheme stripping, or the suffix check.
	s = strings.TrimPrefix(s, "\ufeff")
	s = stringsutil.NormalizeWithOptions(s,
		stringsutil.NormalizeOptions{
			StripComments: true,
			TrimCutset:    trimCutset,
		},
	)
	// The comment is cut after the trim, so the closing quote of
	// "example.com" # note is still there.
	return strings.Trim(s, trimCutset)
}

func preprocessDomain(s string) string {
	s = trimEntry(s)
	// Strip a leading http(s):// scheme and any path/query/fragment so entries
	// pasted as URLs (e.g. "https://8.8.8.8/foo?a=b") normalize to a bare host
	// usable by dnsx instead of silently failing. The scheme is matched without
	// regard to case, the rest of the name is lowercased below.
	if len(s) >= 8 && strings.EqualFold(s[:8], "https://") {
		s = s[8:]
	} else if len(s) >= 7 && strings.EqualFold(s[:7], "http://") {
		s = s[7:]
	} else if idx := strings.Index(s, "://"); idx > 0 && isScheme(s[:idx]) {
		// Any other scheme ("ftp://example.com", "wss://example.com") is a URL too,
		// and leaving it on made "ftp:" the domain the enumerator looked up.
		s = s[idx+3:]
	} else if strings.HasPrefix(s, "//") {
		// A protocol-relative URL names the same host as its absolute form.
		s = s[2:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx != -1 {
		s = s[:idx]
	}
	// Credentials in a URL belong to the user, not to the name: left in place they
	// became the domain, so the provider was asked about "user:pass@example.com"
	// and -oD wrote an output file named after it.
	if idx := strings.LastIndex(s, "@"); idx != -1 {
		s = s[idx+1:]
	}
	// Drop the root label of an FQDN ("example.com.") so the enumerator's
	// suffix check matches the normalized hosts reported by sources. The
	// ideographic full stops are folded first, because the IDNA mapping would
	// otherwise turn one into the root dot this trim has already passed.
	s = strings.TrimSuffix(foldIDNSeparators(s), ".")
	// The IDNA mapping has to see the name as it was written: lowercasing first
	// turns U+0130 into "i" plus a combining dot, so "İ.com" would become
	// "i.com" instead of the "xn--i-9bb.com" the mapping gives.
	s = toASCII(s)
	return strings.ToLower(s)
}

// idnSeparators are the full-stop characters the IDNA mapping folds to a dot,
// such as the ideographic full stop a name copied from a web page can end with.
var idnSeparators = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

// foldIDNSeparators replaces the non-ASCII full stops with a dot, so a trailing
// one is trimmed like the root dot it stands for.
func foldIDNSeparators(s string) string {
	if isASCII(s) {
		return s
	}
	return idnSeparators.Replace(s)
}

// toASCII returns the ASCII (punycode) form of an internationalized name, and
// s unchanged when it is already ASCII or cannot be converted. Sources report
// internationalized names in either form, and an input domain may be typed in
// either, so both are folded to the ASCII form that DNS and the sources use.
// Only the labels that need converting are converted, so a wildcard or an
// underscore label, which the lookup profile rejects as a disallowed rune but
// subfinder accepts, is kept as it is.
func toASCII(s string) string {
	if isASCII(s) {
		return s
	}

	labels := strings.Split(idnSeparators.Replace(s), ".")
	converted := false

	for i, label := range labels {
		if isASCII(label) {
			continue
		}

		ascii, err := idna.Lookup.ToASCII(label)
		if err != nil || !isASCII(ascii) {
			// A label with no ASCII form leaves the whole name as it was, so the
			// ordinary validation decides about it.
			return s
		}

		labels[i] = ascii
		converted = true
	}

	if !converted {
		return s
	}

	return strings.Join(labels, ".")
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// normalizeSubdomain normalizes a subdomain reported by a source. Sources
// reporting hosts verbatim keep the FQDN trailing dot or mixed case, which
// the domain suffix check in the enumerator would otherwise reject.
func normalizeSubdomain(s string) string {
	s = strings.TrimSuffix(strings.TrimSpace(foldIDNSeparators(s)), ".")
	s = toASCII(s)
	return strings.ToLower(s)
}

// isValidSubdomain reports whether s is a valid DNS hostname under RFC 1123 / RFC 952.
func isValidSubdomain(s string) bool {
	// Domain names must be between 1 and 253 octets.
	if len(s) == 0 || len(s) > 253 {
		return false
	}

	labels := strings.Split(s, ".")
	for _, label := range labels {
		// Each label must be between 1 and 63 octets.
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		// Labels cannot begin or end with a hyphen.
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		// Characters must be alphanumeric, hyphen, or underscore (used in service/DKIM/DMARC records).
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

// sourceSubdomain returns the candidate subdomain in a raw source value,
// before the domain and syntax checks. The host is extracted first and
// normalized once, so "foo.example.com.." and "https://foo.example.com.."
// keep one dot and are rejected.
func sourceSubdomain(value string) string {
	// The value is not lowercased here: the IDNA mapping has to see the name as
	// the source wrote it, because lowercasing first turns U+0130 into an i with
	// a combining dot. normalizeSubdomain maps the name and lowercases after.
	host := sourceHost(strings.TrimSpace(value))
	// The bullet and wildcard markers go before the mapping: the lookup profile
	// accepts the bullet and would encode it into an xn-- label.
	// The full-stop variants are folded first, so "*。" is the "*." the replacer
	// matches.
	return normalizeSubdomain(replacer.Replace(foldIDNSeparators(host)))
}

// sourceHost returns the host part of a source value: a URL scheme, everything
// from the first "/", "?" or "#", and a numeric port are removed, so a path,
// query, fragment or port never joins the name.
func sourceHost(s string) string {
	// The scheme is matched without regard to case, since the value keeps its
	// case until normalizeSubdomain maps and lowercases it.
	if len(s) >= 8 && strings.EqualFold(s[:8], "https://") {
		s = s[8:]
	} else if len(s) >= 7 && strings.EqualFold(s[:7], "http://") {
		s = s[7:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if host, port, ok := strings.Cut(s, ":"); ok && isPort(port) {
		s = host
	}
	return s
}

func isPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// isScheme reports whether s has the shape of a URL scheme: a letter followed by
// letters, digits, "+", "-" or ".".
func isScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLetter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !(c >= '0' && c <= '9') && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}
