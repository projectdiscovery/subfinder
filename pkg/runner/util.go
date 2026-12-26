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
	s = strings.ToLower(trimEntry(s))
	// Strip a leading http(s):// scheme and any path/query/fragment so entries
	// pasted as URLs (e.g. "https://8.8.8.8/foo?a=b") normalize to a bare host
	// usable by dnsx instead of silently failing.
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexAny(s, "/?#"); idx != -1 {
		s = s[:idx]
	}
	// Drop the root label of an FQDN ("example.com.") so the enumerator's
	// suffix check matches the normalized hosts reported by sources.
	s = strings.TrimSuffix(s, ".")
	// DNS, the sources and the suffix check all work on ASCII names, so an
	// internationalized domain has to be queried in its punycode form.
	return toASCII(s)
}

// toASCII returns the ASCII (punycode) form of an internationalized name, and
// s unchanged when it is already ASCII or cannot be converted. Sources report
// internationalized names in either form, and an input domain may be typed in
// either, so both are folded to the ASCII form that DNS and the sources use.
func toASCII(s string) string {
	if isASCII(s) {
		return s
	}
	if ascii, err := idna.Lookup.ToASCII(s); err == nil {
		return ascii
	}
	return s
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
	s = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(s)), ".")
	return toASCII(s)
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
	host := sourceHost(strings.TrimSpace(strings.ToLower(value)))
	return replacer.Replace(normalizeSubdomain(host))
}

// sourceHost returns the host part of a source value: a URL scheme, everything
// from the first "/", "?" or "#", and a numeric port are removed, so a path,
// query, fragment or port never joins the name.
func sourceHost(s string) string {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "http://"), "https://")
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
