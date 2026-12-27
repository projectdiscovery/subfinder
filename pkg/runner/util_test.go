package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreprocessDomain(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"bare domain", "example.com", "example.com"},
		{"uppercase", "Example.COM", "example.com"},
		{"https scheme", "https://example.com", "example.com"},
		{"http scheme", "http://example.com", "example.com"},
		{"uppercase scheme and path", "HTTPS://Example.com/Path", "example.com"},
		{"scheme and path", "https://example.com/path/to", "example.com"},
		{"scheme and query", "http://example.com?a=b", "example.com"},
		{"scheme and fragment", "https://example.com#frag", "example.com"},
		{"path only", "example.com/foo", "example.com"},
		{"query only", "example.com?x=1", "example.com"},
		{"trailing slash", "example.com/", "example.com"},
		{"trailing dot", "example.com.", "example.com"},
		{"uppercase scheme and trailing dot", "HTTPS://Example.com./path", "example.com"},
		{"ip with scheme", "https://8.8.8.8", "8.8.8.8"},
		{"resolver host port kept", "8.8.8.8:53", "8.8.8.8:53"},
		{"doh is not kept for a domain", "doh:x/../../escaped", "doh:x"},
		{"quoted with comment", "\"example.com\" # note", "example.com"},
		{"wildcard kept", "*.example.com", "*.example.com"},
		{"quoted and spaced", "  \"example.com\" ", "example.com"},
		{"comment line", "# a comment", ""},
		{"inline comment", "example.com # note", "example.com"},
		{"utf8 bom", "\ufeffexample.com", "example.com"},
		{"utf8 bom and scheme", "\ufeffhttps://Example.com/path", "example.com"},
		{"utf8 bom comment", "\ufeff# a comment", ""},
		{"idn", "münchen.de", "xn--mnchen-3ya.de"},
		{"idn uppercase", "MÜNCHEN.de", "xn--mnchen-3ya.de"},
		{"idn with scheme and path", "https://München.DE/path", "xn--mnchen-3ya.de"},
		{"idn with trailing dot", "münchen.de.", "xn--mnchen-3ya.de"},
		{"idn wildcard label", "*.münchen.de", "*.xn--mnchen-3ya.de"},
		{"idn underscore label", "_dmarc.münchen.de", "_dmarc.xn--mnchen-3ya.de"},
		{"idn ideographic full stop", "münchen.de。", "xn--mnchen-3ya.de"},
		{"idn dotted capital i", "İ.com", "xn--i-9bb.com"},
		{"idn dotted capital i with scheme", "https://İ.com/x", "xn--i-9bb.com"},
		{"punycode kept", "xn--mnchen-3ya.de", "xn--mnchen-3ya.de"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := preprocessDomain(tt.in); got != tt.want {
				t.Fatalf("preprocessDomain(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizeSubdomain(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"bare subdomain", "www.example.com", "www.example.com"},
		{"trailing dot", "www.example.com.", "www.example.com"},
		{"uppercase", "WWW.Example.COM", "www.example.com"},
		{"uppercase and trailing dot", "WWW.EXAMPLE.COM.", "www.example.com"},
		{"wildcard kept", "*.sub.example.com", "*.sub.example.com"},
		{"wildcard and trailing dot", "*.sub.example.com.", "*.sub.example.com"},
		{"surrounding whitespace", "  www.example.com  ", "www.example.com"},
		{"surrounding newlines and tabs", "\t\nwww.example.com\n", "www.example.com"},
		{"idn", "a.münchen.de", "a.xn--mnchen-3ya.de"},
		{"idn uppercase and trailing dot", "A.MÜNCHEN.DE.", "a.xn--mnchen-3ya.de"},
		{"idn uppercase dotted capital i label", "A.İ.münchen.de", "a.xn--i-9bb.xn--mnchen-3ya.de"},
		{"idn wildcard and underscore labels", "*.a._dmarc.münchen.de", "*.a._dmarc.xn--mnchen-3ya.de"},
		{"idn ideographic full stop", "a.münchen.de。", "a.xn--mnchen-3ya.de"},
		{"idn dotted capital i", "İ.com", "xn--i-9bb.com"},
		{"punycode kept", "a.xn--mnchen-3ya.de", "a.xn--mnchen-3ya.de"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizeSubdomain(tt.in); got != tt.want {
				t.Fatalf("normalizeSubdomain(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsValidSubdomain(t *testing.T) {
	valid := []string{
		"example.com",
		"www.example.com",
		"sub.domain.example.com",
		"_dmarc.example.com",
		"_sip._tcp.example.com",
		"a-b-c.example.com",
		"123.example.com",
		"xn--fsqu00a.example.com",
	}
	for _, host := range valid {
		if !isValidSubdomain(host) {
			t.Errorf("expected %q to be valid", host)
		}
	}

	invalid := []string{
		"",
		"foo\nbar.example.com",
		"foo\r\nbar.example.com",
		"foo bar.example.com",
		"foo\tbar.example.com",
		"foo\x00bar.example.com",
		"-foo.example.com",
		"foo-.example.com",
		"foo..example.com",
		".example.com",
		"foo;bar.example.com",
		"foo:80.example.com",
		"foo@bar.example.com",
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a.", 130) + "com",
	}
	for _, host := range invalid {
		if isValidSubdomain(host) {
			t.Errorf("expected %q to be invalid", host)
		}
	}
}

func TestSubdomainPassesDomainGate(t *testing.T) {
	domain := "example.com"
	// Values as reported verbatim by sources that do not normalize their
	// output: trailing-dot FQDNs from DNS-centric APIs, mixed-case hosts
	// from certificate data and code search matches.
	for _, value := range []string{
		"www.example.com",
		"www.example.com.",
		"WWW.Example.com",
		"dev.EXAMPLE.com",
		"*.sub.example.com.",
		"https://www.EXAMPLE.com",
		"  sub.example.com  ",
	} {
		subdomain := sourceSubdomain(value)
		if !strings.HasSuffix(subdomain, "."+domain) || !isValidSubdomain(subdomain) {
			t.Fatalf("expected %q to pass the domain gate, got %q", value, subdomain)
		}
	}
	for _, value := range []string{
		"example.com",
		"notexample.com",
		"foo.example.com.evil.org",
		"foo\nbar.example.com",
		"foo\r\nbar.example.com",
		"foo bar.example.com",
		"foo\tbar.example.com",
		"foo\x00bar.example.com",
		"foo;bar.example.com",
		"-foo.example.com",
		"foo-.example.com",
	} {
		subdomain := sourceSubdomain(value)
		if strings.HasSuffix(subdomain, "."+domain) && isValidSubdomain(subdomain) {
			t.Fatalf("expected %q to be rejected by the domain gate, got %q", value, subdomain)
		}
	}
}

// A source reports an internationalized name in either form, and the input
// domain may be typed in either form: both have to reach the same host.
func TestIDNValuesPassTheDomainGate(t *testing.T) {
	for _, domain := range []string{"münchen.de", "xn--mnchen-3ya.de"} {
		gate := "." + preprocessDomain(domain)
		for _, value := range []string{"a.münchen.de", "a.xn--mnchen-3ya.de", "A.MÜNCHEN.DE.", "https://a.münchen.de/path"} {
			subdomain := sourceSubdomain(value)
			if subdomain != "a.xn--mnchen-3ya.de" {
				t.Fatalf("sourceSubdomain(%q) = %q, want the punycode host", value, subdomain)
			}
			if !strings.HasSuffix(subdomain, gate) || !isValidSubdomain(subdomain) {
				t.Fatalf("%q did not pass the domain gate for %q", value, domain)
			}
		}
	}
}

// A wildcard or underscore label is not converted away: the lookup profile
// rejects it as a disallowed rune, but subfinder accepts it as a host label.
func TestToASCIIKeepsWildcardAndUnderscoreLabels(t *testing.T) {
	tests := map[string]string{
		"*.a.münchen.de":       "*.a.xn--mnchen-3ya.de",
		"_dmarc.münchen.de":    "_dmarc.xn--mnchen-3ya.de",
		"a_b.c.münchen.de":     "a_b.c.xn--mnchen-3ya.de",
		"_sip._tcp.münchen.de": "_sip._tcp.xn--mnchen-3ya.de",
	}
	for in, want := range tests {
		if got := toASCII(in); got != want {
			t.Fatalf("toASCII(%q) = %q, want %q", in, got, want)
		}
	}
}

// A source value is not lowercased before the IDNA mapping, so a label such as
// İ converts to its own punycode form instead of becoming a plain "i".
func TestSourceSubdomainKeepsCaseForIDNMapping(t *testing.T) {
	for _, value := range []string{"A.İ.münchen.de", "https://A.İ.münchen.de/path", "  A.İ.münchen.de.  "} {
		if got := sourceSubdomain(value); got != "a.xn--i-9bb.xn--mnchen-3ya.de" {
			t.Fatalf("sourceSubdomain(%q) = %q, want a.xn--i-9bb.xn--mnchen-3ya.de", value, got)
		}
	}
}

// A name that cannot be converted is left as it is, so the ordinary validation
// still decides about it instead of the name being dropped or rewritten.
func TestToASCIIKeepsUnconvertibleNames(t *testing.T) {
	// A no-break space has no ASCII form in a host name, so the name cannot be
	// converted.
	name := "a\u00a0.example.com"
	if got := toASCII(name); got != name {
		t.Fatalf("toASCII(%q) = %q, want the name unchanged", name, got)
	}
	if isValidSubdomain(normalizeSubdomain(name)) {
		t.Fatal("a name that cannot be converted must not pass validation")
	}
}

func TestLoadFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.txt")
	content := "https://8.8.8.8\n\nexample.com/path\n# comment\n  http://sub.example.com?q=1  \n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}

	got, err := loadFromFile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []string{"8.8.8.8", "example.com", "sub.example.com"}
	if len(got) != len(want) {
		t.Fatalf("loadFromFile returned %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("loadFromFile returned %v, want %v", got, want)
		}
	}
}

func TestLoadFromFileMissing(t *testing.T) {
	if _, err := loadFromFile(filepath.Join(t.TempDir(), "does-not-exist.txt")); err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestLoadFromFileKeepsDoHResolvers(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"url", "doh:https://1.1.1.1/dns-query", "doh:https://1.1.1.1/dns-query"},
		{"method", "doh:https://1.1.1.1/dns-query:get # note", "doh:https://1.1.1.1/dns-query:get"},
		{"case", "doh:https://dns.example/Query?token=AbC", "doh:https://dns.example/Query?token=AbC"},
		{"quoted with comment", "\"doh:https://1.1.1.1/dns-query\" # note", "doh:https://1.1.1.1/dns-query"},
		{"upper case prefix", "DOH:https://dns.example/Query", "doh:https://dns.example/Query"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "resolvers.txt")
			if err := os.WriteFile(path, []byte(tt.in+"\n"), 0o600); err != nil {
				t.Fatalf("write temp file: %v", err)
			}
			got, err := loadFromFile(path)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != 1 || got[0] != tt.want {
				t.Fatalf("loadFromFile(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestSourceSubdomainStripsBulletBeforeMapping(t *testing.T) {
	tests := map[string]string{
		"•www.example.com":  "www.example.com",
		"•.sub.example.com": "sub.example.com",
		"a•b.example.com":   "ab.example.com",
		"www.example.com•":  "www.example.com",
		"*.a.example.com":   "a.example.com",
		"•a.münchen.de":     "a.xn--mnchen-3ya.de",
		"*。a.example.com":   "a.example.com",
		"•。a.example.com":   "a.example.com",
		"*．a.example.com":   "a.example.com",
	}
	for in, want := range tests {
		if got := sourceSubdomain(in); got != want {
			t.Errorf("sourceSubdomain(%q) = %q, want %q", in, got, want)
		}
	}
}
