package runner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A domain pasted as a URL has to reduce to its host. Credentials in the
// authority used to become the domain, so the provider was asked about
// "user:pass@example.com" and -oD wrote an output file named after it, and a
// scheme other than http(s) left its own name behind ("ftp:").
func TestPreprocessDomainReducesAURLToItsHost(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"credentials are not part of the name", "https://user:pass@example.com:8443/x", "example.com:8443"},
		{"credentials without a port", "https://user:pass@example.com/x", "example.com"},
		{"a bare userinfo at sign", "user@example.com", "example.com"},
		{"another scheme", "ftp://example.com/file", "example.com"},
		{"a websocket scheme", "wss://example.com/socket", "example.com"},
		{"a protocol-relative url", "//example.com/path", "example.com"},
		{"http is unchanged", "http://example.com/path", "example.com"},
		{"a port on a bare host is kept", "example.com:8443", "example.com:8443"},
		{"a path on a bare host is dropped", "example.com/path?q=1", "example.com"},
		{"case is folded", "EXAMPLE.COM", "example.com"},
		{"a wildcard prefix survives", "*.example.com", "*.example.com"},
		{"an address is unchanged", "8.8.8.8", "8.8.8.8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, preprocessDomain(tc.input))
		})
	}
}
