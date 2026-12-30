package runner

import "testing"

func TestPreprocessDomainReducesAURLToItsHost(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		// Credentials before the @ are dropped.
		{"https://user:pass@example.com:8443/x", "example.com:8443"},
		{"https://user:pass@example.com/x", "example.com"},
		{"http://user@example.com", "example.com"},
		{"user@example.com", "example.com"},
		{"user:p@ss@example.com", "example.com"},
		// Any scheme, and a protocol-relative //, is removed.
		{"ftp://example.com/file", "example.com"},
		{"wss://example.com/socket", "example.com"},
		{"svn+ssh://example.com", "example.com"},
		{"FTP://Example.com", "example.com"},
		{"//example.com/path", "example.com"},
		{"//user@example.com", "example.com"},
		// An @ after the host belongs to the path and is cut with it.
		{"https://example.com/a@b", "example.com"},
		// Existing behavior is unchanged.
		{"https://example.com/path?q=1#f", "example.com"},
		{"http://example.com", "example.com"},
		{"example.com:8080", "example.com:8080"},
		{"example.com/path", "example.com"},
		{"EXAMPLE.COM", "example.com"},
		{"*.example.com", "*.example.com"},
		{"8.8.8.8", "8.8.8.8"},
	}
	for _, tt := range tests {
		if got := preprocessDomain(tt.in); got != tt.want {
			t.Errorf("preprocessDomain(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
