package crtsh

import (
	"testing"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// The crt.sh source prefers a direct postgres connection. That connection
// cannot go through an HTTP proxy, so with -proxy set the source has to stay on
// the HTTP path: otherwise the domain being enumerated leaves the machine
// directly, in the clear, outside the proxy the user asked for.
func TestDatabasePathIsSkippedWhenAProxyIsSet(t *testing.T) {
	if useDatabase(&subscraping.Session{}) != true {
		t.Fatal("the database path has to be available when no proxy is set")
	}
	if useDatabase(&subscraping.Session{Proxy: "http://127.0.0.1:8080"}) {
		t.Fatal("the database path has to be skipped when a proxy is set")
	}
	if !useDatabase(nil) {
		t.Fatal("a nil session carries no proxy, so the database path stays available")
	}
}
