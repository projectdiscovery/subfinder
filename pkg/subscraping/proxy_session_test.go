package subscraping

import "testing"

// The session has to record the proxy that actually took effect, because a
// source that opens a connection of its own asks it before doing so.
func TestNewSessionRecordsTheEffectiveProxy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		proxy string
		want  bool
	}{
		{"no proxy", "", false},
		{"valid proxy", "http://127.0.0.1:8080", true},
		{"invalid proxy is not used", "://not a url", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := NewSession("example.com", tc.proxy, nil, 10)
			if err != nil {
				t.Fatal(err)
			}
			if got := session.HasProxy(); got != tc.want {
				t.Fatalf("HasProxy() = %v, want %v", got, tc.want)
			}
		})
	}
}
