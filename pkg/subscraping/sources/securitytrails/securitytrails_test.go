package securitytrails

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type rewriteTransport struct{ target *url.URL }

func (r *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme, req.URL.Host = r.target.Scheme, r.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

// run serves the free-plan flow: the list endpoint is forbidden and the
// subdomains endpoint returns labels relative to the apex, whatever subdomain
// was asked for.
func run(t *testing.T, domain string, labels []string) []string {
	t.Helper()
	var hosts []string
	for _, result := range serve(t, domain, map[string]any{"subdomains": labels}) {
		require.NotEqual(t, subscraping.Error, result.Type, result.Error)
		hosts = append(hosts, result.Value)
	}
	return hosts
}

func serve(t *testing.T, domain string, body map[string]any) []subscraping.Result {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{Key: "securitytrails", MaxCount: math.MaxInt32, Duration: time.Millisecond})
	require.NoError(t, err)
	session := &subscraping.Session{
		Client:           &http.Client{Transport: &rewriteTransport{target: target}, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
	}
	ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, "securitytrails")

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	var results []subscraping.Result
	for result := range source.Run(ctx, domain, session) {
		results = append(results, result)
	}
	return results
}

func TestSecuritytrailsSubdomainLabels(t *testing.T) {
	labels := []string{"www", "dev", "api.dev", "x.api.dev."}

	require.Equal(t, []string{"www.example.com", "dev.example.com", "api.dev.example.com", "x.api.dev.example.com"}, run(t, "example.com", labels))
	require.Equal(t, []string{"api.dev.example.com", "x.api.dev.example.com"}, run(t, "dev.example.com", labels))
	require.Equal(t, []string{"www.example.co.uk"}, run(t, "example.co.uk", []string{"www"}))
	require.Equal(t, []string{"www.Example.co.uk"}, run(t, "Example.co.uk", []string{"www"}))

	privateLabels := []string{"www", "foo.cloud", "api.foo.cloud"}
	require.Equal(t, []string{"foo.cloud.fedoraproject.org", "api.foo.cloud.fedoraproject.org"}, run(t, "cloud.fedoraproject.org", privateLabels))
	require.Equal(t, []string{"api.foo.cloud.fedoraproject.org"}, run(t, "foo.cloud.fedoraproject.org", privateLabels))
}

func TestSecuritytrailsReportsPlanLimit(t *testing.T) {
	results := serve(t, "example.com", map[string]any{
		"subdomains":      []string{"www", "dev"},
		"subdomain_count": 5,
		"meta":            map[string]any{"limit_reached": true},
	})

	require.Len(t, results, 3)
	require.Equal(t, subscraping.Subdomain, results[0].Type)
	require.Equal(t, subscraping.Subdomain, results[1].Type)
	require.Equal(t, subscraping.Error, results[2].Type)
	require.EqualError(t, results[2].Error, "results truncated at 2 of 5 subdomains by the plan limit")
}
