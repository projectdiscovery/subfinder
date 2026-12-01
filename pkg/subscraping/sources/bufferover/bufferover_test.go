package bufferover

import (
	"context"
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

func run(t *testing.T, status int, body string) (hosts []string, errs []error, stats subscraping.Statistics) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{Key: "bufferover", MaxCount: math.MaxInt32, Duration: time.Millisecond})
	require.NoError(t, err)
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{
		Client:           &http.Client{Transport: &rewriteTransport{target: target}, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
		Extractor:        extractor,
	}
	ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, "bufferover")

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	for result := range source.Run(ctx, "example.com", session) {
		switch result.Type {
		case subscraping.Subdomain:
			hosts = append(hosts, result.Value)
		case subscraping.Error:
			errs = append(errs, result.Error)
		}
	}
	return hosts, errs, source.Statistics()
}

func TestBufferoverParsesResults(t *testing.T) {
	hosts, errs, _ := run(t, http.StatusOK, `{"Results":["1.2.3.4,www.example.com"]}`)
	require.Empty(t, errs)
	require.Equal(t, []string{"www.example.com"}, hosts)
}

func TestBufferoverReportsRejectedRequest(t *testing.T) {
	hosts, errs, stats := run(t, http.StatusForbidden, `{"message":"Forbidden"}`)
	require.Empty(t, hosts)
	require.Len(t, errs, 1)
	require.Contains(t, errs[0].Error(), "403")
	require.Equal(t, 1, stats.Errors)
}
