package certspotter

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rewriteTransport sends every request to the test server while preserving the
// original path/query, so the source's hardcoded api.certspotter.com URL still
// reaches our handler.
type rewriteTransport struct {
	target *url.URL
}

func (r *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = r.target.Scheme
	req.URL.Host = r.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func newTestSession(t *testing.T, server *httptest.Server, maxResults int) *subscraping.Session {
	t.Helper()
	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key:         "certspotter",
		IsUnlimited: false,
		MaxCount:    math.MaxInt32,
		Duration:    time.Millisecond,
	})
	require.NoError(t, err)

	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)

	return &subscraping.Session{
		Client:           &http.Client{Transport: &rewriteTransport{target: target}, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
		Extractor:        extractor,
		MaxResults:       maxResults,
	}
}

func runSource(t *testing.T, source *Source, session *subscraping.Session, domain string) (subs []string, errs []error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctxWithValue := context.WithValue(ctx, subscraping.CtxSourceArg, "certspotter")

	for r := range source.Run(ctxWithValue, domain, session) {
		switch r.Type {
		case subscraping.Subdomain:
			subs = append(subs, r.Value)
		case subscraping.Error:
			errs = append(errs, r.Error)
		}
	}
	return
}

func TestCertspotterSource_Metadata(t *testing.T) {
	source := &Source{}
	assert.Equal(t, "certspotter", source.Name())
	assert.True(t, source.IsDefault())
	assert.True(t, source.HasRecursiveSupport())
	assert.False(t, source.NeedsKey())
	assert.Equal(t, subscraping.OptionalKey, source.KeyRequirement())
}

// Without a key the source still queries the API, anonymously.
func TestCertspotterSource_NoApiKeyQueriesAnonymously(t *testing.T) {
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		assert.Empty(t, r.Header.Get("Authorization"), "no Authorization header without a key")
		assert.Equal(t, "example.com", r.URL.Query().Get("domain"))
		assert.Equal(t, "true", r.URL.Query().Get("include_subdomains"))
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			assert.Empty(t, r.URL.Query().Get("after"))
			_, _ = fmt.Fprint(w, `[{"id":"7","dns_names":["*.example.com","example.com","www.example.com","other.org"]}]`)
			return
		}
		assert.Equal(t, "7", r.URL.Query().Get("after"))
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer server.Close()

	source := &Source{}
	subs, errs := runSource(t, source, newTestSession(t, server, 0), "example.com")

	assert.Empty(t, errs)
	// The wildcard is kept for the runner, which strips "*."; other.org and the
	// bare apex are not subdomains of example.com.
	assert.ElementsMatch(t, []string{"*.example.com", "www.example.com"}, subs)
	assert.False(t, source.Statistics().Skipped)
	assert.Equal(t, 2, source.Statistics().Requests)
}

func TestCertspotterSource_SendsBearerKey(t *testing.T) {
	var gotAuth atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer server.Close()

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	_, errs := runSource(t, source, newTestSession(t, server, 0), "example.com")

	assert.Empty(t, errs)
	assert.Equal(t, "Bearer test-key", gotAuth.Load())
}

// The anonymous quota is small. Hitting it must stop paging with a clear error
// while keeping the subdomains already found.
func TestCertspotterSource_AnonymousRateLimitKeepsResults(t *testing.T) {
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) == 1 {
			_, _ = fmt.Fprint(w, `[{"id":"1","dns_names":["sub1.example.com"]}]`)
			return
		}
		http.Error(w, `{"code":"rate_limited"}`, http.StatusTooManyRequests)
	}))
	defer server.Close()

	source := &Source{}
	subs, errs := runSource(t, source, newTestSession(t, server, 0), "example.com")

	assert.Equal(t, []string{"sub1.example.com"}, subs)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "anonymous rate limit")
	assert.Contains(t, errs[0].Error(), "429")
	assert.Equal(t, int32(2), atomic.LoadInt32(&hits))
	assert.Equal(t, 1, source.Statistics().Errors)
}

// With no per-source limit the source walks the "after" cursor to the end and
// returns every subdomain, i.e. the default behaviour stays unbounded.
func TestCertspotterSource_FollowsCursorWhenUnlimited(t *testing.T) {
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		// Two issuances, then an empty page terminates pagination.
		if n < 3 {
			_, _ = fmt.Fprintf(w, `[{"id":"%d","dns_names":["sub%d.example.com"]}]`, n, n)
			return
		}
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer server.Close()

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})

	subs, errs := runSource(t, source, newTestSession(t, server, 0), "example.com")

	assert.Empty(t, errs)
	assert.ElementsMatch(t, []string{"sub1.example.com", "sub2.example.com"}, subs)
}

// When -max-results (session.MaxResults) is set, pagination must stop as soon
// as the limit is reached so a single domain can't drain an API quota.
func TestCertspotterSource_MaxResultsCapsPagination(t *testing.T) {
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		// Always return one issuance with a fresh id so the source would paginate
		// forever via the "after" cursor without the max-results cap.
		_, _ = fmt.Fprintf(w, `[{"id":"%d","dns_names":["sub%d.example.com"]}]`, n, n)
	}))
	defer server.Close()

	const limit = 3
	source := &Source{}
	source.AddApiKeys([]string{"test-key"})

	subs, errs := runSource(t, source, newTestSession(t, server, limit), "example.com")

	assert.Empty(t, errs, "no errors expected on the happy path")
	assert.Len(t, subs, limit, "should yield exactly max-results subdomains")
	assert.Equal(t, limit, source.Statistics().Requests, "request count must be capped by max-results")
	assert.Equal(t, int32(limit), atomic.LoadInt32(&hits))
}
