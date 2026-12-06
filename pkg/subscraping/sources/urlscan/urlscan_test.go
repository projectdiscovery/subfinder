package urlscan

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rewriteTransport sends every request to the test server while preserving the
// original path/query, so the hardcoded urlscan.io URL reaches our handler.
type rewriteTransport struct {
	target *url.URL
}

func (r *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = r.target.Scheme
	req.URL.Host = r.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func newTestSession(t *testing.T, server *httptest.Server, domain string) *subscraping.Session {
	t.Helper()
	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	extractor, err := subscraping.NewSubdomainExtractor(domain)
	require.NoError(t, err)

	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key:         "urlscan",
		IsUnlimited: false,
		MaxCount:    math.MaxInt32,
		Duration:    time.Millisecond,
	})
	require.NoError(t, err)

	return &subscraping.Session{
		Client:           &http.Client{Transport: &rewriteTransport{target: target}, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
		Extractor:        extractor,
	}
}

func runSource(t *testing.T, source *Source, session *subscraping.Session, domain string) (subs []string, errs []error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "urlscan")

	for r := range source.Run(ctx, domain, session) {
		switch r.Type {
		case subscraping.Subdomain:
			subs = append(subs, r.Value)
		case subscraping.Error:
			errs = append(errs, r.Error)
		}
	}
	return
}

func TestSearchQuery(t *testing.T) {
	cases := map[string]string{
		"example.com":        "page.apexDomain:example.com OR task.apexDomain:example.com",
		"example.co.uk":      "page.apexDomain:example.co.uk OR task.apexDomain:example.co.uk",
		"dev.example.com":    "page.domain:*.dev.example.com OR task.domain:*.dev.example.com",
		"shop.example.co.uk": "page.domain:*.shop.example.co.uk OR task.domain:*.shop.example.co.uk",
	}
	for domain, want := range cases {
		assert.Equal(t, want, searchQuery(domain), domain)
	}
}

func TestUrlscanSource_QueriesScannedHostsWithKey(t *testing.T) {
	const domain = "example.com"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/search/", r.URL.Path)
		assert.Equal(t, "page.apexDomain:example.com OR task.apexDomain:example.com", r.URL.Query().Get("q"))
		assert.Equal(t, "100", r.URL.Query().Get("size"))
		assert.Equal(t, "test-key", r.Header.Get("api-key"))
		// A scan of an example.com page that redirected to a login provider: the
		// page fields belong to another site, the task fields to example.com.
		_, _ = fmt.Fprint(w, `{"results":[
			{"task":{"domain":"app.example.com","url":"https://app.example.com/login"},
			 "page":{"domain":"login.microsoftonline.com","url":"https://login.microsoftonline.com/x"}},
			{"task":{"domain":"www.example.com","url":"https://www.example.com/"},
			 "page":{"domain":"www.example.com","url":"https://cdn.example.com/a"}}
		],"has_more":false}`)
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, server, domain), domain)

	assert.Empty(t, errs)
	assert.Subset(t, subs, []string{"app.example.com", "www.example.com", "cdn.example.com"})
	assert.NotContains(t, subs, "login.microsoftonline.com")
	assert.Equal(t, 1, source.Statistics().Requests)
}

func TestUrlscanSource_FollowsSearchAfter(t *testing.T) {
	const domain = "example.com"
	var mu sync.Mutex
	var cursors []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cursors = append(cursors, r.URL.Query().Get("search_after"))
		n := len(cursors)
		mu.Unlock()
		if n == 1 {
			_, _ = fmt.Fprint(w, `{"results":[{"task":{"domain":"one.example.com"},"sort":[1733400000000,"abc"]}],"has_more":true}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"results":[{"task":{"domain":"two.example.com"},"sort":[1733300000000,"def"]}],"has_more":false}`)
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, server, domain), domain)

	assert.Empty(t, errs)
	assert.ElementsMatch(t, []string{"one.example.com", "two.example.com"}, subs)
	assert.Equal(t, []string{"", "1733400000000,abc"}, cursors)
}

func TestUrlscanSource_SubZoneUsesWildcard(t *testing.T) {
	const domain = "dev.example.com"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "page.domain:*.dev.example.com OR task.domain:*.dev.example.com", r.URL.Query().Get("q"))
		_, _ = fmt.Fprint(w, `{"results":[{"task":{"domain":"api.dev.example.com"}}],"has_more":false}`)
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, server, domain), domain)

	assert.Empty(t, errs)
	assert.Equal(t, []string{"api.dev.example.com"}, subs)
}
