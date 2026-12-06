package shodan

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rewriteTransport sends every request to the test server while preserving the
// original path/query, so the hardcoded api.shodan.io URL reaches our handler.
type rewriteTransport struct {
	target *url.URL
}

func (r *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = r.target.Scheme
	req.URL.Host = r.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func newSession(t *testing.T, transport http.RoundTripper, maxResults int) *subscraping.Session {
	t.Helper()
	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key:         "shodan",
		IsUnlimited: false,
		MaxCount:    math.MaxInt32,
		Duration:    time.Millisecond,
	})
	require.NoError(t, err)

	return &subscraping.Session{
		Client:           &http.Client{Transport: transport, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
		MaxResults:       maxResults,
	}
}

func newTestSession(t *testing.T, server *httptest.Server, maxResults int) *subscraping.Session {
	t.Helper()
	target, err := url.Parse(server.URL)
	require.NoError(t, err)
	return newSession(t, &rewriteTransport{target: target}, maxResults)
}

func runSource(t *testing.T, source *Source, session *subscraping.Session, domain string) (subs []string, errs []error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "shodan")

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

func TestShodanSource_Metadata(t *testing.T) {
	source := &Source{}
	assert.Equal(t, "shodan", source.Name())
	assert.True(t, source.IsDefault())
	assert.False(t, source.HasRecursiveSupport())
	assert.True(t, source.NeedsKey())
	assert.Equal(t, subscraping.RequiredKey, source.KeyRequirement())
}

// The API lists the apex as an empty label and its wildcard record as "*";
// neither may come out as ".example.com" or "*.example.com".
func TestShodanSource_SkipsApexAndWildcardLabels(t *testing.T) {
	var mu sync.Mutex
	var pages []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/dns/domain/example.com", r.URL.Path)
		assert.Equal(t, "test-key", r.URL.Query().Get("key"))
		mu.Lock()
		pages = append(pages, r.URL.Query().Get("page"))
		n := len(pages)
		mu.Unlock()
		if n == 1 {
			_, _ = fmt.Fprint(w, `{"domain":"example.com","subdomains":["www","","*","api"],"more":true}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"domain":"example.com","subdomains":["dev"],"more":false}`)
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, server, 0), "example.com")

	assert.Empty(t, errs)
	assert.Equal(t, []string{"www.example.com", "api.example.com", "dev.example.com"}, subs)
	assert.Equal(t, []string{"1", "2"}, pages)
	assert.Equal(t, 3, source.Statistics().Results)
}

type trackedBody struct {
	io.Reader
	closed atomic.Bool
}

func (b *trackedBody) Close() error {
	b.closed.Store(true)
	return nil
}

// Each page's response must be released before the next page is requested,
// not held open until the whole run ends.
func TestShodanSource_ReleasesEachPageBeforeNextRequest(t *testing.T) {
	var mu sync.Mutex
	var bodies []*trackedBody
	var openAtRequest []int
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		open := 0
		for _, b := range bodies {
			if !b.closed.Load() {
				open++
			}
		}
		openAtRequest = append(openAtRequest, open)
		more := len(bodies) < 2
		body := &trackedBody{Reader: strings.NewReader(fmt.Sprintf(`{"domain":"example.com","subdomains":["p%d"],"more":%t}`, len(bodies)+1, more))}
		bodies = append(bodies, body)
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: body, Request: req}, nil
	})

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newSession(t, transport, 0), "example.com")

	assert.Empty(t, errs)
	assert.Equal(t, []string{"p1.example.com", "p2.example.com", "p3.example.com"}, subs)
	assert.Equal(t, []int{0, 0, 0}, openAtRequest, "a previous page was still open when the next one was requested")
	for i, b := range bodies {
		assert.True(t, b.closed.Load(), "page %d was never closed", i+1)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestShodanSource_MaxResultsStopsPaging(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = fmt.Fprint(w, `{"domain":"example.com","subdomains":["a","b","c"],"more":true}`)
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, server, 2), "example.com")

	assert.Empty(t, errs)
	assert.Equal(t, []string{"a.example.com", "b.example.com"}, subs)
	assert.Equal(t, int32(1), hits.Load())
}

func TestShodanSource_APIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"error":"No information available for that domain."}`)
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, server, 0), "example.com")

	assert.Empty(t, subs)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "No information available")
}
