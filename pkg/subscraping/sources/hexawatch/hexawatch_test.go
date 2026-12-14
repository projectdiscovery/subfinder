package hexawatch_test

//nolint:depguard // no depguard config exists, so every non-standard import is flagged.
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
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping/sources/hexawatch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	domain = "hackerone.com"
	apiKey = "crt_live_test"

	// firstHost is the first name the mock pages serve.
	firstHost = "a.hackerone.com"
)

type rewriteTransport struct {
	target *url.URL
}

func (r *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = r.target.Scheme
	req.URL.Host = r.target.Host

	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("round trip: %w", err)
	}

	return resp, nil
}

func newTestSession(t *testing.T, server *httptest.Server, maxResults int) *subscraping.Session {
	t.Helper()

	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	extractor, err := subscraping.NewSubdomainExtractor(domain)
	require.NoError(t, err)

	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key:         "hexawatch",
		IsUnlimited: false,
		MaxCount:    math.MaxInt32,
		Duration:    time.Millisecond,
	})
	require.NoError(t, err)

	client := &http.Client{
		Transport:     &rewriteTransport{target: target},
		Timeout:       5 * time.Second,
		CheckRedirect: nil,
		Jar:           nil,
	}

	return &subscraping.Session{
		Client:              client,
		MultiRateLimiter:    mrl,
		Extractor:           extractor,
		MaxResults:          maxResults,
		RequestLimiter:      nil,
		Timeout:             0,
		MaxResponseBodySize: 0,
	}
}

// runSource runs the source to completion and returns the subdomains and
// errors it reported.
func runSource(t *testing.T, source *hexawatch.Source, session *subscraping.Session) ([]string, []error) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "hexawatch")

	var (
		subs []string
		errs []error
	)

	for result := range source.Run(ctx, domain, session) {
		switch result.Type {
		case subscraping.Subdomain:
			subs = append(subs, result.Value)
		case subscraping.Error:
			errs = append(errs, result.Error)
		}
	}

	return subs, errs
}

func TestHexawatchSource_Metadata(t *testing.T) {
	t.Parallel()

	source := new(hexawatch.Source)

	assert.Equal(t, "hexawatch", source.Name())
	assert.True(t, source.IsDefault())
	assert.True(t, source.HasRecursiveSupport())
	assert.False(t, source.NeedsKey())
	assert.Equal(t, subscraping.OptionalKey, source.KeyRequirement())
}

func TestHexawatchSource_KeylessSinglePage(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		assert.Equal(t, "/api/search", req.URL.Path)
		assert.Equal(t, "*."+domain, req.URL.Query().Get("q"))
		assert.Equal(t, "subfinder", req.URL.Query().Get("client"))
		assert.False(t, req.URL.Query().Has("cursor"))
		assert.Empty(t, req.Header.Get("Authorization"))
		// The apex and a name of another domain are not subdomains of the query.
		_, _ = fmt.Fprint(resp, `{"hits":[{"san":"hackerone.com"},{"san":"www.hackerone.com"},`+
			`{"san":"API.hackerone.com"},{"san":"*.hackerone.com"},{"san":"www.example.org"}],`+
			`"next_cursor":"","upgrade_hint":{"reason":"truncated"}}`)
	}))
	t.Cleanup(server.Close)

	source := new(hexawatch.Source)
	subs, errs := runSource(t, source, newTestSession(t, server, 0))

	assert.Empty(t, errs)
	assert.ElementsMatch(t, []string{"www.hackerone.com", "api.hackerone.com", "*.hackerone.com"}, subs)
	assert.Equal(t, 3, source.Statistics().Results)
	assert.Equal(t, 1, source.Statistics().Requests)
	assert.Equal(t, 0, source.Statistics().Errors)
}

func TestHexawatchSource_FollowsCursorWithKey(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		assert.Equal(t, "Bearer "+apiKey, req.Header.Get("Authorization"))

		switch req.URL.Query().Get("cursor") {
		case "":
			_, _ = fmt.Fprint(resp, `{"hits":[{"san":"a.hackerone.com"},{"san":"b.hackerone.com"}],"next_cursor":"page2=="}`)
		case "page2==":
			_, _ = fmt.Fprint(resp, `{"hits":[{"san":"c.hackerone.com"}],"next_cursor":"page3"}`)
		case "page3":
			_, _ = fmt.Fprint(resp, `{"hits":[{"san":"d.hackerone.com"}],"next_cursor":""}`)
		default:
			assert.Fail(t, "unexpected cursor", req.URL.RawQuery)
		}
	}))
	t.Cleanup(server.Close)

	source := new(hexawatch.Source)
	source.AddApiKeys([]string{apiKey})

	subs, errs := runSource(t, source, newTestSession(t, server, 0))

	assert.Empty(t, errs)
	assert.Equal(t, []string{firstHost, "b.hackerone.com", "c.hackerone.com", "d.hackerone.com"}, subs)
	assert.EqualValues(t, 3, requests.Load())
	assert.Equal(t, 3, source.Statistics().Requests)
	assert.Equal(t, 4, source.Statistics().Results)
}

// Pages are filtered by domain after they are fetched, so a page without a
// single match says nothing about the next one.
func TestHexawatchSource_FollowsCursorPastPageWithoutMatches(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		requests.Add(1)

		if req.URL.Query().Get("cursor") == "" {
			_, _ = fmt.Fprint(resp, `{"hits":[{"san":"www.example.org"}],"next_cursor":"page2"}`)

			return
		}

		_, _ = fmt.Fprint(resp, `{"hits":[{"san":"a.hackerone.com"}],"next_cursor":""}`)
	}))
	t.Cleanup(server.Close)

	source := new(hexawatch.Source)
	source.AddApiKeys([]string{apiKey})

	subs, errs := runSource(t, source, newTestSession(t, server, 0))

	assert.Empty(t, errs)
	assert.Equal(t, []string{firstHost}, subs)
	assert.EqualValues(t, 2, requests.Load())
}

func TestHexawatchSource_MaxResultsStopsPaging(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, _ *http.Request) {
		requests.Add(1)

		_, _ = fmt.Fprint(resp, `{"hits":[{"san":"a.hackerone.com"},{"san":"b.hackerone.com"},`+
			`{"san":"c.hackerone.com"}],"next_cursor":"more"}`)
	}))
	t.Cleanup(server.Close)

	source := new(hexawatch.Source)
	subs, errs := runSource(t, source, newTestSession(t, server, 2))

	assert.Empty(t, errs)
	assert.Equal(t, []string{firstHost, "b.hackerone.com"}, subs)
	assert.EqualValues(t, 1, requests.Load())
	assert.Equal(t, 2, source.Statistics().Results)
}

func TestHexawatchSource_EmptyHits(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(resp, `{"hits":[],"next_cursor":""}`)
	}))
	t.Cleanup(server.Close)

	subs, errs := runSource(t, new(hexawatch.Source), newTestSession(t, server, 0))

	assert.Empty(t, errs)
	assert.Empty(t, subs)
}

func TestHexawatchSource_AnonymousRateLimitHint(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, _ *http.Request) {
		resp.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprint(resp, `{"error":"quota_exceeded"}`)
	}))
	t.Cleanup(server.Close)

	source := new(hexawatch.Source)
	subs, errs := runSource(t, source, newTestSession(t, server, 0))

	assert.Empty(t, subs)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "add an API key")
	assert.Contains(t, errs[0].Error(), "429")
	assert.Equal(t, 1, source.Statistics().Errors)
}

func TestHexawatchSource_KeyedRateLimitHasNoAnonymousHint(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, _ *http.Request) {
		resp.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprint(resp, `{"error":"quota_exceeded"}`)
	}))
	t.Cleanup(server.Close)

	source := new(hexawatch.Source)
	source.AddApiKeys([]string{apiKey})

	subs, errs := runSource(t, source, newTestSession(t, server, 0))

	assert.Empty(t, subs)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "429")
	assert.NotContains(t, errs[0].Error(), "add an API key")
}

func TestHexawatchSource_InvalidKey(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, _ *http.Request) {
		resp.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(resp, `{"error":"unauthorized","message":"invalid api key"}`)
	}))
	t.Cleanup(server.Close)

	source := new(hexawatch.Source)
	source.AddApiKeys([]string{"revoked"})

	subs, errs := runSource(t, source, newTestSession(t, server, 0))

	assert.Empty(t, subs)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "401")
	assert.NotContains(t, errs[0].Error(), "add an API key")
}

func TestHexawatchSource_MalformedJSON(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(resp, `{"hits":[`)
	}))
	t.Cleanup(server.Close)

	source := new(hexawatch.Source)
	subs, errs := runSource(t, source, newTestSession(t, server, 0))

	assert.Empty(t, subs)
	require.Len(t, errs, 1)
	assert.Equal(t, 1, source.Statistics().Errors)
}

// A server that keeps returning the cursor it was sent, or keeps returning
// cursors with no hits, must end the walk instead of looping until the
// context expires.
func TestHexawatchSource_StopsOnUnusableCursor(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		body     func(request int32) string
		requests int32
	}{
		"repeated cursor": {
			body: func(int32) string {
				return `{"hits":[{"san":"a.hackerone.com"}],"next_cursor":"same"}`
			},
			requests: 2,
		},
		"cursor cycle": {
			body: func(request int32) string {
				return fmt.Sprintf(`{"hits":[{"san":"a.hackerone.com"}],"next_cursor":"p%d"}`, 2+(request-1)%2)
			},
			requests: 3,
		},
		"empty page": {
			body: func(request int32) string {
				return fmt.Sprintf(`{"hits":[],"next_cursor":"page%d"}`, request)
			},
			requests: 1,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var requests atomic.Int32

			server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprint(resp, test.body(requests.Add(1)))
			}))
			t.Cleanup(server.Close)

			source := new(hexawatch.Source)
			source.AddApiKeys([]string{apiKey})

			_, errs := runSource(t, source, newTestSession(t, server, 0))

			assert.Empty(t, errs)
			assert.LessOrEqual(t, requests.Load(), test.requests)
		})
	}
}

func TestHexawatchSource_ContextCancel(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		close(started)

		select {
		case <-req.Context().Done():
		case <-time.After(2 * time.Second):
		}

		_, _ = fmt.Fprint(resp, `{"hits":[{"san":"www.hackerone.com"}],"next_cursor":""}`)
	}))
	t.Cleanup(server.Close)

	source := new(hexawatch.Source)
	session := newTestSession(t, server, 0)

	ctx, cancel := context.WithCancel(context.Background())
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "hexawatch")

	results := source.Run(ctx, domain, session)

	<-started

	cancel()

	for result := range results {
		if result.Type == subscraping.Subdomain {
			t.Fatalf("got subdomain after cancel: %s", result.Value)
		}
	}
}
