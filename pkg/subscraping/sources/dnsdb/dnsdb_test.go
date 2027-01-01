package dnsdb

import (
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bodyTracker counts the response bodies the source released. A source that
// pages must close every response it opens, otherwise the connection is never
// returned to the pool.
type bodyTracker struct {
	opened atomic.Int32
	closed atomic.Int32
	target *url.URL
}

func (b *bodyTracker) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = b.target.Scheme
	req.URL.Host = b.target.Host
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	b.opened.Add(1)
	resp.Body = &trackedBody{ReadCloser: resp.Body, closed: &b.closed}
	return resp, nil
}

type trackedBody struct {
	io.ReadCloser
	closed *atomic.Int32
	once   sync.Once
}

func (t *trackedBody) Close() error {
	t.once.Do(func() { t.closed.Add(1) })
	return t.ReadCloser.Close()
}

func newTestSession(t *testing.T, tracker *bodyTracker, maxResults int) *subscraping.Session {
	t.Helper()

	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key:         "dnsdb",
		IsUnlimited: false,
		MaxCount:    math.MaxInt32,
		Duration:    time.Millisecond,
	})
	require.NoError(t, err)

	return &subscraping.Session{
		Client:           &http.Client{Transport: tracker, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
		MaxResults:       maxResults,
	}
}

func runSource(t *testing.T, source *Source, session *subscraping.Session, domain string) (subs []string, errs []error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "dnsdb")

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

// TestPagedResponsesAreClosed drives the offset paging loop: the first page ends
// with cond "limited", so the source has to ask for another one. Both pages are
// opened by the same loop, so both have to be released.
func TestPagedResponsesAreClosed(t *testing.T) {
	var offsets []string
	var mu sync.Mutex

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dnsdb/v2/rate_limit" {
			_, _ = w.Write([]byte(`{"rate":{"offset_max":"10000"}}`))
			return
		}
		mu.Lock()
		offsets = append(offsets, r.URL.Query().Get("offset"))
		page := len(offsets)
		mu.Unlock()
		if page == 1 {
			_, _ = w.Write([]byte("{\"cond\":\"\",\"obj\":{\"rrname\":\"a.example.com.\"}}\n{\"cond\":\"limited\"}\n"))
			return
		}
		_, _ = w.Write([]byte("{\"cond\":\"succeeded\"}\n"))
	}))
	t.Cleanup(server.Close)

	target, err := url.Parse(server.URL)
	require.NoError(t, err)
	tracker := &bodyTracker{target: target}

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, tracker, 0), "example.com")

	assert.Empty(t, errs)
	assert.Equal(t, []string{"a.example.com"}, subs)
	// Two lookup pages plus the rate-limit probe.
	assert.Equal(t, []string{"", "1"}, offsets)
	assert.Equal(t, int32(3), tracker.opened.Load(), "one response per request")
	assert.Equal(t, tracker.opened.Load(), tracker.closed.Load(),
		"every response body must be closed, including the one that pages")
}

// TestTruncatedByConditionIsClosed covers the branch where the page reports a
// condition the source cannot continue from: it also leaves the loop, so its
// response has to be released as well.
func TestTruncatedByConditionIsClosed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dnsdb/v2/rate_limit" {
			_, _ = w.Write([]byte(`{"rate":{"offset_max":"10000"}}`))
			return
		}
		_, _ = w.Write([]byte("{\"cond\":\"\",\"obj\":{\"rrname\":\"b.example.com.\"}}\n{\"cond\":\"truncated\"}\n"))
	}))
	t.Cleanup(server.Close)

	target, err := url.Parse(server.URL)
	require.NoError(t, err)
	tracker := &bodyTracker{target: target}

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, tracker, 0), "example.com")

	assert.Equal(t, []string{"b.example.com"}, subs)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "terminated with condition: truncated")
	assert.Equal(t, tracker.opened.Load(), tracker.closed.Load(), "the terminal page must be closed too")
}

// TestLimitedWithoutProgressStopsPaging prevents an infinite quota-draining loop
// when DNSDB replies with cond "limited" without advancing resultCount.
func TestLimitedWithoutProgressStopsPaging(t *testing.T) {
	var lookupHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dnsdb/v2/rate_limit" {
			_, _ = w.Write([]byte(`{"rate":{"offset_max":"10000"}}`))
			return
		}
		if lookupHits.Add(1) > 3 {
			// Guard against hanging the test when the loop fails to terminate.
			_, _ = w.Write([]byte("{\"cond\":\"succeeded\"}\n"))
			return
		}
		_, _ = w.Write([]byte("{\"cond\":\"limited\"}\n"))
	}))
	t.Cleanup(server.Close)

	target, err := url.Parse(server.URL)
	require.NoError(t, err)
	tracker := &bodyTracker{target: target}

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	_, errs := runSource(t, source, newTestSession(t, tracker, 0), "example.com")

	assert.Empty(t, errs)
	assert.Equal(t, int32(1), lookupHits.Load(), "must stop paging when a limited page makes no progress")
	assert.Equal(t, tracker.opened.Load(), tracker.closed.Load(), "every response body must be closed")
}

// TestFinalNDJSONLineWithoutTrailingNewline verifies the last line is still
// decoded when the response body ends without a trailing '\n'.
func TestFinalNDJSONLineWithoutTrailingNewline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dnsdb/v2/rate_limit" {
			_, _ = w.Write([]byte(`{"rate":{"offset_max":"10000"}}`))
			return
		}
		_, _ = w.Write([]byte("{\"cond\":\"\",\"obj\":{\"rrname\":\"c.example.com.\"}}\n{\"cond\":\"succeeded\"}"))
	}))
	t.Cleanup(server.Close)

	target, err := url.Parse(server.URL)
	require.NoError(t, err)
	tracker := &bodyTracker{target: target}

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, tracker, 0), "example.com")

	assert.Empty(t, errs)
	assert.Equal(t, []string{"c.example.com"}, subs)
	assert.Equal(t, tracker.opened.Load(), tracker.closed.Load())
}

// TestBlankNDJSONLinesAreSkipped verifies empty and whitespace-only NDJSON lines
// (including a trailing whitespace-only chunk at EOF) are ignored without error.
func TestBlankNDJSONLinesAreSkipped(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dnsdb/v2/rate_limit" {
			_, _ = w.Write([]byte(`{"rate":{"offset_max":"10000"}}`))
			return
		}
		_, _ = w.Write([]byte("\n  \t \n{\"cond\":\"\",\"obj\":{\"rrname\":\"d.example.com.\"}}\n\n{\"cond\":\"succeeded\"}\n   "))
	}))
	t.Cleanup(server.Close)

	target, err := url.Parse(server.URL)
	require.NoError(t, err)
	tracker := &bodyTracker{target: target}

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, tracker, 0), "example.com")

	assert.Empty(t, errs)
	assert.Equal(t, []string{"d.example.com"}, subs)
	assert.Equal(t, tracker.opened.Load(), tracker.closed.Load())
}
