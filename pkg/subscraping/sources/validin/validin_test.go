package validin

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type immediateLimiter struct{}

func (immediateLimiter) Wait(ctx context.Context, _ string) error { return ctx.Err() }

func run(t *testing.T, maxResults int, transport roundTripFunc) []subscraping.Result {
	t.Helper()
	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, MaxResults: maxResults}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	var got []subscraping.Result
	for result := range source.Run(ctx, "example.com", session) {
		got = append(got, result)
	}
	return got
}

func TestValidinReturnsSubdomains(t *testing.T) {
	var gotReq *http.Request
	results := run(t, 0, func(req *http.Request) (*http.Response, error) {
		gotReq = req
		body := `{"status":"finished","records":{"subdomains":[{"value":"example.com"},{"value":"a.example.com"}]},"records_returned":2,"limited":false}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
	})

	var subs []string
	for _, r := range results {
		require.Equal(t, subscraping.Subdomain, r.Type, "%v", r.Error)
		subs = append(subs, r.Value)
	}
	require.Equal(t, []string{"example.com", "a.example.com"}, subs)
	require.Equal(t, "/api/axon/domain/subdomains/example.com", gotReq.URL.Path)
	require.Equal(t, "true", gotReq.URL.Query().Get("wildcard"))
	require.Equal(t, "20000", gotReq.URL.Query().Get("limit"))
	require.Equal(t, "Bearer test-key", gotReq.Header.Get("Authorization"))
}

// The endpoint has no pagination, so -max-results is passed as the API limit.
func TestValidinPassesMaxResultsAsLimit(t *testing.T) {
	var limit string
	run(t, 5, func(req *http.Request) (*http.Response, error) {
		limit = req.URL.Query().Get("limit")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`)), Header: http.Header{}, Request: req}, nil
	})
	require.Equal(t, "5", limit)
}

func TestValidinReportsAPIError(t *testing.T) {
	results := run(t, 0, func(req *http.Request) (*http.Response, error) {
		body := `{"error":"Quota exceeded"}`
		return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
	})
	require.Len(t, results, 1)
	require.Equal(t, subscraping.Error, results[0].Type)
}

func respond(body string) roundTripFunc {
	return func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
	}
}

func TestValidinReportsPlanLimit(t *testing.T) {
	results := run(t, 0, respond(`{"records":{"subdomains":[{"value":"a.example.com"}]},"records_returned":1,"limited":true}`))

	require.Len(t, results, 2)
	require.Equal(t, subscraping.Subdomain, results[0].Type)
	require.Equal(t, subscraping.Error, results[1].Type)
	require.EqualError(t, results[1].Error, "results truncated at 1 subdomains by the plan limit, more exist")
}

// A list cut short by -max-results is the user's own limit, not the plan's.
func TestValidinDoesNotReportMaxResultsAsPlanLimit(t *testing.T) {
	results := run(t, 1, respond(`{"records":{"subdomains":[{"value":"a.example.com"}]},"records_returned":1,"limited":true}`))

	require.Len(t, results, 1)
	require.Equal(t, subscraping.Subdomain, results[0].Type)
}
