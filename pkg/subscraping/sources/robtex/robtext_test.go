package robtex

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/require"
)

type rewriteTransport struct {
	target *url.URL
}

func (r *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = r.target.Scheme
	req.URL.Host = r.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

type immediateLimiter struct{}

func (immediateLimiter) Wait(ctx context.Context, _ string) error { return ctx.Err() }

func run(t *testing.T, handler http.HandlerFunc) (subs []string, errs []error, stats subscraping.Statistics) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	session := &subscraping.Session{
		Client:         &http.Client{Transport: &rewriteTransport{target: target}, Timeout: 5 * time.Second},
		RequestLimiter: immediateLimiter{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "robtex")

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	for result := range source.Run(ctx, "example.com", session) {
		switch result.Type {
		case subscraping.Subdomain:
			subs = append(subs, result.Value)
		case subscraping.Error:
			errs = append(errs, result.Error)
		}
	}
	return subs, errs, source.Statistics()
}

// The API answers with one JSON object per line.
func TestRobtexParsesResults(t *testing.T) {
	subs, errs, stats := run(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/forward/") {
			_, _ = io.WriteString(w, `{"rrname":"example.com","rrdata":"1.2.3.4","rrtype":"A"}`+"\n")
			return
		}
		_, _ = io.WriteString(w, `{"rrname":"1.2.3.4","rrdata":"www.example.com","rrtype":"A"}`+"\n")
	})

	require.Empty(t, errs)
	require.Equal(t, []string{"www.example.com"}, subs)
	require.Equal(t, 1, stats.Results)
}

// A line over bufio.Scanner's 64KB buffer stops the loop, so the rest of the
// response is never read. The run must report that instead of returning the
// partial result as a success.
func TestRobtexReportsReadError(t *testing.T) {
	oversized := `{"rrdata":"` + strings.Repeat("a", 70*1024) + `","rrtype":"A"}`
	subs, errs, stats := run(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/forward/") {
			_, _ = io.WriteString(w, `{"rrname":"example.com","rrdata":"1.2.3.4","rrtype":"A"}`+"\n")
			return
		}
		_, _ = io.WriteString(w, oversized+"\n"+`{"rrdata":"after.example.com","rrtype":"A"}`+"\n")
	})

	require.Empty(t, subs)
	require.Len(t, errs, 1)
	require.ErrorIs(t, errs[0], bufio.ErrTooLong)
	require.Equal(t, 1, stats.Errors)
}

func TestRobtexPreservesPartialResultsOnReverseReadError(t *testing.T) {
	oversized := `{"rrdata":"` + strings.Repeat("a", 70*1024) + `","rrtype":"A"}`
	subs, errs, stats := run(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/forward/") {
			_, _ = io.WriteString(w,
				`{"rrname":"example.com","rrdata":"1.2.3.4","rrtype":"A"}`+"\n"+
					`{"rrname":"example.com","rrdata":"5.6.7.8","rrtype":"A"}`+"\n")
			return
		}
		if strings.Contains(r.URL.Path, "/reverse/1.2.3.4") {
			_, _ = io.WriteString(w,
				`{"rrname":"1.2.3.4","rrdata":"before.example.com","rrtype":"A"}`+"\n"+
					oversized+"\n"+
					`{"rrname":"1.2.3.4","rrdata":"after.example.com","rrtype":"A"}`+"\n")
			return
		}
		_, _ = io.WriteString(w, `{"rrname":"5.6.7.8","rrdata":"second.example.com","rrtype":"A"}`+"\n")
	})

	require.Equal(t, []string{"before.example.com", "second.example.com"}, subs)
	require.Len(t, errs, 1)
	require.ErrorIs(t, errs[0], bufio.ErrTooLong)
	require.Equal(t, 2, stats.Results)
	require.Equal(t, 1, stats.Errors)
}

func TestRobtexPreservesPartialResultsOnForwardReadError(t *testing.T) {
	oversized := `{"rrname":"example.com","rrdata":"` + strings.Repeat("a", 70*1024) + `","rrtype":"A"}`
	subs, errs, stats := run(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/forward/") {
			_, _ = io.WriteString(w,
				`{"rrname":"example.com","rrdata":"1.2.3.4","rrtype":"A"}`+"\n"+
					oversized+"\n"+
					`{"rrname":"example.com","rrdata":"5.6.7.8","rrtype":"A"}`+"\n")
			return
		}
		_, _ = io.WriteString(w, `{"rrname":"1.2.3.4","rrdata":"partial.example.com","rrtype":"A"}`+"\n")
	})

	require.Equal(t, []string{"partial.example.com"}, subs)
	require.Len(t, errs, 1)
	require.ErrorIs(t, errs[0], bufio.ErrTooLong)
	require.Equal(t, 1, stats.Results)
	require.Equal(t, 1, stats.Errors)
}
