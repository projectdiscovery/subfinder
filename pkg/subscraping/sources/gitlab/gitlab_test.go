package gitlab

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type immediateLimiter struct{}

func (immediateLimiter) Wait(ctx context.Context, _ string) error { return ctx.Err() }

// -max-results stops the source from requesting further result pages once the
// limit is met. Every page here links to a next page, so without the check
// the source walks all three.
func TestGitlabStopsPagingAtMaxResults(t *testing.T) {
	var searchRequests atomic.Int32
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		header := http.Header{}
		body := "www.example.com\n"
		if req.URL.Path == "/api/v4/search" {
			n := searchRequests.Add(1)
			if n < 3 {
				header.Set("Link", fmt.Sprintf(`<https://gitlab.com/api/v4/search?page=%d>; rel="next"`, n+1))
			}
			body = `[{"data":"x","project_id":1,"path":"a.txt","ref":"main"}]`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: header, Request: req}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor, MaxResults: 1}

	source := &Source{}
	source.AddApiKeys([]string{"token"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	for result := range source.Run(ctx, "example.com", session) {
		require.Equal(t, subscraping.Subdomain, result.Type, "%v", result.Error)
	}
	require.Equal(t, int32(1), searchRequests.Load(), "pages requested after the limit was met")
}
