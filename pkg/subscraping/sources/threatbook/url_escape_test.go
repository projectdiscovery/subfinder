package threatbook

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

type escapeTestTransport func(*http.Request) (*http.Response, error)

func (f escapeTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type escapeTestLimiter struct{}

func (escapeTestLimiter) Wait(ctx context.Context, _ string) error { return ctx.Err() }

func TestEscapesRequestURLParams(t *testing.T) {
	var gotPath, gotQuery string
	tr := escapeTestTransport(func(req *http.Request) (*http.Response, error) {
		gotPath = req.URL.EscapedPath()
		gotQuery = req.URL.RawQuery
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"response_code":0,"data":{"domains":{"sub_domain":[]}}}`)),
			Header:     http.Header{"Content-Type": {"application/json"}},
			Request:    req,
		}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{
		Client:         &http.Client{Transport: tr},
		RequestLimiter: escapeTestLimiter{},
		Extractor:      extractor,
	}
	src := &Source{}
	src.AddApiKeys([]string{"k+1&x=2"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, src.Name())
	for range src.Run(ctx, "ex&a=1", session) {
	}

	if "query" == "path" {
		require.Contains(t, gotPath, "resource=ex%26a%3D1")
		require.Contains(t, gotQuery, "apikey=k%2B1%26x%3D2")
	} else {
		require.Contains(t, gotQuery, "resource=ex%26a%3D1")
		require.Contains(t, gotQuery, "apikey=k%2B1%26x%3D2")
	}
	require.NotContains(t, gotQuery, "&x=2")
	require.NotContains(t, gotQuery, "&extra=x")
}
