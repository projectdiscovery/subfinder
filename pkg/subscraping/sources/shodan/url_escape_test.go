package shodan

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
			Body:       io.NopCloser(strings.NewReader(`{"subdomains":[]}`)),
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
	src.AddApiKeys([]string{"test-key+1/2=3&extra=x"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, src.Name())
	for range src.Run(ctx, "ex/a?b#c", session) {
	}

	if "path" == "path" {
		require.Contains(t, gotPath, "/dns/domain/ex%2Fa%3Fb%23c")
		require.Contains(t, gotQuery, "key=test-key%2B1%2F2%3D3%26extra%3Dx")
	} else {
		require.Contains(t, gotQuery, "/dns/domain/ex%2Fa%3Fb%23c")
		require.Contains(t, gotQuery, "key=test-key%2B1%2F2%3D3%26extra%3Dx")
	}
	require.NotContains(t, gotQuery, "&x=2")
	require.NotContains(t, gotQuery, "&extra=x")
}
