package threatbook

import (
	"context"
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

type trackingCloser struct {
	io.Reader
	closed atomic.Bool
}

func (t *trackingCloser) Close() error {
	t.closed.Store(true)
	return nil
}

// A non-200 response is reported as a status code error. Decoding the error
// body instead reported a parse error of the empty "total" field (a JSON
// object) or a JSON syntax error (an HTML page).
func TestThreatBookReturnsStatusCodeErrorOnFailure(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
	}{
		{name: "forbidden json object", statusCode: http.StatusForbidden, body: `{"message":"Forbidden"}`},
		{name: "bad gateway html page", statusCode: http.StatusBadGateway, body: `<html><body>502 Bad Gateway</body></html>`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errBody := &trackingCloser{Reader: strings.NewReader(tt.body)}
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tt.statusCode, Body: errBody, Header: http.Header{}, Request: req}, nil
			})
			extractor, err := subscraping.NewSubdomainExtractor("example.com")
			require.NoError(t, err)
			session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

			source := &Source{}
			source.AddApiKeys([]string{"key"})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

			var gotErr error
			for result := range source.Run(ctx, "example.com", session) {
				if result.Type == subscraping.Error {
					gotErr = result.Error
				}
			}
			var statusErr *subscraping.StatusCodeError
			require.ErrorAs(t, gotErr, &statusErr)
			require.Equal(t, tt.statusCode, statusErr.StatusCode)
			require.Equal(t, 1, source.Statistics().Errors)
			require.True(t, errBody.closed.Load(), "error response body must be closed")
		})
	}
}
