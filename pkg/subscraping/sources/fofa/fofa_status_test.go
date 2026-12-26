package fofa

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/require"
)

type trackingCloser struct {
	io.Reader
	closed atomic.Bool
}

func (t *trackingCloser) Close() error {
	t.closed.Store(true)
	return nil
}

// A non-200 response is reported as a status code error. Decoding the error
// body instead hid the failure (a JSON object without "error") or reported a
// JSON syntax error (an HTML page).
func TestFofaReturnsStatusCodeErrorOnFailure(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
	}{
		{name: "server error json object", statusCode: http.StatusInternalServerError, body: `{"message":"Internal Server Error"}`},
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
			source.AddApiKeys([]string{"user:secret"})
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

func TestFofaEscapesQueryParamsAndStripsPort(t *testing.T) {
	const domain = "example.com"
	wantQ := base64.StdEncoding.EncodeToString([]byte(`domain="` + domain + `"`))
	const user = "user+fofa@example.com"
	const secret = "sec+ret&x=1"

	var gotRawQuery, gotEmail, gotKey, gotQ string
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotRawQuery = req.URL.RawQuery
		q := req.URL.Query()
		gotEmail = q.Get("email")
		gotKey = q.Get("key")
		gotQ = q.Get("qbase64")
		body := `{"error":false,"size":2,"results":["https://api.example.com:8443","sub.example.com:443"]}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     http.Header{"Content-Type": {"application/json"}},
			Request:    req,
		}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

	source := &Source{}
	source.AddApiKeys([]string{user + ":" + secret})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	var subs []string
	for result := range source.Run(ctx, domain, session) {
		require.NotEqual(t, subscraping.Error, result.Type, "unexpected error: %v", result.Error)
		if result.Type == subscraping.Subdomain {
			subs = append(subs, result.Value)
		}
	}
	require.Contains(t, gotRawQuery, "%2B")
	require.Equal(t, user, gotEmail)
	require.Equal(t, secret, gotKey)
	require.Equal(t, wantQ, gotQ)
	require.Equal(t, []string{"api.example.com", "sub.example.com"}, subs)
}
