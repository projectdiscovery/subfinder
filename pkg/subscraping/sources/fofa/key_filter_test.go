package fofa

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type immediateLimiter struct{}

func (immediateLimiter) Wait(ctx context.Context, _ string) error { return ctx.Err() }

// A key with an empty part sitting next to a valid key must not make the
// source skip: the ring picks its first key at random, so a check on that one
// key skipped the source on about half the runs.
func TestFofaIgnoresUnusableKeyBesideValidKey(t *testing.T) {
	for i := 0; i < 40; i++ {
		transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body := `{"error":false,"size":1,"results":["www.example.com"]}`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
		})
		extractor, err := subscraping.NewSubdomainExtractor("example.com")
		require.NoError(t, err)
		session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

		source := &Source{}
		source.AddApiKeys([]string{"user:", "user:secret"})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())
		var got []string
		for result := range source.Run(ctx, "example.com", session) {
			if result.Type == subscraping.Subdomain {
				got = append(got, result.Value)
			}
		}
		cancel()
		require.Equal(t, []string{"www.example.com"}, got, "run %d", i)
		require.False(t, source.Statistics().Skipped, "run %d", i)
	}
}
