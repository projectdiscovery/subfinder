package intelx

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

type keyFilterTransport func(*http.Request) (*http.Response, error)

func (f keyFilterTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type keyFilterLimiter struct{}

func (keyFilterLimiter) Wait(ctx context.Context, _ string) error { return ctx.Err() }

// An unusable key beside a valid one must not make the source skip. The key
// ring starts at a random key, so a skip check on that one key skipped the
// source on about half the runs.
func TestUnusableKeyBesideValidKeyDoesNotSkip(t *testing.T) {
	for i := 0; i < 40; i++ {
		transport := keyFilterTransport(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}, Request: req}, nil
		})
		extractor, err := subscraping.NewSubdomainExtractor("example.com")
		require.NoError(t, err)
		session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: keyFilterLimiter{}, Extractor: extractor}

		source := &Source{}
		source.AddApiKeys([]string{"host:", "host:key"})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())
		for range source.Run(ctx, "example.com", session) {
		}
		cancel()
		require.False(t, source.Statistics().Skipped, "run %d", i)
	}
}
