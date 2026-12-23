package otilabs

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

const testBody = `{"domain":"example.com","count":3,"live_count":1,` +
	`"live":[{"host":"www.example.com","ip":"192.0.2.1"}],` +
	`"subdomains":["www.example.com","","a.b.example.com","old.example.com"]}`

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type unlimitedLimiter struct{}

func (unlimitedLimiter) Wait(ctx context.Context, _ string) error { return ctx.Err() }

func reply(status int, body string) (*http.Response, error) {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}, nil
}

func run(t *testing.T, keys []string, maxResults int, transport roundTripFunc) (names []string, errs []error, stats subscraping.Statistics) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "otilabs")

	source := &Source{}
	source.AddApiKeys(keys)
	session := &subscraping.Session{
		Client:         &http.Client{Transport: transport},
		RequestLimiter: unlimitedLimiter{},
		MaxResults:     maxResults,
	}

	for result := range source.Run(ctx, "example.com", session) {
		if result.Type == subscraping.Error {
			errs = append(errs, result.Error)
			continue
		}
		names = append(names, result.Value)
	}
	return names, errs, source.Statistics()
}

func TestSourceRun(t *testing.T) {
	names, errs, stats := run(t, []string{"test-key"}, 0, func(req *http.Request) (*http.Response, error) {
		require.Equal(t, "https://oti-labs.com/domain/example.com/subdomains?wait=1", req.URL.String())
		require.Equal(t, "test-key", req.Header.Get("X-OTI-Key"))
		return reply(http.StatusOK, testBody)
	})

	require.Empty(t, errs)
	require.Equal(t, []string{"www.example.com", "a.b.example.com", "old.example.com"}, names)
	require.Equal(t, 1, stats.Requests)
	require.Equal(t, 3, stats.Results)
}

func TestSourceHonorsMaxResults(t *testing.T) {
	names, errs, _ := run(t, []string{"test-key"}, 2, func(*http.Request) (*http.Response, error) {
		return reply(http.StatusOK, testBody)
	})

	require.Empty(t, errs)
	require.Equal(t, []string{"www.example.com", "a.b.example.com"}, names)
}

func TestSourceSkipsWithoutKey(t *testing.T) {
	names, errs, stats := run(t, nil, 0, func(*http.Request) (*http.Response, error) {
		t.Error("sent a request without a key")
		return reply(http.StatusUnauthorized, "")
	})

	require.Empty(t, names)
	require.Empty(t, errs)
	require.True(t, stats.Skipped)
}

// A key that is rejected or rate limited moves on to the next one.
func TestSourceRotatesKeys(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		var used []string
		names, errs, stats := run(t, []string{"key-a", "key-b"}, 0, func(req *http.Request) (*http.Response, error) {
			used = append(used, req.Header.Get("X-OTI-Key"))
			if len(used) == 1 {
				return reply(status, `{"detail":"rejected"}`)
			}
			return reply(http.StatusOK, testBody)
		})

		require.Empty(t, errs)
		require.Len(t, names, 3)
		require.ElementsMatch(t, []string{"key-a", "key-b"}, used)
		require.Equal(t, 2, stats.Requests)
	}
}

func TestSourceReportsErrors(t *testing.T) {
	for name, tt := range map[string]struct {
		status int
		body   string
	}{
		"rejected key":   {http.StatusUnauthorized, `{"detail":"rejected"}`},
		"no calls left":  {http.StatusPaymentRequired, `{"detail":"no credits left"}`},
		"server error":   {http.StatusInternalServerError, ""},
		"malformed body": {http.StatusOK, `{"subdomains":[`},
	} {
		t.Run(name, func(t *testing.T) {
			names, errs, stats := run(t, []string{"test-key"}, 0, func(*http.Request) (*http.Response, error) {
				return reply(tt.status, tt.body)
			})

			require.Empty(t, names)
			require.Len(t, errs, 1)
			require.NotContains(t, errs[0].Error(), "test-key")
			require.Equal(t, 1, stats.Requests)
			require.Equal(t, 1, stats.Errors)
		})
	}
}
