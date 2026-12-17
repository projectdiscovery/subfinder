package whoisfreaks_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require" //nolint:depguard // no depguard config: only the standard library is allowed

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"                     //nolint:depguard // no depguard config: only the standard library is allowed
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping/sources/whoisfreaks" //nolint:depguard // no depguard config: only the standard library is allowed
)

const (
	testKey     = "test-key"
	keyParam    = "apiKey"
	domainParam = "domain"
	pageParam   = "page"
	testDomain  = "example.com"
	firstName   = "a.example.com"
	secondName  = "b.example.com"
	runTimeout  = 5 * time.Second
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type immediateLimiter struct{}

func (immediateLimiter) Wait(ctx context.Context, _ string) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("wait: %w", err)
	}

	return nil
}

func reply(req *http.Request, status int, body string) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	recorder.WriteHeader(status)

	_, err := recorder.WriteString(body)
	if err != nil {
		return nil, fmt.Errorf("write body: %w", err)
	}

	resp := recorder.Result()
	resp.Request = req

	return resp, nil
}

// throttled replies 429 with the given reset time in nanoseconds. An empty
// resetTime leaves the header out.
func throttled(req *http.Request, resetTime string) (*http.Response, error) {
	resp, err := reply(req, http.StatusTooManyRequests, `{"status":false}`)
	if err == nil && resetTime != "" {
		resp.Header.Set("X-Ratelimit-Remaining-Time", resetTime)
	}

	return resp, err
}

func page(totalPages int, names ...string) string {
	records := make([]string, 0, len(names))
	for _, name := range names {
		records = append(records, fmt.Sprintf(`{"subdomain":%q,"first_seen":"2024-01-01","last_seen":"2026-12-10"}`, name))
	}

	return fmt.Sprintf(`{"domain":"example.com","status":true,"total_pages":%d,"subdomains":[%s]}`,
		totalPages, strings.Join(records, ","))
}

func run(ctx context.Context, t *testing.T, maxResults int, transport roundTripFunc) []subscraping.Result {
	t.Helper()

	return runWithKeys(ctx, t, []string{testKey}, maxResults, transport)
}

func runWithKeys(ctx context.Context, t *testing.T, keys []string, maxResults int,
	transport roundTripFunc,
) []subscraping.Result {
	t.Helper()

	source := &whoisfreaks.Source{}
	source.AddApiKeys(keys)

	session := &subscraping.Session{
		Extractor:           nil,
		Client:              &http.Client{Transport: transport, CheckRedirect: nil, Jar: nil, Timeout: 0},
		MultiRateLimiter:    nil,
		RequestLimiter:      immediateLimiter{},
		Timeout:             0,
		MaxResults:          maxResults,
		MaxResponseBodySize: 0,
	}

	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	var got []subscraping.Result
	for result := range source.Run(ctx, testDomain, session) {
		got = append(got, result)
	}

	return got
}

func values(results []subscraping.Result, kind subscraping.ResultType) []string {
	var out []string

	for _, r := range results {
		if r.Type == kind {
			out = append(out, r.Value)
		}
	}

	return out
}

func TestWhoisFreaksFollowsPages(t *testing.T) {
	t.Parallel()

	var queries []map[string]string

	results := run(context.Background(), t, 0, func(req *http.Request) (*http.Response, error) {
		require.Equal(t, "/v1.0/subdomains", req.URL.Path)

		query := req.URL.Query()
		queries = append(queries, map[string]string{
			keyParam: query.Get(keyParam), domainParam: query.Get(domainParam), pageParam: query.Get(pageParam),
		})

		switch query.Get(pageParam) {
		case "1":
			return reply(req, http.StatusOK, page(3, firstName, secondName))
		case "2":
			return reply(req, http.StatusOK, page(3, "c.example.com"))
		default:
			return reply(req, http.StatusOK, page(3, "d.example.com"))
		}
	})

	require.Equal(t, []string{firstName, secondName, "c.example.com", "d.example.com"},
		values(results, subscraping.Subdomain))
	require.Empty(t, values(results, subscraping.Error))
	require.Equal(t, []map[string]string{
		{keyParam: testKey, domainParam: testDomain, pageParam: "1"},
		{keyParam: testKey, domainParam: testDomain, pageParam: "2"},
		{keyParam: testKey, domainParam: testDomain, pageParam: "3"},
	}, queries)
}

// A response without total_pages is a single page, and an empty page ends
// the run even when total_pages promises more: each request costs credits.
func TestWhoisFreaksStopsAtLastOrEmptyPage(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"no total_pages": `{"subdomains":[{"subdomain":"a.example.com"}]}`,
		"empty page":     `{"total_pages":9,"subdomains":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var requests int

			run(context.Background(), t, 0, func(req *http.Request) (*http.Response, error) {
				requests++

				return reply(req, http.StatusOK, body)
			})
			require.Equal(t, 1, requests)
		})
	}
}

func TestWhoisFreaksStopsOnError(t *testing.T) {
	t.Parallel()

	for name, status := range map[string]int{
		"rate limited": http.StatusTooManyRequests,
		"invalid key":  http.StatusUnauthorized,
		"server error": http.StatusInternalServerError,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var requests int

			results := run(context.Background(), t, 0, func(req *http.Request) (*http.Response, error) {
				requests++

				if req.URL.Query().Get(pageParam) == "1" {
					return reply(req, http.StatusOK, page(5, firstName))
				}

				return reply(req, status, `{"status":false}`)
			})

			require.Equal(t, []string{firstName}, values(results, subscraping.Subdomain))
			require.Len(t, values(results, subscraping.Error), 1)
			// With one key, the failed page is requested once and not retried.
			require.Equal(t, 2, requests)
		})
	}
}

// The API throttles per minute and a throttled request costs no credit, so a
// 429 with a reset time is waited out and the same page is requested again.
func TestWhoisFreaksRetriesRateLimitedPage(t *testing.T) {
	t.Parallel()

	var pages []string

	results := run(context.Background(), t, 0, func(req *http.Request) (*http.Response, error) {
		pages = append(pages, req.URL.Query().Get(pageParam))

		switch len(pages) {
		case 1:
			return reply(req, http.StatusOK, page(2, firstName))
		case 2:
			return throttled(req, "0")
		default:
			return reply(req, http.StatusOK, page(2, secondName))
		}
	})

	require.Equal(t, []string{firstName, secondName}, values(results, subscraping.Subdomain))
	require.Empty(t, values(results, subscraping.Error))
	require.Equal(t, []string{"1", "2", "2"}, pages)
}

// A key that is throttled rotates to the next key at once. The wait is only
// for when every key is throttled.
func TestWhoisFreaksRotatesPastThrottledKey(t *testing.T) {
	t.Parallel()

	// The key ring starts at a random key, so repeat until key-a was tried.
	const attempts = 20

	var throttledRuns int

	for range attempts {
		var keyARequests int

		results := runWithKeys(context.Background(), t, []string{"key-a", "key-b"}, 0,
			func(req *http.Request) (*http.Response, error) {
				if req.URL.Query().Get(keyParam) == "key-a" {
					keyARequests++

					// A minute away: any wait would end the run with an error.
					return throttled(req, "60000000000")
				}

				return reply(req, http.StatusOK, page(1, firstName))
			})

		require.Equal(t, []string{firstName}, values(results, subscraping.Subdomain))
		require.Empty(t, values(results, subscraping.Error))

		if keyARequests > 0 {
			throttledRuns++
		}
	}

	require.Positive(t, throttledRuns, "no run started at the throttled key")
}

// The retries per page are capped, and the names found before are kept.
func TestWhoisFreaksStopsWhenRetriesRunOut(t *testing.T) {
	t.Parallel()

	var requests int

	results := run(context.Background(), t, 0, func(req *http.Request) (*http.Response, error) {
		requests++

		if req.URL.Query().Get(pageParam) == "1" {
			return reply(req, http.StatusOK, page(5, firstName))
		}

		return throttled(req, "0")
	})

	require.Equal(t, []string{firstName}, values(results, subscraping.Subdomain))
	require.Len(t, values(results, subscraping.Error), 1)
	// Page 1, then page 2 once and three retries.
	require.Equal(t, 5, requests)
}

// Without a usable reset time there is nothing to wait for, so the 429 ends
// the run as any other error does.
func TestWhoisFreaksStopsOnRateLimitWithoutResetTime(t *testing.T) {
	t.Parallel()

	for name, resetTime := range map[string]string{
		"missing":    "",
		"unparsable": "soon",
		"negative":   "-1",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var requests int

			results := run(context.Background(), t, 0, func(req *http.Request) (*http.Response, error) {
				requests++

				if req.URL.Query().Get(pageParam) == "1" {
					return reply(req, http.StatusOK, page(5, firstName))
				}

				return throttled(req, resetTime)
			})

			require.Equal(t, []string{firstName}, values(results, subscraping.Subdomain))
			require.Len(t, values(results, subscraping.Error), 1)
			require.Equal(t, 2, requests)
		})
	}
}

func TestWhoisFreaksStopsWaitingWhenContextIsCancelled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var requests int

	start := time.Now()

	results := run(ctx, t, 0, func(req *http.Request) (*http.Response, error) {
		requests++

		if req.URL.Query().Get(pageParam) == "1" {
			return reply(req, http.StatusOK, page(5, firstName))
		}

		// The reset time is two seconds away and inside the run's deadline,
		// so the run waits. Cancelling must end the wait.
		go func() {
			time.Sleep(10 * time.Millisecond)
			cancel()
		}()

		return throttled(req, "2000000000")
	})

	require.Less(t, time.Since(start), time.Second)
	require.Equal(t, []string{firstName}, values(results, subscraping.Subdomain))
	require.Equal(t, 2, requests)

	// The error still carries the status, so a caller can tell it was a 429.
	var statusErr *subscraping.StatusCodeError

	for _, result := range results {
		if result.Type == subscraping.Error {
			require.ErrorAs(t, result.Error, &statusErr)
		}
	}

	require.NotNil(t, statusErr)
}

// -check-keys gives each key a deadline and reads a 429 as "rate limited" from
// the status error. When the deadline is sooner than the reset time, waiting
// cannot help, so the 429 comes back at once with its status error intact.
func TestWhoisFreaksReturnsRateLimitWhenDeadlineIsSooner(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()

	results := run(ctx, t, 0, func(req *http.Request) (*http.Response, error) {
		if req.URL.Query().Get(pageParam) == "1" {
			return reply(req, http.StatusOK, page(5, firstName))
		}

		return throttled(req, "60000000000")
	})

	require.Less(t, time.Since(start), time.Second)
	require.Equal(t, []string{firstName}, values(results, subscraping.Subdomain))

	var statusErr *subscraping.StatusCodeError

	for _, result := range results {
		if result.Type == subscraping.Error {
			require.ErrorAs(t, result.Error, &statusErr)
			require.Equal(t, http.StatusTooManyRequests, statusErr.StatusCode)
		}
	}

	require.NotNil(t, statusErr)
}

func TestWhoisFreaksLimitsTheWait(t *testing.T) {
	t.Parallel()

	for name, testCase := range map[string]struct {
		header string
		want   time.Duration
	}{
		"short":   {"1000000", time.Millisecond},
		"zero":    {"0", 0},
		"clamped": {"600000000000", 65 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			resp := &http.Response{
				Status:           "",
				StatusCode:       http.StatusTooManyRequests,
				Proto:            "",
				ProtoMajor:       0,
				ProtoMinor:       0,
				Header:           http.Header{"X-Ratelimit-Remaining-Time": {testCase.header}},
				Body:             nil,
				ContentLength:    0,
				TransferEncoding: nil,
				Close:            false,
				Uncompressed:     false,
				Trailer:          nil,
				Request:          nil,
				TLS:              nil,
			}

			wait, ok := whoisfreaks.ResetWait(resp)
			require.True(t, ok)
			require.Equal(t, testCase.want, wait)
		})
	}
}

func TestWhoisFreaksReportsMalformedBody(t *testing.T) {
	t.Parallel()

	var requests int

	results := run(context.Background(), t, 0, func(req *http.Request) (*http.Response, error) {
		requests++

		return reply(req, http.StatusOK, `{"total_pages":5,"subdomains":[`)
	})

	require.Len(t, results, 1)
	require.Equal(t, subscraping.Error, results[0].Type)
	require.Equal(t, 1, requests)
}

// -max-results ends the run without requesting the next page.
func TestWhoisFreaksHonorsMaxResults(t *testing.T) {
	t.Parallel()

	var requests int

	transport := func(req *http.Request) (*http.Response, error) {
		requests++

		return reply(req, http.StatusOK, page(9, firstName, secondName))
	}

	results := run(context.Background(), t, 3, transport)
	require.Equal(t, []string{firstName, secondName, firstName}, values(results, subscraping.Subdomain))
	require.Equal(t, 2, requests)

	requests = 0
	results = run(context.Background(), t, 2, transport)
	require.Len(t, values(results, subscraping.Subdomain), 2)
	require.Equal(t, 1, requests)
}

func TestWhoisFreaksStopsWhenContextIsCancelled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var requests int

	run(ctx, t, 0, func(req *http.Request) (*http.Response, error) {
		requests++

		cancel()

		return reply(req, http.StatusOK, page(9, firstName))
	})
	require.Equal(t, 1, requests)
}

func TestWhoisFreaksSkipsBlankNames(t *testing.T) {
	t.Parallel()

	results := run(context.Background(), t, 0, func(req *http.Request) (*http.Response, error) {
		return reply(req, http.StatusOK, page(1, "", firstName))
	})
	require.Equal(t, []string{firstName}, values(results, subscraping.Subdomain))
}

func TestWhoisFreaksRetriesWhenAnotherKeyIsInvalid(t *testing.T) {
	t.Parallel()

	throttledPageTwo := false

	results := runWithKeys(context.Background(), t, []string{"good-key", "bad-key"}, 0,
		func(req *http.Request) (*http.Response, error) {
			if req.URL.Query().Get(keyParam) == "bad-key" {
				return reply(req, http.StatusUnauthorized, `{"status":false}`)
			}

			if req.URL.Query().Get(pageParam) == "1" {
				return reply(req, http.StatusOK, page(2, firstName))
			}

			if !throttledPageTwo {
				throttledPageTwo = true

				return throttled(req, "0")
			}

			return reply(req, http.StatusOK, page(2, secondName))
		})

	require.Equal(t, []string{firstName, secondName}, values(results, subscraping.Subdomain))
	require.Empty(t, values(results, subscraping.Error))
}

type logCapture struct {
	mu      sync.Mutex
	entries []string
}

func (w *logCapture) Write(data []byte, _ levels.Level) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.entries = append(w.entries, string(data))
}

func (w *logCapture) combined() string {
	w.mu.Lock()
	defer w.mu.Unlock()

	return strings.Join(w.entries, "\n")
}

func captureLogs(t *testing.T) *logCapture {
	t.Helper()

	logs := &logCapture{}
	gologger.DefaultLogger.SetWriter(logs)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})

	return logs
}

func errorText(results []subscraping.Result) string {
	for _, result := range results {
		if result.Type == subscraping.Error {
			return result.Error.Error()
		}
	}

	return ""
}

func TestWhoisFreaksRedactsKeyFromErrorsAndLogs(t *testing.T) {
	t.Run("status error", func(t *testing.T) {
		logs := captureLogs(t)

		results := run(context.Background(), t, 0, func(req *http.Request) (*http.Response, error) {
			return reply(req, http.StatusUnauthorized, `{"status":false}`)
		})

		errText := errorText(results)
		require.Contains(t, errText, "apiKey=redacted")
		require.NotContains(t, errText, testKey)
		require.Contains(t, logs.combined(), "Response for failed request against")
		require.Contains(t, logs.combined(), "apiKey=redacted")
		require.NotContains(t, logs.combined(), testKey)
	})

	t.Run("transport error", func(t *testing.T) {
		results := run(context.Background(), t, 0, func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("connection reset")
		})

		errText := errorText(results)
		require.Contains(t, errText, "apiKey=redacted")
		require.NotContains(t, errText, testKey)
	})
}
