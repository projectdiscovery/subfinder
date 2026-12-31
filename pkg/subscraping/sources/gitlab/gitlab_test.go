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

// slowCancelledLimiter delays a request on a cancelled run, so its worker
// reports the error after the page loop has seen the cancellation.
type slowCancelledLimiter struct{}

func (slowCancelledLimiter) Wait(ctx context.Context, _ string) error {
	if ctx.Err() != nil {
		time.Sleep(50 * time.Millisecond)
	}
	return ctx.Err()
}

// A run cancelled while file fetches are in flight must wait for them before
// the results channel is closed, or their sends panic.
func TestGitlabCancelledRunWaitsForFileFetches(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cancel()
		header := http.Header{}
		header.Set("Link", `<https://gitlab.com/api/v4/search?page=2>; rel="next"`)
		body := `[{"data":"x","project_id":1,"path":"a.txt","ref":"main"}]`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: header, Request: req}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: slowCancelledLimiter{}, Extractor: extractor}

	source := &Source{}
	source.AddApiKeys([]string{"token"})
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())
	for range source.Run(ctx, "example.com", session) {
	}
	time.Sleep(100 * time.Millisecond)
}

// A line longer than bufio.Scanner's 64KB default, as in a minified bundle,
// must not stop the rest of the file from being read.
func TestGitlabReadsPastLongLines(t *testing.T) {
	raw := strings.Repeat("a", 100*1024) + " long.example.com\nafter.example.com\n"
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := raw
		if req.URL.Path == "/api/v4/search" {
			body = `[{"data":"x","project_id":1,"path":"a.js","ref":"main"}]`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

	source := &Source{}
	source.AddApiKeys([]string{"token"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	var got []string
	for result := range source.Run(ctx, "example.com", session) {
		require.Equal(t, subscraping.Subdomain, result.Type, "%v", result.Error)
		got = append(got, result.Value)
	}
	require.ElementsMatch(t, []string{"long.example.com", "after.example.com"}, got)
}

// A line of exactly 10 MiB of content must still be read, with room left for
// its newline in the scanner buffer.
func TestGitlabReadsLineAtLimit(t *testing.T) {
	prefix := "https://long.example.com/?q="
	raw := prefix + strings.Repeat("/", 10*1024*1024-len(prefix)) + "\nhttps://after.example.com/\n"
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := raw
		if req.URL.Path == "/api/v4/search" {
			body = `[{"data":"x","project_id":1,"path":"a.js","ref":"main"}]`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

	source := &Source{}
	source.AddApiKeys([]string{"token"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	var got []string
	for result := range source.Run(ctx, "example.com", session) {
		require.Equal(t, subscraping.Subdomain, result.Type, "%v", result.Error)
		got = append(got, result.Value)
	}
	require.ElementsMatch(t, []string{"long.example.com", "after.example.com"}, got)
}

type trackingCloser struct {
	io.Reader
	closed atomic.Bool
}

func (t *trackingCloser) Close() error {
	t.closed.Store(true)
	return nil
}

func TestGitlabEncodesFilePathAndRef(t *testing.T) {
	var rawFileRequestURI string
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/api/v4/search" {
			body := `[{"data":"x","project_id":42,"path":"dir/my file.txt","ref":"feat/v1+2#3"}]`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
		}
		rawFileRequestURI = req.URL.RequestURI()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("api.example.com\n")), Header: http.Header{}, Request: req}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

	source := &Source{}
	source.AddApiKeys([]string{"token"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	for result := range source.Run(ctx, "example.com", session) {
		require.Equal(t, subscraping.Subdomain, result.Type, "%v", result.Error)
	}
	require.Equal(t, "/api/v4/projects/42/repository/files/dir%2Fmy%20file.txt/raw?ref=feat%2Fv1%2B2%233", rawFileRequestURI)
}

func TestGitlabDiscardsBodyOn404(t *testing.T) {
	notFoundBody := &trackingCloser{Reader: strings.NewReader("not found")}
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/api/v4/search" {
			body := `[{"data":"x","project_id":1,"path":"missing.txt","ref":"main"}]`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: notFoundBody, Header: http.Header{}, Request: req}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

	source := &Source{}
	source.AddApiKeys([]string{"token"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	for range source.Run(ctx, "example.com", session) {
	}
	require.True(t, notFoundBody.closed.Load(), "404 response body must be closed to avoid leaking connections")
}

func TestGitlabReturnsStatusCodeErrorOnSearchFailure(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
	}{
		{name: "unauthorized json object", statusCode: http.StatusUnauthorized, body: `{"message":"401 Unauthorized"}`},
		{name: "server error empty array", statusCode: http.StatusInternalServerError, body: `[]`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errBody := &trackingCloser{Reader: strings.NewReader(tt.body)}
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tt.statusCode,
					Body:       errBody,
					Header:     http.Header{},
					Request:    req,
				}, nil
			})
			extractor, err := subscraping.NewSubdomainExtractor("example.com")
			require.NoError(t, err)
			session := &subscraping.Session{
				Client:         &http.Client{Transport: transport},
				RequestLimiter: immediateLimiter{},
				Extractor:      extractor,
			}

			source := &Source{}
			source.AddApiKeys([]string{"token"})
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
			require.True(t, errBody.closed.Load(), "error response body must be closed")
		})
	}
}

// Hosts are extracted with the shared extractor: a one-letter first label or
// first part, as in m.example.com and e-shop.example.com, is kept, and a longer
// host such as example.com.evil.org is not cut down to a subdomain.
func TestGitlabExtractsWholeSubdomains(t *testing.T) {
	raw := strings.Join([]string{
		"https://m.example.com/",
		"https://e-shop.example.com/",
		"https://API.EXAMPLE.COM/",
		"Domain=.cookie.example.com",
		"see **bold.example.com** for details",
		"*.wild.example.com",
		"see ***.boldwild.example.com** for details",
		"see **.example.com** for details",
		"see a.*.example.com for details",
		"see ...example.com for details",
		"label**glued.example.com**",
		"**one.example.com**-**two.example.com**",
		"*italic.example.com*",
		"*three.example.com*-*four.example.com*",
		"https://foo.example.com.evil.org/",
		"https://cdn.example.community/",
		"https://notexample.com/",
		"ssl_certificate /etc/ssl/cert.example.com.crt;",
		"include sites-enabled/shop.example.com.conf;",
		"key file: VAULT.example.com.KEY.",
		"https://json.example.com.json.evil.org/",
	}, "\n")
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := raw
		if req.URL.Path == "/api/v4/search" {
			body = `[{"data":"x","project_id":1,"path":"a.txt","ref":"main"}]`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

	source := &Source{}
	source.AddApiKeys([]string{"token"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	var got []string
	for result := range source.Run(ctx, "example.com", session) {
		require.Equal(t, subscraping.Subdomain, result.Type, "%v", result.Error)
		got = append(got, result.Value)
	}
	require.ElementsMatch(t, []string{
		"m.example.com", "e-shop.example.com", "api.example.com",
		"cookie.example.com", "bold.example.com", "*.wild.example.com",
		"*.boldwild.example.com", "glued.example.com",
		"one.example.com", "two.example.com", "italic.example.com",
		"three.example.com", "four.example.com",
		"cert.example.com", "shop.example.com", "vault.example.com",
	}, got)
}

// RFC 8288 Link target URIs are already percent-encoded; passing them through
// url.QueryUnescape destroys +, %20, %26, and %23 boundaries.
func TestGitlabPreservesLinkHeaderEncoding(t *testing.T) {
	const wantRawQuery = "scope=blobs&search=a%26b%23c%20d+example.com&page=2"
	var page2Query string
	var searchHits atomic.Int32
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		header := http.Header{}
		if req.URL.Path == "/api/v4/search" {
			if searchHits.Add(1) == 1 {
				header.Set("Link", fmt.Sprintf(`<https://gitlab.com/api/v4/search?%s>; rel="next"`, wantRawQuery))
			} else {
				page2Query = req.URL.RawQuery
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`[]`)), Header: header, Request: req}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Header: header, Request: req}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

	source := &Source{}
	source.AddApiKeys([]string{"token"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	for result := range source.Run(ctx, "example.com", session) {
		require.NotEqual(t, subscraping.Error, result.Type, "%v", result.Error)
	}
	require.Equal(t, int32(2), searchHits.Load())
	require.Equal(t, wantRawQuery, page2Query)
}

func TestGitlabExtractsSearchDataWhenRawFileUnavailable(t *testing.T) {
	tests := []struct {
		name       string
		data       string
		rawStatus  int
		rawBody    string
		wantHosts  []string
		wantErrors int
	}{
		{
			name:      "404 keeps subdomains from search snippet",
			data:      "https://snippet.example.com/\nhttps://other.example.com/",
			rawStatus: http.StatusNotFound,
			rawBody:   "not found",
			wantHosts: []string{"snippet.example.com", "other.example.com"},
		},
		{
			name:      "404 with empty snippet emits nothing",
			data:      "",
			rawStatus: http.StatusNotFound,
			rawBody:   "not found",
		},
		{
			name:       "500 reports error and keeps search snippet",
			data:       "https://fallback.example.com/",
			rawStatus:  http.StatusInternalServerError,
			rawBody:    "internal error",
			wantHosts:  []string{"fallback.example.com"},
			wantErrors: 1,
		},
		{
			name:      "200 extracts from both raw file and search snippet without duplicating shared hosts",
			data:      "https://shared.example.com/\nhttps://snippet.example.com/",
			rawStatus: http.StatusOK,
			rawBody:   "https://raw.example.com/\nhttps://shared.example.com/\n",
			wantHosts: []string{"raw.example.com", "shared.example.com", "snippet.example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/api/v4/search" {
					body := fmt.Sprintf(`[{"data":%q,"project_id":1,"path":"a.txt","ref":"main"}]`, tt.data)
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
				}
				return &http.Response{StatusCode: tt.rawStatus, Body: io.NopCloser(strings.NewReader(tt.rawBody)), Header: http.Header{}, Request: req}, nil
			})
			extractor, err := subscraping.NewSubdomainExtractor("example.com")
			require.NoError(t, err)
			session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

			source := &Source{}
			source.AddApiKeys([]string{"token"})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

			var gotHosts []string
			var gotErrors int
			for result := range source.Run(ctx, "example.com", session) {
				switch result.Type {
				case subscraping.Subdomain:
					gotHosts = append(gotHosts, result.Value)
				case subscraping.Error:
					gotErrors++
				}
			}
			require.Equal(t, tt.wantErrors, gotErrors)
			require.ElementsMatch(t, tt.wantHosts, gotHosts)
			require.Equal(t, len(tt.wantHosts), source.Statistics().Results)
		})
	}
}
