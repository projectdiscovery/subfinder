package github

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/require"
)

// Subdomains in code search results are extracted with the shared extractor:
// a longer host such as example.community or example.com.evil.org is not cut
// down to a subdomain of example.com, and case and one-letter labels match.
func TestGithubExtractsWholeSubdomains(t *testing.T) {
	raw := "https://api.example.community/v1\nfoo.example.com.evil.org\ncdn.example.computer\nnotexample.com\nAPI.EXAMPLE.COM\nx.example.com\nwww.example.com\nDomain=.dotted.example.com\nx\\nfoo.example.com\\tbar\n"
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := `{"total_count":1,"items":[{"name":"a","html_url":"https://github.com/o/r/blob/main/a.txt","text_matches":[]}]}`
		if req.URL.Host == "raw.githubusercontent.com" {
			body = raw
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
	require.ElementsMatch(t, []string{"api.example.com", "x.example.com", "www.example.com", "dotted.example.com", "foo.example.com"}, got)
}

// -max-results stops the source from requesting further result pages once the
// limit is met. Every page here links to a next page, so without the check
// the source walks all three.
func TestGithubStopsPagingAtMaxResults(t *testing.T) {
	var searchRequests atomic.Int32
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		header := http.Header{}
		body := "a.example.com\n"
		if req.URL.Host == "api.github.com" {
			n := searchRequests.Add(1)
			if n < 3 {
				header.Set("Link", fmt.Sprintf(`<https://api.github.com/search/code?page=%d>; rel="next"`, n+1))
			}
			body = `{"total_count":3,"items":[{"name":"a","html_url":"https://github.com/o/r/blob/main/a.txt","text_matches":[]}]}`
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

// A line longer than bufio.Scanner's 64KB default, as in a minified bundle,
// must not stop the rest of the file from being read.
func TestGithubReadsPastLongLines(t *testing.T) {
	raw := strings.Repeat("a", 100*1024) + " long.example.com\nafter.example.com\n"
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := `{"total_count":1,"items":[{"name":"a","html_url":"https://github.com/o/r/blob/main/a.js","text_matches":[]}]}`
		if req.URL.Host == "raw.githubusercontent.com" {
			body = raw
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
func TestGithubReadsLineAtLimit(t *testing.T) {
	prefix := "https://long.example.com/?q="
	raw := prefix + strings.Repeat("/", 10*1024*1024-len(prefix)) + "\nhttps://after.example.com/\n"
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := `{"total_count":1,"items":[{"name":"a","html_url":"https://github.com/o/r/blob/main/a.js","text_matches":[]}]}`
		if req.URL.Host == "raw.githubusercontent.com" {
			body = raw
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

// Non-rate-limit 403 responses (remaining quota > 0 or missing rate-limit
// headers) must report StatusCodeError instead of decoding the JSON error body
// as an empty result or retrying all tokens as rate-limited. A 403 with
// Retry-After still rotates to the next token.
func TestGithub403Handling(t *testing.T) {
	newSession := func(t *testing.T, handler http.HandlerFunc) (*subscraping.Session, *Source) {
		t.Helper()
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		target, err := url.Parse(srv.URL)
		require.NoError(t, err)
		tr := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			c := req.Clone(req.Context())
			c.URL.Scheme, c.URL.Host = target.Scheme, target.Host
			return http.DefaultTransport.RoundTrip(c)
		})
		ext, err := subscraping.NewSubdomainExtractor("example.com")
		require.NoError(t, err)
		src := &Source{}
		src.AddApiKeys([]string{"token-a", "token-b"})
		return &subscraping.Session{Client: &http.Client{Transport: tr, Timeout: 5 * time.Second}, RequestLimiter: immediateLimiter{}, Extractor: ext}, src
	}

	for _, tc := range []struct {
		name      string
		remaining string
	}{
		{"remaining quota above zero", "29"},
		{"missing rate-limit header", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			session, src := newSession(t, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if tc.remaining != "" {
					w.Header().Set("X-Ratelimit-Remaining", tc.remaining)
				}
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"Resource not accessible by personal access token"}`))
			})
			ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, src.Name())
			var errs []error
			for res := range src.Run(ctx, "example.com", session) {
				if res.Type == subscraping.Error {
					errs = append(errs, res.Error)
				}
			}
			require.Len(t, errs, 1)
			var statusErr *subscraping.StatusCodeError
			require.True(t, errors.As(errs[0], &statusErr), "got %v, want *subscraping.StatusCodeError", errs[0])
			require.Equal(t, http.StatusForbidden, statusErr.StatusCode)
			require.Equal(t, int32(1), hits.Load())
		})
	}

	t.Run("secondary rate limit retries next token", func(t *testing.T) {
		var hits atomic.Int32
		session, src := newSession(t, func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				w.Header().Set("X-Ratelimit-Remaining", "29")
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"You have exceeded a secondary rate limit"}`))
				return
			}
			_, _ = w.Write([]byte(`{"total_count":0,"items":[]}`))
		})
		ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, src.Name())
		for res := range src.Run(ctx, "example.com", session) {
			require.NotEqual(t, subscraping.Error, res.Type, "unexpected error: %v", res.Error)
		}
		require.Equal(t, int32(2), hits.Load())
	})
}

// RFC 8288 Link target URIs are already percent-encoded; passing them through
// url.QueryUnescape destroys +, %20, %26, and %23 boundaries.
func TestGithubPreservesLinkHeaderEncoding(t *testing.T) {
	const wantRawQuery = "q=example.com+in:file&cursor=a%26b%23c%20d&page=2"
	var page2Query string
	var searchHits atomic.Int32
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		header := http.Header{}
		if req.URL.Host == "api.github.com" {
			if searchHits.Add(1) == 1 {
				header.Set("Link", fmt.Sprintf(`<https://api.github.com/search/code?%s>; rel="next"`, wantRawQuery))
			} else {
				page2Query = req.URL.RawQuery
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"total_count":0,"items":[]}`)), Header: header, Request: req}, nil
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

// A code search hit whose file was deleted or renamed since GitHub indexed it
// returns 404 for the raw file, but its text matches still hold subdomains.
func TestGithubKeepsTextMatchesOn404(t *testing.T) {
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "raw.githubusercontent.com" {
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("404: Not Found")), Header: http.Header{}, Request: req}, nil
		}
		body := `{"total_count":1,"items":[{"name":"a","html_url":"https://github.com/o/r/blob/main/a.txt","text_matches":[{"fragment":"see api.example.com here"}]}]}`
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

	var subdomains []string
	var errs []error
	for res := range source.Run(ctx, "example.com", session) {
		switch res.Type {
		case subscraping.Subdomain:
			subdomains = append(subdomains, res.Value)
		case subscraping.Error:
			errs = append(errs, res.Error)
		}
	}
	require.Empty(t, errs)
	require.Equal(t, []string{"api.example.com"}, subdomains)
}

// Lines containing literal '%' (e.g. format strings, SQL LIKE clauses, CSS)
// cause url.QueryUnescape to fail and return "", silently dropping subdomains.
func TestGithubExtractsSubdomainsFromLinesWithPercent(t *testing.T) {
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)

	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "printf format string",
			input: `fmt.Printf("host=%s\n", "api.example.com")`,
			want:  []string{"api.example.com"},
		},
		{
			name:  "css percentage and escaped newline",
			input: `width: 100%;\nhttps://dev.example.com`,
			want:  []string{"dev.example.com"},
		},
		{
			name:  "valid percent encoding still unescapes",
			input: `https%3A%2F%2Fapp.example.com`,
			want:  []string{"app.example.com"},
		},
		{
			name:  "mixed literal percent and encoded url",
			input: `100% https%3A%2F%2Fapp.example.com`,
			want:  []string{"app.example.com"},
		},
		{
			name:  "trailing percent preserved",
			input: `api.example.com 50%`,
			want:  []string{"api.example.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractSubdomains(extractor, tc.input)
			require.Equal(t, tc.want, got)
		})
	}
}
