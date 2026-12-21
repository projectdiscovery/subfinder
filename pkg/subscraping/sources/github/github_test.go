package github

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
