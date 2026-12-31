package sitedossier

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

// -max-results stops the source after the result that reaches the limit and
// before it follows the next-page link.
func TestSitedossierStopsAtMaxResults(t *testing.T) {
	var requests atomic.Int32
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		n := requests.Add(1)
		body := "a.example.com b.example.com c.example.com"
		if n < 3 {
			body += ` <a href="/parentdomain/example.com/next"><b>`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor, MaxResults: 2}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "sitedossier")

	source := &Source{}
	var got []string
	for result := range source.Run(ctx, "example.com", session) {
		require.Equal(t, subscraping.Subdomain, result.Type, "%v", result.Error)
		got = append(got, result.Value)
	}
	require.Len(t, got, 2)
	require.Equal(t, int32(1), requests.Load(), "pages requested after the limit was met")
}

// A page that links to itself (or back to an earlier page) must end the walk.
// Following the link unconditionally recursed until the context expired.
func TestSitedossierStopsOnRepeatedNextLink(t *testing.T) {
	var requests atomic.Int32
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		body := `a.example.com <a href="/parentdomain/example.com/next"><b>`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
	})
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "sitedossier")

	source := &Source{}
	for range source.Run(ctx, "example.com", session) {
	}
	require.LessOrEqual(t, requests.Load(), int32(3), "a repeated next link was followed again")
}

// The next-page link repeats the queried domain, so it holds a hyphen for
// domains such as t-online.de and every punycode domain.
func TestSitedossierFollowsNextLinkOfHyphenatedDomain(t *testing.T) {
	for _, domain := range []string{"example.com", "my-example.com", "xn--bcher-kva.example"} {
		t.Run(domain, func(t *testing.T) {
			var paths []string
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				paths = append(paths, req.URL.Path)
				body := "b." + domain
				if len(paths) == 1 {
					body = "a." + domain + ` <a href="/parentdomain/` + domain + `/101"><b>Show next 100 items</b></a><br>`
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
			})
			extractor, err := subscraping.NewSubdomainExtractor(domain)
			require.NoError(t, err)
			session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "sitedossier")

			source := &Source{}
			var got []string
			for result := range source.Run(ctx, domain, session) {
				require.Equal(t, subscraping.Subdomain, result.Type, "%v", result.Error)
				got = append(got, result.Value)
			}
			require.Equal(t, []string{"/parentdomain/" + domain, "/parentdomain/" + domain + "/101"}, paths)
			require.Contains(t, got, "a."+domain)
			require.Contains(t, got, "b."+domain)
		})
	}
}

func TestSitedossierRejectsHostConfusionNextLink(t *testing.T) {
	for _, href := range []string{".evil.example/list", "//evil.example/list", "evil.example/list"} {
		t.Run(href, func(t *testing.T) {
			var hosts []string
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				hosts = append(hosts, req.URL.Host)
				body := `a.example.com <a href="` + href + `"><b>Show next</b></a>`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
			})
			extractor, err := subscraping.NewSubdomainExtractor("example.com")
			require.NoError(t, err)
			session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: immediateLimiter{}, Extractor: extractor}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "sitedossier")

			source := &Source{}
			for range source.Run(ctx, "example.com", session) {
			}
			require.Equal(t, []string{"www.sitedossier.com"}, hosts, "unexpected host contacted for href %q", href)
		})
	}
}
