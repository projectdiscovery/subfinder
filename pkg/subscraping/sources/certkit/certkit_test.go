package certkit

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rewriteTransport sends every request to the test server while preserving the
// original path, so the source's hardcoded ct.certkit.io URL reaches our handler.
type rewriteTransport struct {
	target *url.URL
}

func (r *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = r.target.Scheme
	req.URL.Host = r.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func newTestSession(t *testing.T, server *httptest.Server, domain string, maxResults int) *subscraping.Session {
	t.Helper()
	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	extractor, err := subscraping.NewSubdomainExtractor(domain)
	require.NoError(t, err)

	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key:         "certkit",
		IsUnlimited: false,
		MaxCount:    math.MaxInt32,
		Duration:    time.Millisecond,
	})
	require.NoError(t, err)

	return &subscraping.Session{
		Client:           &http.Client{Transport: &rewriteTransport{target: target}, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
		Extractor:        extractor,
		MaxResults:       maxResults,
	}
}

func runSource(t *testing.T, source *Source, session *subscraping.Session, domain string) (subs []string, errs []error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "certkit")

	for r := range source.Run(ctx, domain, session) {
		switch r.Type {
		case subscraping.Subdomain:
			subs = append(subs, r.Value)
		case subscraping.Error:
			errs = append(errs, r.Error)
		}
	}
	return
}

// page renders a certkit response with one certificate per name group.
func page(total int, certs ...[]string) string {
	type cert struct {
		DNSNames []string `json:"dnsNames"`
	}
	body := struct {
		TotalCount int    `json:"totalCount"`
		Results    []cert `json:"results"`
	}{TotalCount: total, Results: []cert{}}
	for _, names := range certs {
		body.Results = append(body.Results, cert{DNSNames: names})
	}
	out, _ := json.Marshal(body)
	return string(out)
}

// fullPage returns pageSize certificates named n<offset+i>.<domain>.
func fullPage(total, offset int, domain string) string {
	certs := make([][]string, pageSize)
	for i := range certs {
		certs[i] = []string{fmt.Sprintf("n%d.%s", offset+i, domain)}
	}
	return page(total, certs...)
}

func TestCertkitSource_Metadata(t *testing.T) {
	source := &Source{}
	assert.Equal(t, "certkit", source.Name())
	assert.True(t, source.IsDefault())
	assert.True(t, source.HasRecursiveSupport())
	assert.False(t, source.NeedsKey())
	assert.Equal(t, subscraping.NoKey, source.KeyRequirement())
}

func TestCertkitSource_SendsSearchRequest(t *testing.T) {
	const domain = "example.com"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/search", r.URL.Path)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		assert.Equal(t, "subfinder", r.Header.Get("User-Agent"))

		var body requestBody
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		assert.Equal(t, requestBody{Domain: domain, Limit: pageSize, Offset: 0, Sort: "not_before_desc"}, body)

		_, _ = fmt.Fprint(w, page(2, []string{"www.example.com", "example.com"}, []string{"api.example.com"}))
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	subs, errs := runSource(t, source, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, errs)
	assert.ElementsMatch(t, []string{"www.example.com", "api.example.com"}, subs)
	assert.Equal(t, 1, source.Statistics().Requests)
	assert.Equal(t, 2, source.Statistics().Results)
}

// certkit's match is looser than a suffix match, and certificates carry SANs
// for other domains; only names under the queried domain may be reported.
// Wildcards are kept so the runner can turn *.dev.example.com into dev.example.com.
func TestCertkitSource_KeepsOnlyQueriedDomain(t *testing.T) {
	const domain = "shop.example.com"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, page(1, []string{
			"a.shop.example.com",
			"*.dev.shop.example.com",
			"cm.eshop.example.com",
			"digitalassets-shop.example.com",
			"a.shop.example.com.evil.org",
			"other.org",
		}))
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	subs, errs := runSource(t, source, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, errs)
	assert.ElementsMatch(t, []string{"a.shop.example.com", "*.dev.shop.example.com"}, subs)
}

func TestCertkitSource_PagesByOffsetUntilTotal(t *testing.T) {
	const domain = "example.com"
	var mu sync.Mutex
	var offsets []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body requestBody
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		mu.Lock()
		offsets = append(offsets, body.Offset)
		mu.Unlock()
		if body.Offset == 0 {
			_, _ = fmt.Fprint(w, fullPage(1001, 0, domain))
			return
		}
		_, _ = fmt.Fprint(w, page(1001, []string{"last.example.com"}))
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	subs, errs := runSource(t, source, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, errs)
	assert.Len(t, subs, 1001)
	assert.Contains(t, subs, "last.example.com")
	assert.Equal(t, []int{0, pageSize}, offsets)
	assert.Equal(t, 2, source.Statistics().Requests)
}

// A full page that already reaches totalCount must not trigger another request.
func TestCertkitSource_StopsAtTotalCount(t *testing.T) {
	const domain = "example.com"
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = fmt.Fprint(w, fullPage(pageSize, 0, domain))
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	subs, errs := runSource(t, source, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, errs)
	assert.Len(t, subs, pageSize)
	assert.Equal(t, int32(1), hits.Load())
}

func TestCertkitSource_PageCap(t *testing.T) {
	const domain = "example.com"
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(hits.Add(1))
		_, _ = fmt.Fprint(w, fullPage(math.MaxInt32, (n-1)*pageSize, domain))
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	_, errs := runSource(t, source, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, errs)
	assert.Equal(t, int32(maxPages), hits.Load())
	assert.Equal(t, maxPages, source.Statistics().Requests)
}

func TestCertkitSource_MaxResults(t *testing.T) {
	const domain = "example.com"
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = fmt.Fprint(w, fullPage(math.MaxInt32, 0, domain))
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	subs, errs := runSource(t, source, newTestSession(t, server, domain, 3), domain)

	assert.Empty(t, errs)
	assert.Len(t, subs, 3)
	assert.Equal(t, int32(1), hits.Load(), "the cap must stop paging")
}

func TestCertkitSource_NonOKStatus(t *testing.T) {
	const domain = "example.com"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	subs, errs := runSource(t, source, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, subs)
	require.Len(t, errs, 1)
	assert.True(t, strings.Contains(errs[0].Error(), "502"), errs[0].Error())
	assert.Equal(t, 1, source.Statistics().Errors)
}
