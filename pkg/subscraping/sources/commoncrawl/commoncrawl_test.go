package commoncrawl

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type rewriteTransport struct {
	target *url.URL
}

func (r *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = r.target.Scheme
	req.URL.Host = r.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func run(t *testing.T, handler http.HandlerFunc) (subs []string, errs []error) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key: "commoncrawl", MaxCount: math.MaxInt32, Duration: time.Millisecond,
	})
	require.NoError(t, err)
	session := &subscraping.Session{
		Client:           &http.Client{Transport: &rewriteTransport{target: target}, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
		Extractor:        extractor,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "commoncrawl")
	source := &Source{}
	for r := range source.Run(ctx, "example.com", session) {
		switch r.Type {
		case subscraping.Subdomain:
			subs = append(subs, r.Value)
		case subscraping.Error:
			errs = append(errs, r.Error)
		}
	}
	assert.Equal(t, len(errs), source.Statistics().Errors)
	return subs, errs
}

// A read that stops early must be reported, or the partial result looks complete.
var truncatedBody = "https://a.example.com/\n" + strings.Repeat("x", 10*1024*1024+1) + "\nhttps://b.example.com/\n"

func TestCommoncrawlReportsReadError(t *testing.T) {
	subs, errs := run(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/collinfo.json" {
			_, _ = fmt.Fprintf(w, `[{"id":"CC-MAIN-%d-01","cdx-api":"https://index.commoncrawl.org/CC-MAIN-%d-01-index"}]`, year, year)
			return
		}
		_, _ = fmt.Fprint(w, truncatedBody)
	})
	assert.Equal(t, []string{"a.example.com"}, subs)
	require.Len(t, errs, 1)
	assert.ErrorIs(t, errs[0], bufio.ErrTooLong)
}

// An archived URL can be longer than bufio.Scanner's 64KB default and must not
// stop the rest of the response from being read.
func TestCommoncrawlReadsPastLongLines(t *testing.T) {
	body := "https://long.example.com/?q=" + strings.Repeat("x", 100*1024) + "\nhttps://after.example.com/\n"
	subs, errs := run(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/collinfo.json" {
			_, _ = fmt.Fprintf(w, `[{"id":"CC-MAIN-%d-01","cdx-api":"https://index.commoncrawl.org/CC-MAIN-%d-01-index"}]`, year, year)
			return
		}
		_, _ = fmt.Fprint(w, body)
	})
	assert.Empty(t, errs)
	assert.Equal(t, []string{"long.example.com", "after.example.com"}, subs)
}

// A line of exactly 10 MiB of content must still be read, with room left for
// its newline in the scanner buffer.
func TestCommoncrawlReadsLineAtLimit(t *testing.T) {
	prefix := "https://long.example.com/?q="
	body := prefix + strings.Repeat("/", 10*1024*1024-len(prefix)) + "\nhttps://after.example.com/\n"
	subs, errs := run(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/collinfo.json" {
			_, _ = fmt.Fprintf(w, `[{"id":"CC-MAIN-%d-01","cdx-api":"https://index.commoncrawl.org/CC-MAIN-%d-01-index"}]`, year, year)
			return
		}
		_, _ = fmt.Fprint(w, body)
	})
	assert.Empty(t, errs)
	assert.Equal(t, []string{"long.example.com", "after.example.com"}, subs)
}

// serveYears lists one index per searched year. The newest year's index answers
// with a capture and every other one with the given status.
func serveYears(t *testing.T, status int) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/collinfo.json" {
			var indexes []string
			for i := range maxYearsBack {
				indexes = append(indexes, fmt.Sprintf(`{"id":"CC-MAIN-%d-01","cdx-api":"https://index.commoncrawl.org/CC-MAIN-%d-01-index"}`, year-i, year-i))
			}
			_, _ = fmt.Fprintf(w, "[%s]", strings.Join(indexes, ","))
			return
		}
		if r.URL.Path == fmt.Sprintf("/CC-MAIN-%d-01-index", year) {
			_, _ = fmt.Fprintln(w, "https://found.example.com/")
			return
		}
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, `{"message": "No Captures found for: *.example.com"}`)
	}
}

// An index without captures of the domain answers 404. The other indexes must
// still be searched, and the empty one is not an error.
func TestCommoncrawlSearchesPastIndexWithoutCaptures(t *testing.T) {
	subs, errs := run(t, serveYears(t, http.StatusNotFound))
	assert.Empty(t, errs)
	assert.Equal(t, []string{"found.example.com"}, subs)
}

// Any other failure is still reported and ends the run.
func TestCommoncrawlStopsOnServerError(t *testing.T) {
	_, errs := run(t, serveYears(t, http.StatusServiceUnavailable))
	require.Len(t, errs, 1)
}
