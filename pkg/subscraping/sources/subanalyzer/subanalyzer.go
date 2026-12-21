// Package subanalyzer logic
package subanalyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// SubAnalyzer's public API (https://subanalyzer.com/docs/api). The source reads
// the newest scan SubAnalyzer already holds for the domain and pages through
// its subdomains. It never starts a scan, but reading a scan the account did
// not start counts that domain toward the account's monthly domain allowance,
// once a month, as starting a scan of it would.
const (
	baseURL = "https://subanalyzer.com"
	// pageSize is the API's largest page.
	pageSize = 200
)

type scan struct {
	ID string `json:"id"`
}

type subdomainPage struct {
	Next    *string `json:"next"`
	Results []struct {
		Subdomain string `json:"subdomain"`
	} `json:"results"`
}

// Source is the passive scraping agent
type Source struct {
	mu      sync.Mutex
	stats   subscraping.Statistics
	apiKeys []string
	// limited is set by the first 429 every key got. The API answers 429
	// once the account's monthly domains are used up or the key has made its
	// requests for the day, and every later domain of the run would get the
	// same answer, so the source reports it once and stops asking.
	limited atomic.Bool
}

// Run function returns all subdomains found with the service
func (s *Source) Run(ctx context.Context, domain string, session *subscraping.Session) <-chan subscraping.Result {
	results := make(chan subscraping.Result)
	s.mu.Lock()
	apiKeys := s.apiKeys
	s.mu.Unlock()

	go func() {
		var stats subscraping.Statistics
		defer func(startTime time.Time) {
			stats.TimeTaken = time.Since(startTime)
			s.mu.Lock()
			s.stats = stats
			s.mu.Unlock()
			close(results)
		}(time.Now())

		keys := subscraping.NewKeyRing(apiKeys)
		if keys.Empty() {
			stats.Skipped = true
			return
		}
		if s.limited.Load() {
			return
		}

		s.enumerate(ctx, strings.ToLower(domain), keys, apiSession(session), results, &stats)
	}()

	return results
}

// enumerate finds the domain's newest scan, then sends the subdomains of each
// page until the last page, the result limit or the first error.
func (s *Source) enumerate(ctx context.Context, domain string, keys *subscraping.KeyRing[string], session *subscraping.Session, results chan<- subscraping.Result, stats *subscraping.Statistics) {
	var latest scan
	found, err := s.getJSON(ctx, baseURL+"/api/v1/domains/"+url.PathEscape(domain), keys, session, stats, &latest)
	if err != nil {
		s.fail(ctx, results, fmt.Errorf("latest scan: %w", err), stats)
		return
	}
	if !found || latest.ID == "" {
		// Nobody has scanned the domain on SubAnalyzer yet.
		return
	}

	pageURL := fmt.Sprintf("%s/api/v1/scans/%s/subdomains?limit=%d", baseURL, url.PathEscape(latest.ID), pageSize)
	for pageURL != "" {
		var page subdomainPage
		found, err := s.getJSON(ctx, pageURL, keys, session, stats, &page)
		if err != nil {
			s.fail(ctx, results, fmt.Errorf("subdomains: %w", err), stats)
			return
		}
		if !found {
			// The scan was there a moment ago, so a 404 here means the listing
			// stopped short, not that it ended.
			s.trySendError(ctx, results, fmt.Errorf("subdomains: scan %s not found", latest.ID), stats)
			return
		}
		for _, row := range page.Results {
			if row.Subdomain == "" {
				continue
			}
			if !s.trySendResult(ctx, results, row.Subdomain, stats) {
				return
			}
			if session.MaxResults > 0 && stats.Results >= session.MaxResults {
				return
			}
		}
		if len(page.Results) == 0 || page.Next == nil {
			return
		}
		next, err := sameOrigin(*page.Next)
		if err != nil {
			s.trySendError(ctx, results, err, stats)
			return
		}
		pageURL = next
	}
}

// fail reports err, unless it is a 429 after the first: the first 429 marks
// the source limited, so the rest of the run skips it, and is the one error
// the run shows for it.
func (s *Source) fail(ctx context.Context, results chan<- subscraping.Result, err error, stats *subscraping.Statistics) {
	var statusErr *subscraping.StatusCodeError
	if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusTooManyRequests {
		if !s.limited.CompareAndSwap(false, true) {
			return
		}
		err = fmt.Errorf("%w: the account's monthly domains or the key's daily requests are used up, so the rest of this run skips subanalyzer", err)
	}
	s.trySendError(ctx, results, err, stats)
}

// getJSON sends one keyed GET and decodes the answer into out. A 404 is not an
// error: it reports false, and the caller decides what the missing resource
// means.
func (s *Source) getJSON(ctx context.Context, requestURL string, keys *subscraping.KeyRing[string], session *subscraping.Session, stats *subscraping.Statistics, out any) (bool, error) {
	resp, err := keys.Do(session, func(key string) (*http.Response, error) {
		stats.Requests++
		return session.Get(ctx, requestURL, "", map[string]string{
			"Accept":        "application/json",
			"Authorization": "Bearer " + key,
		})
	})
	// A non-200 reply comes back as a response and an error together, so the
	// body is released before the error is looked at.
	defer session.DiscardHTTPResponse(resp)
	if err != nil {
		var statusErr *subscraping.StatusCodeError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			return false, nil
		}
		return false, err
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return false, err
	}
	return true, nil
}

// apiSession returns a copy of session whose client follows a redirect only
// within the origin of the request that led to it. Go's default policy keeps
// the Authorization header on a redirect to the same host over plain HTTP, or
// to a subdomain of it, so without this a redirect could carry the key out of
// the origin that sameOrigin holds pagination to. The shared client and its
// transport are left as they are: other sources rely on them.
func apiSession(session *subscraping.Session) *subscraping.Session {
	local := *session
	client := http.Client{}
	if session.Client != nil {
		client = *session.Client
	}
	client.CheckRedirect = sameOriginRedirect
	local.Client = &client
	return &local
}

// sameOriginRedirect refuses a redirect whose scheme or host differs from the
// first request's, and stops after ten hops as Go's default policy does.
func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || req.URL.Host != first.Host {
		return fmt.Errorf("refused redirect from %s://%s to %s://%s", first.Scheme, first.Host, req.URL.Scheme, req.URL.Host)
	}
	return nil
}

// sameOrigin returns the API's next-page link after checking it points at the
// API's own origin, so the key is never sent anywhere else.
func sameOrigin(link string) (string, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	next, err := url.Parse(link)
	if err != nil {
		return "", fmt.Errorf("next page link: %w", err)
	}
	next = base.ResolveReference(next)
	if next.Scheme != base.Scheme || next.Host != base.Host {
		return "", fmt.Errorf("next page link points at another host: %s", next.Host)
	}
	return next.String(), nil
}

func (s *Source) trySendResult(ctx context.Context, ch chan<- subscraping.Result, value string, stats *subscraping.Statistics) bool {
	select {
	case <-ctx.Done():
		return false
	case ch <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: value}:
		stats.Results++
		return true
	}
}

func (s *Source) trySendError(ctx context.Context, ch chan<- subscraping.Result, err error, stats *subscraping.Statistics) {
	select {
	case <-ctx.Done():
	case ch <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}:
		stats.Errors++
	}
}

// Name returns the name of the source
func (s *Source) Name() string {
	return "subanalyzer"
}

// IsDefault reports whether the source runs without being selected. It does,
// but only once a SubAnalyzer key is configured. Each domain it reads from a
// scan the account did not start counts toward the account's monthly domain
// allowance, once a month (until 2027-01-20 the first 500 domains a day are
// free), and the API answers 429 when that allowance is used up.
func (s *Source) IsDefault() bool {
	return true
}

// HasRecursiveSupport reports whether the source accepts subdomains as input.
// It does not: the API looks a scan up by the exact domain that was scanned,
// and the apex's scan already lists the nested names.
func (s *Source) HasRecursiveSupport() bool {
	return false
}

func (s *Source) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.RequiredKey
}

func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == subscraping.RequiredKey
}

func (s *Source) AddApiKeys(keys []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apiKeys = slices.Clone(keys)
}

// Statistics returns a snapshot of the most recently completed run.
func (s *Source) Statistics() subscraping.Statistics {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}
