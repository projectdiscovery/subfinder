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
	"strconv"
	"strings"
	"sync"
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
	// maxHold is the longest a key rests after one 429, and how long it rests
	// when the 429 names no time. The API's own times run to the end of the
	// day or of the month, so a long-lived process asks once an hour instead,
	// and finds a reset or newly bought domains at the cost of one request.
	maxHold = time.Hour
)

// errHeld is a 429 for a key that was resting already: another run got the
// same answer first and reported it.
var errHeld = errors.New("the key got a 429 that was already reported")

// held records, for each API key that got a 429, the time it rests until. The
// API answers 429 once the account's monthly domains are used up or the key
// has made its requests for the day, and every other domain would get the
// same answer. A domain list builds a new Source for each domain
// (passive.NewWithProviderConfig), so the record is kept per key for the
// whole process, not on the Source: the first 429 is reported once, and no
// later domain sends that key again while it rests.
var held = holds{until: make(map[string]time.Time)}

type holds struct {
	mu    sync.Mutex
	until map[string]time.Time
}

// free returns the keys that are not resting after a 429.
func (h *holds) free(keys []string) []string {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	free := make([]string, 0, len(keys))
	for _, key := range keys {
		if until, ok := h.until[key]; ok {
			if now.Before(until) {
				continue
			}
			delete(h.until, key)
		}
		free = append(free, key)
	}
	return free
}

// hold rests key for the 429's Retry-After seconds, and for no longer than
// maxHold. It returns how long the key rests, and false when the key was
// resting already, which means another run got and reported the same answer
// first.
func (h *holds) hold(key, retryAfter string) (time.Duration, bool) {
	wait := maxHold
	if seconds, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && seconds >= 0 && seconds < int(maxHold/time.Second) {
		wait = time.Duration(seconds) * time.Second
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if until, ok := h.until[key]; ok && now.Before(until) {
		return until.Sub(now), false
	}
	h.until[key] = now.Add(wait)
	return wait, true
}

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
		// Keys resting after a 429 are left out. With none left there is
		// nothing to ask, and the 429 was reported when it came.
		keys = subscraping.NewKeyRing(held.free(apiKeys))
		if keys.Empty() {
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
		// Nothing was listed for the domain yet, so a 429 that is already
		// reported is not said again for every domain that was under way.
		if !errors.Is(err, errHeld) {
			s.trySendError(ctx, results, fmt.Errorf("latest scan: %w", err), stats)
		}
		return
	}
	if !found || latest.ID == "" {
		// Nobody has scanned the domain on SubAnalyzer yet.
		return
	}

	limit := pageSize
	if session.MaxResults > 0 && session.MaxResults < limit {
		limit = session.MaxResults
	}
	pageURL := fmt.Sprintf("%s/api/v1/scans/%s/subdomains?limit=%d", baseURL, url.PathEscape(latest.ID), limit)
	seen := make(map[string]struct{})
	for pageURL != "" {
		// A page that links back to one already read would repeat until the
		// context ends.
		if _, ok := seen[pageURL]; ok {
			return
		}
		seen[pageURL] = struct{}{}
		var page subdomainPage
		found, err := s.getJSON(ctx, pageURL, keys, session, stats, &page)
		if err != nil {
			// Reported even when it is errHeld: this domain's listing stopped short.
			s.trySendError(ctx, results, fmt.Errorf("subdomains: %w", err), stats)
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

// getJSON sends one keyed GET and decodes the answer into out. A 404 is not an
// error: it reports false, and the caller decides what the missing resource
// means.
//
// Every key that gets a 429 is put on hold as the answer arrives, whichever
// answer the last key tried gets, because KeyRing.Do returns only that last
// one. The first 429 a key gets comes back with the reason and how long the
// key rests; a 429 for a key that was resting already comes back as errHeld.
func (s *Source) getJSON(ctx context.Context, requestURL string, keys *subscraping.KeyRing[string], session *subscraping.Session, stats *subscraping.Statistics, out any) (bool, error) {
	var limit error
	resp, err := keys.Do(session, func(key string) (*http.Response, error) {
		stats.Requests++
		resp, err := session.Get(ctx, requestURL, "", map[string]string{
			"Accept":        "application/json",
			"Authorization": "Bearer " + key,
		})
		if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
			if wait, first := held.hold(key, resp.Header.Get("Retry-After")); first {
				limit = fmt.Errorf("the account's monthly domains or the key's daily requests are used up, so subanalyzer does not use this key for the next %s", wait)
			}
		}
		return resp, err
	})
	// A non-200 reply comes back as a response and an error together, so the
	// body is released before the error is looked at.
	defer session.DiscardHTTPResponse(resp)
	if err == nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return false, err
		}
		return true, nil
	}

	var statusErr *subscraping.StatusCodeError
	if errors.As(err, &statusErr) {
		switch statusErr.StatusCode {
		case http.StatusNotFound:
			return false, nil
		case http.StatusTooManyRequests:
			if limit == nil {
				return false, errHeld
			}
			return false, fmt.Errorf("%w: %w", err, limit)
		}
	}
	if limit != nil {
		// A key ran out and the next one failed in another way: say both.
		return false, fmt.Errorf("%w (an earlier key got 429: %w)", err, limit)
	}
	return false, err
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
