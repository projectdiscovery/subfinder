// Package whoisfreaks logic.
package whoisfreaks

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	jsoniter "github.com/json-iterator/go" //nolint:depguard // no depguard config: only the standard library is allowed

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping" //nolint:depguard // no depguard config: only the standard library is allowed
)

const (
	endpoint = "https://api.whoisfreaks.com/v1.0/subdomains"

	// resetHeader holds the nanoseconds left until the rate-limit window
	// resets. A throttled request costs no credit.
	resetHeader = "X-Ratelimit-Remaining-Time"

	// maxRetries bounds how often one page is requested again after a 429,
	// and maxWait bounds a single wait, so a bad header cannot stall the run.
	maxRetries = 3
	maxWait    = 65 * time.Second

	// retryBuffer is added to the reset time to cover clock differences.
	retryBuffer = 250 * time.Millisecond
)

type response struct {
	TotalPages int `json:"total_pages"` //nolint:tagliatelle // the API's field name
	Subdomains []struct {
		Subdomain string `json:"subdomain"`
	} `json:"subdomains"`
}

// Source is the passive scraping agent.
type Source struct {
	mu      sync.Mutex
	stats   subscraping.Statistics
	apiKeys []string
}

// Run function returns all subdomains found with the service.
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

		ctx = context.WithValue(ctx, subscraping.CtxRedactURLArg, redactAPIKey)
		s.enumerate(ctx, domain, session, keys, results, &stats)
	}()

	return results
}

// Name returns the name of the source.
func (s *Source) Name() string {
	return "whoisfreaks"
}

// IsDefault reports whether the source runs without being selected. It does
// not: each page costs credits, so users opt in.
func (s *Source) IsDefault() bool {
	return false
}

// HasRecursiveSupport reports whether the source accepts subdomains as input.
// It does not: the query for the apex domain already returns nested names, and
// every sub-zone query would cost credits again.
func (s *Source) HasRecursiveSupport() bool {
	return false
}

// KeyRequirement reports that the source needs an API key.
func (s *Source) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.RequiredKey
}

// NeedsKey reports whether the source requires an API key.
func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == subscraping.RequiredKey
}

// AddApiKeys sets the keys the source uses.
func (s *Source) AddApiKeys(keys []string) { //nolint:revive // the name is fixed by subscraping.Source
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

// enumerate requests pages until one of them ends the run. Every page costs
// credits, so it stops at the last page, at an empty page, and at the first
// error.
func (s *Source) enumerate(ctx context.Context, domain string, session *subscraping.Session,
	keys *subscraping.KeyRing[string], results chan<- subscraping.Result, stats *subscraping.Statistics,
) {
	for page := 1; ; page++ {
		select {
		case <-ctx.Done():
			return
		default:
		}

		data, err := s.fetchPage(ctx, domain, page, session, keys, stats)
		if err != nil {
			results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Value: "", Error: err}

			stats.Errors++

			return
		}

		if !s.emit(ctx, data, session.MaxResults, results, stats) {
			return
		}

		if len(data.Subdomains) == 0 || page >= data.TotalPages {
			return
		}
	}
}

// emit sends the page's subdomains. It reports false when the run must stop:
// the context ended or the result limit was reached.
func (s *Source) emit(ctx context.Context, data response, maxResults int,
	results chan<- subscraping.Result, stats *subscraping.Statistics,
) bool {
	for _, record := range data.Subdomains {
		if record.Subdomain == "" {
			continue
		}

		result := subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: record.Subdomain, Error: nil}

		select {
		case <-ctx.Done():
			return false
		case results <- result:
			stats.Results++
		}

		if maxResults > 0 && stats.Results >= maxResults {
			return false
		}
	}

	return true
}

// fetchPage requests one page and decodes it. A 429 that carries a reset time
// is waited out and the same page is requested again, up to maxRetries times.
// keys.Do has already tried every key by then, so the source waits only when
// every key was rejected and the last one was throttled. It does not wait past
// the context's deadline: the 429 comes back at once, with its status error,
// so a caller that reads the status still sees it. The response body is
// released before it returns.
func (s *Source) fetchPage(ctx context.Context, domain string, page int, session *subscraping.Session,
	keys *subscraping.KeyRing[string], stats *subscraping.Statistics,
) (response, error) {
	var data response

	for retries := 0; ; retries++ {
		var (
			throttledWait time.Duration
			sawThrottle   bool
		)
		//nolint:bodyclose // false positive: DiscardHTTPResponse below drains and closes the body
		resp, err := keys.Do(session, func(key string) (*http.Response, error) {
			stats.Requests++
			query := url.Values{"apiKey": {key}, "domain": {domain}, "page": {strconv.Itoa(page)}}

			requestResp, requestErr := session.SimpleGet(ctx, endpoint+"?"+query.Encode())
			if wait, ok := resetWait(requestResp); ok && (!sawThrottle || wait < throttledWait) {
				throttledWait, sawThrottle = wait, true
			}

			return requestResp, requestErr
		})
		if err == nil {
			err = jsoniter.NewDecoder(resp.Body).Decode(&data)

			session.DiscardHTTPResponse(resp)

			if err != nil {
				return data, fmt.Errorf("decode page %d: %w", page, err)
			}

			return data, nil
		}

		wait, throttled := resetWait(resp)
		if !throttled && sawThrottle {
			wait, throttled = throttledWait, true
		}

		session.DiscardHTTPResponse(resp)

		wait += retryBuffer
		deadline, hasDeadline := ctx.Deadline()

		if !throttled || retries >= maxRetries || (hasDeadline && time.Until(deadline) < wait) {
			return data, fmt.Errorf("request page %d: %w", page, err)
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()

			return data, fmt.Errorf("request page %d: %w (gave up waiting: %w)", page, err, ctx.Err())
		case <-timer.C:
		}
	}
}

// resetWait returns how long to wait before retrying a throttled request. It
// reports false for any other response, and for a 429 whose reset time is
// missing or not a non-negative integer.
func resetWait(resp *http.Response) (time.Duration, bool) {
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		return 0, false
	}

	nanoseconds, err := strconv.ParseInt(resp.Header.Get(resetHeader), 10, 64)
	if err != nil || nanoseconds < 0 {
		return 0, false
	}

	return time.Duration(min(nanoseconds, int64(maxWait))), true
}

// redactAPIKey masks the key in diagnostic URLs and errors.
func redactAPIKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}

	query := u.Query()
	if !query.Has("apiKey") {
		return rawURL
	}

	query.Set("apiKey", "redacted")
	u.RawQuery = query.Encode()

	return u.String()
}
