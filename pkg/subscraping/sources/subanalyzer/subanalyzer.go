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
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// SubAnalyzer's public API (https://subanalyzer.com/docs/api). The source reads
// the newest scan SubAnalyzer already holds for the domain and pages through
// its subdomains. It never starts a scan, so a run costs the account none of
// its scan allowance.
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

		s.enumerate(ctx, strings.ToLower(domain), keys, session, results, &stats)
	}()

	return results
}

// enumerate finds the domain's newest scan, then sends the subdomains of each
// page until the last page, the result limit or the first error.
func (s *Source) enumerate(ctx context.Context, domain string, keys *subscraping.KeyRing[string], session *subscraping.Session, results chan<- subscraping.Result, stats *subscraping.Statistics) {
	var latest scan
	found, err := s.getJSON(ctx, baseURL+"/api/v1/domains/"+url.PathEscape(domain), keys, session, stats, &latest)
	if err != nil {
		s.trySendError(ctx, results, fmt.Errorf("latest scan: %w", err), stats)
		return
	}
	if !found || latest.ID == "" {
		// Nobody has scanned the domain on SubAnalyzer yet.
		return
	}

	pageURL := fmt.Sprintf("%s/api/v1/scans/%s/subdomains?limit=%d", baseURL, url.PathEscape(latest.ID), pageSize)
	for pageURL != "" {
		var page subdomainPage
		if _, err := s.getJSON(ctx, pageURL, keys, session, stats, &page); err != nil {
			s.trySendError(ctx, results, fmt.Errorf("subdomains: %w", err), stats)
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
// error: it reports false, since the API answers 404 for a domain it holds no
// scan of.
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

// IsDefault reports whether the source runs without being selected. It does
// once a key is configured: a read spends none of the account's scans.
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
