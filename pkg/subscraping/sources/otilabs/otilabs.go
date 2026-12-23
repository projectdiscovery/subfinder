// Package otilabs logic
package otilabs

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	jsoniter "github.com/json-iterator/go"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

const baseURL = "https://oti-labs.com/domain/"

type response struct {
	Subdomains []string `json:"subdomains"`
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

		subdomains, err := fetch(ctx, domain, session, keys, &stats)
		if err != nil {
			select {
			case <-ctx.Done():
			case results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}:
				stats.Errors++
			}
			return
		}

		for _, subdomain := range subdomains {
			if subdomain == "" {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: subdomain}:
				stats.Results++
			}
			if session.MaxResults > 0 && stats.Results >= session.MaxResults {
				return
			}
		}
	}()

	return results
}

// fetch makes the one request a domain needs. wait=1 asks the API to finish
// every source it has before it answers. Without it, a domain the API has not
// seen lately gets a partial first answer.
func fetch(ctx context.Context, domain string, session *subscraping.Session, keys *subscraping.KeyRing[string], stats *subscraping.Statistics) ([]string, error) {
	requestURL := baseURL + url.PathEscape(domain) + "/subdomains?wait=1"

	resp, err := keys.Do(session, func(key string) (*http.Response, error) {
		stats.Requests++
		return session.Get(ctx, requestURL, "", map[string]string{"X-OTI-Key": key})
	})
	defer session.DiscardHTTPResponse(resp)
	if err != nil {
		return nil, err
	}

	var data response
	if err := jsoniter.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return data.Subdomains, nil
}

// Name returns the name of the source
func (s *Source) Name() string {
	return "otilabs"
}

// IsDefault reports whether the source runs without being selected. It does
// not: each domain uses one call of the key's allowance, and the API checks
// names against DNS from its own servers, so users opt in.
func (s *Source) IsDefault() bool {
	return false
}

// HasRecursiveSupport reports whether the source accepts subdomains as input.
// It does not: the answer for the registered domain already has nested names.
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
