// Package validin logic
package validin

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

// maxLimit is the largest page the API accepts. Plans cap the results lower
// (250 on the free tier) and the endpoint has no pagination.
const maxLimit = 20000

type response struct {
	Records struct {
		Subdomains []struct {
			Value string `json:"value"`
		} `json:"subdomains"`
	} `json:"records"`
	Limited         bool `json:"limited"`
	RecordsReturned int  `json:"records_returned"`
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

		limit := maxLimit
		if session.MaxResults > 0 && session.MaxResults < limit {
			limit = session.MaxResults
		}
		searchURL := fmt.Sprintf("https://app.validin.com/api/axon/domain/subdomains/%s?wildcard=true&limit=%d", url.PathEscape(domain), limit)

		resp, err := keys.Do(session, func(key string) (*http.Response, error) {
			stats.Requests++
			return session.Get(ctx, searchURL, "", map[string]string{"Authorization": "Bearer " + key})
		})
		if err != nil {
			results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
			stats.Errors++
			session.DiscardHTTPResponse(resp)
			return
		}
		defer session.DiscardHTTPResponse(resp)

		var data response
		if err := jsoniter.NewDecoder(resp.Body).Decode(&data); err != nil {
			results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
			stats.Errors++
			return
		}

		for _, record := range data.Records.Subdomains {
			select {
			case <-ctx.Done():
				return
			case results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: record.Value}:
				stats.Results++
			}
			if session.MaxResults > 0 && stats.Results >= session.MaxResults {
				return
			}
		}

		// The plan caps the result count and says so. Report the cap rather
		// than presenting a truncated list as complete. A -max-results cap
		// returns above, so it is not reported as a plan limit.
		if data.Limited {
			results <- subscraping.Result{
				Source: s.Name(), Type: subscraping.Error,
				Error: fmt.Errorf("results truncated at %d subdomains by the plan limit, more exist", data.RecordsReturned),
			}
			stats.Errors++
		}
	}()

	return results
}

// Name returns the name of the source
func (s *Source) Name() string {
	return "validin"
}

func (s *Source) IsDefault() bool {
	return true
}

func (s *Source) HasRecursiveSupport() bool {
	return true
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
