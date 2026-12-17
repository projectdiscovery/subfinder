// Package vantaprism logic
package vantaprism

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

const searchURL = "https://api.vantaprism.io/v1/osint/domain?value="

type response struct {
	Data struct {
		Subdomains []string `json:"subdomains"`
	} `json:"data"`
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

		resp, err := s.fetch(ctx, domain, session, apiKeys, &stats)
		if err != nil {
			s.trySendError(ctx, results, err, &stats)
			session.DiscardHTTPResponse(resp)
			return
		}
		defer session.DiscardHTTPResponse(resp)

		var data response
		if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
			s.trySendError(ctx, results, err, &stats)
			return
		}

		maxResults := session.MaxResults
		for _, subdomain := range data.Data.Subdomains {
			if subdomain == "" {
				continue
			}
			if !s.trySendResult(ctx, results, subdomain, &stats) {
				return
			}
			if maxResults > 0 && stats.Results >= maxResults {
				return
			}
		}
	}()

	return results
}

func (s *Source) fetch(ctx context.Context, domain string, session *subscraping.Session, apiKeys []string, stats *subscraping.Statistics) (*http.Response, error) {
	keys := subscraping.NewKeyRing(apiKeys)
	return keys.Do(session, func(key string) (*http.Response, error) {
		headers := map[string]string{"Accept": "application/json"}
		if key != "" {
			headers["api-key"] = key
		}
		stats.Requests++
		return session.Get(ctx, searchURL+url.QueryEscape(domain), "", headers)
	})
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
	return "vantaprism"
}

func (s *Source) IsDefault() bool {
	return false
}

func (s *Source) HasRecursiveSupport() bool {
	return false
}

func (s *Source) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.OptionalKey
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
