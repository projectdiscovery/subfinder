// Package certspotter logic
package certspotter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	jsoniter "github.com/json-iterator/go"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type certspotterObject struct {
	ID       string   `json:"id"`
	DNSNames []string `json:"dns_names"`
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

		// The key is optional: without one the API answers a small anonymous
		// quota per IP; an empty ring sends the request with no Authorization.
		keys := subscraping.NewKeyRing(apiKeys)

		// Honor an optional per-source result limit (0 = no limit) so a single
		// domain can't drain an API quota by paginating to the end.
		maxResults := session.MaxResults

		baseURL := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain)
		after := ""
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			reqURL := baseURL
			if after != "" {
				reqURL += "&after=" + url.QueryEscape(after)
			}

			resp, err := keys.Do(session, func(key string) (*http.Response, error) {
				stats.Requests++
				return session.Get(ctx, reqURL, "", authHeader(key))
			})
			if err != nil {
				if keys.Empty() && isRateLimited(err) {
					err = fmt.Errorf("certspotter anonymous rate limit reached, add an API key for more requests: %w", err)
				}
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				stats.Errors++
				session.DiscardHTTPResponse(resp)
				return
			}

			var response []certspotterObject
			err = jsoniter.NewDecoder(resp.Body).Decode(&response)
			session.DiscardHTTPResponse(resp)
			if err != nil {
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				stats.Errors++
				return
			}

			if len(response) == 0 {
				return
			}

			// Certificates can carry SANs of other domains, so keep only names
			// under the queried domain.
			for _, cert := range response {
				for _, name := range cert.DNSNames {
					for _, subdomain := range session.Extractor.Extract(name) {
						select {
						case <-ctx.Done():
							return
						case results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: subdomain}:
							stats.Results++
						}
						if maxResults > 0 && stats.Results >= maxResults {
							return
						}
					}
				}
			}

			after = response[len(response)-1].ID
		}
	}()

	return results
}

func authHeader(key string) map[string]string {
	if key == "" {
		return nil
	}
	return map[string]string{"Authorization": "Bearer " + key}
}

func isRateLimited(err error) bool {
	var statusErr *subscraping.StatusCodeError
	return errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusTooManyRequests
}

// Name returns the name of the source
func (s *Source) Name() string {
	return "certspotter"
}

func (s *Source) IsDefault() bool {
	return true
}

func (s *Source) HasRecursiveSupport() bool {
	return true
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
