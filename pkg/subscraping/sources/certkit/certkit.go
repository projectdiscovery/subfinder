// Package certkit logic
package certkit

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"time"

	jsoniter "github.com/json-iterator/go"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

const (
	// searchURL is the certificate transparency search behind certkit.io's CT search page.
	searchURL = "https://ct.certkit.io/search"
	// pageSize is the number of certificates requested per page.
	pageSize = 1000
	// maxPages bounds a single run (20k certificates) so one domain can't page forever.
	maxPages = 20
)

type requestBody struct {
	Domain string `json:"domain"`
	Limit  int    `json:"limit"`
	Offset int    `json:"offset"`
	Sort   string `json:"sort"`
}

type response struct {
	TotalCount int `json:"totalCount"`
	Results    []struct {
		DNSNames []string `json:"dnsNames"`
	} `json:"results"`
}

// Source is the passive scraping agent
type Source struct {
	mu    sync.Mutex
	stats subscraping.Statistics
}

// Run function returns all subdomains found with the service
func (s *Source) Run(ctx context.Context, domain string, session *subscraping.Session) <-chan subscraping.Result {
	results := make(chan subscraping.Result)

	go func() {
		var stats subscraping.Statistics
		defer func(startTime time.Time) {
			stats.TimeTaken = time.Since(startTime)
			s.mu.Lock()
			s.stats = stats
			s.mu.Unlock()
			close(results)
		}(time.Now())

		// Honor an optional per-source result limit (0 = no limit).
		maxResults := session.MaxResults
		headers := map[string]string{"Content-Type": "application/json", "User-Agent": "subfinder"}

		offset := 0
		for page := 0; page < maxPages; page++ {
			select {
			case <-ctx.Done():
				return
			default:
			}

			body, err := json.Marshal(requestBody{Domain: domain, Limit: pageSize, Offset: offset, Sort: "not_before_desc"})
			if err != nil {
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				stats.Errors++
				return
			}

			stats.Requests++
			resp, err := session.Post(ctx, searchURL, "", headers, bytes.NewReader(body))
			if err != nil {
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				stats.Errors++
				session.DiscardHTTPResponse(resp)
				return
			}

			var data response
			err = jsoniter.NewDecoder(resp.Body).Decode(&data)
			session.DiscardHTTPResponse(resp)
			if err != nil {
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				stats.Errors++
				return
			}

			// certkit matches the domain loosely (a query for shop.example.com also
			// returns digitalassets-shop.example.com), so every name goes through
			// the extractor, which keeps only names under the queried domain.
			for _, cert := range data.Results {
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

			offset += len(data.Results)
			if len(data.Results) < pageSize || offset >= data.TotalCount {
				return
			}
		}
	}()

	return results
}

// Name returns the name of the source
func (s *Source) Name() string {
	return "certkit"
}

func (s *Source) IsDefault() bool {
	return true
}

func (s *Source) HasRecursiveSupport() bool {
	return true
}

func (s *Source) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.NoKey
}

func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == subscraping.RequiredKey
}

func (s *Source) AddApiKeys(_ []string) {
	// No API keys needed for certkit
}

// Statistics returns a snapshot of the most recently completed run.
func (s *Source) Statistics() subscraping.Statistics {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}
