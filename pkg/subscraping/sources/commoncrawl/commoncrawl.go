// Package commoncrawl logic
package commoncrawl

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	jsoniter "github.com/json-iterator/go"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping/internal/archive"
)

const (
	indexURL     = "https://index.commoncrawl.org/collinfo.json"
	maxYearsBack = 5
)

var year = time.Now().Year()

type indexResponse struct {
	ID     string `json:"id"`
	APIURL string `json:"cdx-api"`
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

		stats.Requests++
		resp, err := session.SimpleGet(ctx, indexURL)
		if err != nil {
			results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
			stats.Errors++
			session.DiscardHTTPResponse(resp)
			return
		}

		var indexes []indexResponse
		err = jsoniter.NewDecoder(resp.Body).Decode(&indexes)
		if err != nil {
			results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
			stats.Errors++
			session.DiscardHTTPResponse(resp)
			return
		}
		session.DiscardHTTPResponse(resp)

		for _, apiURL := range searchIndexes(indexes) {
			further := s.getSubdomains(ctx, apiURL, domain, session, results, &stats)
			if !further {
				break
			}
		}
	}()

	return results
}

// searchIndexes returns the API URL of the newest index of each of the last
// maxYearsBack years, newest first. The indexes are sorted, newest first.
func searchIndexes(indexes []indexResponse) []string {
	newest := func(year int) (string, bool) {
		for _, index := range indexes {
			if strings.Contains(index.ID, strconv.Itoa(year)) {
				return index.APIURL, true
			}
		}
		return "", false
	}

	// the first crawl of a year is published weeks after the year has started, and
	// until then the year before is the last one to search
	endYear := year
	if _, ok := newest(endYear); !ok {
		endYear--
	}
	apiURLs := make([]string, 0, maxYearsBack)
	for i := range maxYearsBack {
		if apiURL, ok := newest(endYear - i); ok {
			apiURLs = append(apiURLs, apiURL)
		}
	}
	return apiURLs
}

// Name returns the name of the source
func (s *Source) Name() string {
	return "commoncrawl"
}

func (s *Source) IsDefault() bool {
	return false
}

func (s *Source) HasRecursiveSupport() bool {
	return false
}

func (s *Source) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.NoKey
}

func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == subscraping.RequiredKey
}

func (s *Source) AddApiKeys(_ []string) {
	// no key needed
}

// Statistics returns a snapshot of the most recently completed run.
func (s *Source) Statistics() subscraping.Statistics {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// getSubdomains searches one index. It reports whether to go on with the next one.
func (s *Source) getSubdomains(ctx context.Context, searchURL, domain string, session *subscraping.Session, results chan subscraping.Result, stats *subscraping.Statistics) bool {
	// Honor an optional per-source result limit (0 = no limit) so a single
	// domain can't trigger scanning every index to the end.
	maxResults := session.MaxResults
	for {
		select {
		case <-ctx.Done():
			return false
		default:
			var headers = map[string]string{"Host": "index.commoncrawl.org"}
			stats.Requests++
			resp, err := session.Get(ctx, fmt.Sprintf("%s?url=*.%s", searchURL, domain), "", headers)
			if err != nil {
				// an index without captures of the domain answers with a 404
				if resp == nil || resp.StatusCode != http.StatusNotFound {
					results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
					stats.Errors++
				}
				session.DiscardHTTPResponse(resp)
				// the other indexes can still have results, but they share the rate limit
				return ctx.Err() == nil && (resp == nil || resp.StatusCode != http.StatusTooManyRequests)
			}

			scanner := bufio.NewScanner(resp.Body)
			// Archived URLs can be longer than the 64KB default.
			scanner.Buffer(nil, 10*1024*1024+1)
			for scanner.Scan() {
				select {
				case <-ctx.Done():
					session.DiscardHTTPResponse(resp)
					return false
				default:
				}
				line := scanner.Text()
				if line == "" {
					continue
				}
				line = archive.DecodeLine(line)
				for _, subdomain := range session.Extractor.Extract(line) {
					if subdomain != "" {
						subdomain = strings.ToLower(subdomain)

						select {
						case <-ctx.Done():
							session.DiscardHTTPResponse(resp)
							return false
						case results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: subdomain}:
							stats.Results++
						}
						if maxResults > 0 && stats.Results >= maxResults {
							session.DiscardHTTPResponse(resp)
							return false
						}
					}
				}
			}
			if err := scanner.Err(); err != nil {
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				stats.Errors++
			}
			session.DiscardHTTPResponse(resp)
			return true
		}
	}
}
