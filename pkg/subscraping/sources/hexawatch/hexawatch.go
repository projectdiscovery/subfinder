// Package hexawatch logic
package hexawatch

//nolint:depguard // no depguard config exists, so every non-standard import is flagged.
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

const searchURL = "https://api.hexawatch.eu/api/search"

type searchResponse struct {
	Hits []struct {
		SAN string `json:"san"`
	} `json:"hits"`
	NextCursor string `json:"next_cursor"` //nolint:tagliatelle // next_cursor is the API's field name.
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

		s.search(ctx, domain, session, apiKeys, &stats, results)
	}()

	return results
}

// searchRequestURL asks for the domain and all its subdomains; client
// identifies subfinder to the API, as its documentation asks of tools.
func searchRequestURL(domain, cursor string) string {
	query := url.Values{"q": {"*." + domain}, "client": {"subfinder"}}
	if cursor != "" {
		query.Set("cursor", cursor)
	}

	return searchURL + "?" + query.Encode()
}

func authHeader(key string) map[string]string {
	if key == "" {
		return nil
	}

	return map[string]string{"Authorization": "Bearer " + key}
}

func isRateLimited(err error) bool {
	statusErr, ok := errors.AsType[*subscraping.StatusCodeError](err)

	return ok && statusErr.StatusCode == http.StatusTooManyRequests
}

// Name returns the name of the source.
func (s *Source) Name() string {
	return "hexawatch"
}

// IsDefault reports that the source runs by default.
func (s *Source) IsDefault() bool {
	return true
}

// HasRecursiveSupport reports that the source accepts subdomains, not just
// root domains.
func (s *Source) HasRecursiveSupport() bool {
	return true
}

// KeyRequirement reports that an API key is optional.
func (s *Source) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.OptionalKey
}

// NeedsKey reports whether the source cannot run without an API key.
func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == subscraping.RequiredKey
}

// AddApiKeys sets the API keys the source sends, in rotation.
//
//nolint:revive // the name is fixed by the subscraping.Source interface.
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

// search follows the result pages of one domain until the API has no more,
// the context ends, or the result limit is reached.
func (s *Source) search(
	ctx context.Context, domain string, session *subscraping.Session, apiKeys []string,
	stats *subscraping.Statistics, results chan<- subscraping.Result,
) {
	// The key is optional: without one the API serves the first page
	// (1,000 names) under a per-IP quota. An empty ring sends the request
	// with no Authorization header.
	keys := subscraping.NewKeyRing(apiKeys)

	cursor := ""
	sent := map[string]struct{}{cursor: {}}

	for ctx.Err() == nil {
		response, err := fetchPage(ctx, session, keys, stats, searchRequestURL(domain, cursor))
		if err != nil {
			results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Value: "", Error: err}

			stats.Errors++

			return
		}

		if !s.emit(ctx, session, response, stats, results) {
			return
		}

		// The API leaves next_cursor empty on the last page and for plans
		// that cannot paginate, so keyless runs stop here. An empty page or
		// a cursor that was already sent (the API handed it back, or cycles
		// through several) would otherwise repeat requests until the context
		// ends. A page whose names all fall outside the domain still
		// continues: the next page can hold matches.
		if _, repeated := sent[response.NextCursor]; repeated || len(response.Hits) == 0 {
			return
		}

		cursor = response.NextCursor
		sent[cursor] = struct{}{}
	}
}

// emit sends the subdomains of one page. It reports false when the context
// ended or the per-source result limit (0 = no limit) was reached, so a single
// domain can't drain an API quota by paginating to the end.
func (s *Source) emit(
	ctx context.Context, session *subscraping.Session, response searchResponse,
	stats *subscraping.Statistics, results chan<- subscraping.Result,
) bool {
	for _, hit := range response.Hits {
		for _, subdomain := range session.Extractor.Extract(hit.SAN) {
			result := subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: subdomain, Error: nil}

			select {
			case <-ctx.Done():
				return false
			case results <- result:
				stats.Results++
			}

			if session.MaxResults > 0 && stats.Results >= session.MaxResults {
				return false
			}
		}
	}

	return true
}

// fetchPage requests one page of results and decodes it.
func fetchPage(
	ctx context.Context, session *subscraping.Session, keys *subscraping.KeyRing[string],
	stats *subscraping.Statistics, reqURL string,
) (searchResponse, error) {
	var response searchResponse

	//nolint:bodyclose // session.DiscardHTTPResponse below drains and closes the body.
	resp, err := keys.Do(session, func(key string) (*http.Response, error) {
		stats.Requests++

		return session.Get(ctx, reqURL, "", authHeader(key))
	})
	defer session.DiscardHTTPResponse(resp)

	if err != nil {
		if keys.Empty() && isRateLimited(err) {
			err = fmt.Errorf("hexawatch anonymous rate limit reached, add an API key for more requests: %w", err)
		}

		return response, err
	}

	err = jsoniter.NewDecoder(resp.Body).Decode(&response)
	if err != nil {
		return response, fmt.Errorf("decode hexawatch response: %w", err)
	}

	return response, nil
}
