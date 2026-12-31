// Package securitytrails logic
package securitytrails

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/weppos/publicsuffix-go/publicsuffix"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type response struct {
	Meta struct {
		ScrollID     string `json:"scroll_id"`
		LimitReached bool   `json:"limit_reached"`
	} `json:"meta"`
	SubdomainCount int `json:"subdomain_count"`
	Records        []struct {
		Hostname string `json:"hostname"`
	} `json:"records"`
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

		// Honor an optional per-source result limit (0 = no limit) so a single
		// domain can't drain an API quota by paginating to the end.
		maxResults := session.MaxResults

		var scrollId string
		// forbidden is set when any key in one request returned 403, even if a
		// later key's response is the one returned.
		var forbidden bool
		send := func(request func(headers map[string]string) (*http.Response, error)) (*http.Response, error) {
			return keys.Do(session, func(key string) (*http.Response, error) {
				stats.Requests++
				resp, err := request(map[string]string{"Content-Type": "application/json", "APIKEY": key})
				if resp != nil && resp.StatusCode == http.StatusForbidden {
					forbidden = true
				}
				return resp, err
			})
		}

		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			var resp *http.Response
			var err error
			forbidden = false

			if scrollId == "" {
				escapedDomain := strings.ReplaceAll(strings.ReplaceAll(domain, `\`, `\\`), `'`, `\'`)
				requestBody, marshalErr := jsoniter.Marshal(struct {
					Query string `json:"query"`
				}{Query: "apex_domain='" + escapedDomain + "'"})
				if marshalErr != nil {
					results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: marshalErr}
					stats.Errors++
					return
				}
				resp, err = send(func(headers map[string]string) (*http.Response, error) {
					return session.Post(ctx, "https://api.securitytrails.com/v1/domains/list?include_ips=false&scroll=true", "",
						headers, bytes.NewReader(requestBody))
				})
			} else {
				resp, err = send(func(headers map[string]string) (*http.Response, error) {
					return session.Get(ctx, fmt.Sprintf("https://api.securitytrails.com/v1/scroll/%s", url.PathEscape(scrollId)), "", headers)
				})
			}

			if err != nil && forbidden {
				// The 403 body is about to be replaced, so drain it first.
				session.DiscardHTTPResponse(resp)
				resp, err = send(func(headers map[string]string) (*http.Response, error) {
					return session.Get(ctx, fmt.Sprintf("https://api.securitytrails.com/v1/domain/%s/subdomains", url.PathEscape(domain)), "", headers)
				})
			}

			if err != nil {
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				stats.Errors++
				session.DiscardHTTPResponse(resp)
				return
			}

			var securityTrailsResponse response
			err = jsoniter.NewDecoder(resp.Body).Decode(&securityTrailsResponse)
			if err != nil {
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				stats.Errors++
				session.DiscardHTTPResponse(resp)
				return
			}

			session.DiscardHTTPResponse(resp)

			for _, record := range securityTrailsResponse.Records {
				select {
				case <-ctx.Done():
					return
				case results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: record.Hostname}:
					stats.Results++
				}
				if maxResults > 0 && stats.Results >= maxResults {
					return
				}
			}

			// The subdomains endpoint ignores a subdomain input and returns
			// labels relative to the apex, so names are built from the apex
			// and kept only when they fall under the queried domain.
			apex, err := publicsuffix.DomainFromListWithOptions(publicsuffix.DefaultList, domain, &publicsuffix.FindOptions{
				IgnorePrivate: true,
				DefaultRule:   publicsuffix.DefaultRule,
			})
			if err != nil {
				apex = domain
			} else {
				// Keep the query's casing when qualifying and filtering labels.
				labels := strings.Split(domain, ".")
				if idx := len(labels) - strings.Count(apex, ".") - 1; idx >= 0 {
					apex = strings.Join(labels[idx:], ".")
				}
			}
			for _, label := range securityTrailsResponse.Subdomains {
				select {
				case <-ctx.Done():
					return
				default:
				}
				subdomain := strings.TrimSuffix(label, ".") + "." + apex
				if !strings.HasSuffix(subdomain, "."+domain) {
					continue
				}
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: subdomain}
				stats.Results++
				if maxResults > 0 && stats.Results >= maxResults {
					return
				}
			}

			// The plan caps the subdomains endpoint and says so. Report the cap
			// rather than presenting a truncated list as complete.
			if securityTrailsResponse.Meta.LimitReached {
				results <- subscraping.Result{
					Source: s.Name(), Type: subscraping.Error,
					Error: fmt.Errorf("results truncated at %d of %d subdomains by the plan limit", len(securityTrailsResponse.Subdomains), securityTrailsResponse.SubdomainCount),
				}
				stats.Errors++
			}

			scrollId = securityTrailsResponse.Meta.ScrollID

			// SecurityTrails usually returns the same scroll_id on every page,
			// so stop on a page without records rather than on a repeated ID.
			if scrollId == "" || len(securityTrailsResponse.Records) == 0 {
				break
			}
		}
	}()

	return results
}

// Name returns the name of the source
func (s *Source) Name() string {
	return "securitytrails"
}

func (s *Source) IsDefault() bool {
	return true
}

// HasRecursiveSupport is false because the API answers a subdomain query
// with the apex's results.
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
