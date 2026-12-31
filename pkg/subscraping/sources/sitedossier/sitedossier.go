// Package sitedossier logic
package sitedossier

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// SleepRandIntn is the integer value to get the pseudo-random number
// to sleep before find the next match
const SleepRandIntn = 5

const sitedossierOrigin = "http://www.sitedossier.com"

var reNext = regexp.MustCompile(`<a href="(/[A-Za-z0-9/._-]+)"><b>`)

func nextPageURL(rawPath string) (string, bool) {
	if !strings.HasPrefix(rawPath, "/") || strings.HasPrefix(rawPath, "//") {
		return "", false
	}
	u, err := url.Parse(sitedossierOrigin + rawPath)
	if err != nil || u.Scheme != "http" || u.Host != "www.sitedossier.com" || u.User != nil {
		return "", false
	}
	return u.String(), true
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

		s.enumerate(ctx, session, fmt.Sprintf("%s/parentdomain/%s", sitedossierOrigin, url.PathEscape(domain)), results, &stats, map[string]struct{}{})
	}()

	return results
}

func (s *Source) enumerate(ctx context.Context, session *subscraping.Session, startURL string, results chan subscraping.Result, stats *subscraping.Statistics, visited map[string]struct{}) {
	baseURL := startURL
	for baseURL != "" {
		// A page that links back to one already read would loop until the context ends.
		if _, ok := visited[baseURL]; ok {
			return
		}
		visited[baseURL] = struct{}{}

		select {
		case <-ctx.Done():
			return
		default:
		}

		stats.Requests++
		resp, err := session.SimpleGet(ctx, baseURL)
		isnotfound := resp != nil && resp.StatusCode == http.StatusNotFound
		if err != nil && !isnotfound {
			results <- subscraping.Result{Source: "sitedossier", Type: subscraping.Error, Error: err}
			stats.Errors++
			session.DiscardHTTPResponse(resp)
			return
		}
		if resp == nil || resp.Body == nil {
			return
		}

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			results <- subscraping.Result{Source: "sitedossier", Type: subscraping.Error, Error: err}
			stats.Errors++
			session.DiscardHTTPResponse(resp)
			return
		}
		session.DiscardHTTPResponse(resp)

		src := string(body)
		for _, subdomain := range session.Extractor.Extract(src) {
			select {
			case <-ctx.Done():
				return
			case results <- subscraping.Result{Source: "sitedossier", Type: subscraping.Subdomain, Value: subdomain}:
				stats.Results++
			}
			// Honor an optional per-source result limit (0 = no limit).
			if session.MaxResults > 0 && stats.Results >= session.MaxResults {
				return
			}
		}

		match := reNext.FindStringSubmatch(src)
		if len(match) <= 1 {
			return
		}
		next, ok := nextPageURL(match[1])
		if !ok {
			return
		}
		baseURL = next
	}
}

// Name returns the name of the source
func (s *Source) Name() string {
	return "sitedossier"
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

func (s *Source) AddApiKeys(_ []string) {}

func (s *Source) Statistics() subscraping.Statistics {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}
