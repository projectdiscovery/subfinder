package gitlab

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/tomnomnom/linkheader"
)

// Source is the passive scraping agent
type Source struct {
	mu      sync.Mutex
	stats   subscraping.Statistics
	apiKeys []string
}

// runState holds counters shared only by workers of one run.
type runState struct {
	errors   atomic.Int32
	results  atomic.Int32
	requests atomic.Int32
}

type item struct {
	Data      string `json:"data"`
	ProjectId int    `json:"project_id"`
	Path      string `json:"path"`
	Ref       string `json:"ref"`
}

// Run function returns all subdomains found with the service
func (s *Source) Run(ctx context.Context, domain string, session *subscraping.Session) <-chan subscraping.Result {
	results := make(chan subscraping.Result)
	s.mu.Lock()
	apiKeys := s.apiKeys
	s.mu.Unlock()

	go func() {
		var stats subscraping.Statistics
		var run runState
		defer func(startTime time.Time) {
			stats.TimeTaken = time.Since(startTime)
			stats.Errors = int(run.errors.Load())
			stats.Results = int(run.results.Load())
			stats.Requests = int(run.requests.Load())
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

		searchURL := fmt.Sprintf("https://gitlab.com/api/v4/search?scope=blobs&search=%s&per_page=100", url.QueryEscape(domain))
		s.enumerate(ctx, domain, searchURL, keys, session, results, &run)

	}()

	return results
}

// limitReached reports whether the per-source result limit (-max-results, 0 =
// no limit) has been met, so no further page or file needs to be fetched.
func limitReached(session *subscraping.Session, run *runState) bool {
	return session.MaxResults > 0 && int(run.results.Load()) >= session.MaxResults
}

func (s *Source) enumerate(ctx context.Context, domain, searchURL string, keys *subscraping.KeyRing[string], session *subscraping.Session, results chan subscraping.Result, run *runState) {
	select {
	case <-ctx.Done():
		return
	default:
	}
	if limitReached(session, run) {
		return
	}

	resp, err := keys.Do(session, func(key string) (*http.Response, error) {
		run.requests.Add(1)
		return session.Get(ctx, searchURL, "", map[string]string{"PRIVATE-TOKEN": key})
	})
	if err != nil {
		results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
		run.errors.Add(1)
		session.DiscardHTTPResponse(resp)
		return
	}

	defer session.DiscardHTTPResponse(resp)

	var items []item
	err = jsoniter.NewDecoder(resp.Body).Decode(&items)
	if err != nil {
		results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
		run.errors.Add(1)
		return
	}

	var wg sync.WaitGroup
	wg.Add(len(items))
	// Workers send on results, which Run closes when this returns, so every
	// return path must wait for them.
	defer wg.Wait()

	for _, it := range items {
		go func(item item) {
			defer wg.Done()
			if limitReached(session, run) {
				return
			}
			// GitLab's repository/files/:file_path/raw endpoint requires %2F for
			// path separators and %20 for spaces (not '+' from QueryEscape).
			encodedPath := strings.ReplaceAll(url.QueryEscape(item.Path), "+", "%20")
			fileUrl := fmt.Sprintf("https://gitlab.com/api/v4/projects/%d/repository/files/%s/raw?ref=%s", item.ProjectId, encodedPath, url.QueryEscape(item.Ref))
			resp, err := keys.Do(session, func(key string) (*http.Response, error) {
				run.requests.Add(1)
				return session.Get(ctx, fileUrl, "", map[string]string{"PRIVATE-TOKEN": key})
			})
			defer session.DiscardHTTPResponse(resp)
			var seen map[string]struct{}
			if err != nil {
				if resp == nil || resp.StatusCode != http.StatusNotFound {
					results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
					run.errors.Add(1)
				}
			} else if resp != nil && resp.StatusCode == http.StatusOK {
				if item.Data != "" {
					seen = make(map[string]struct{})
				}
				scanner := bufio.NewScanner(resp.Body)
				// Minified files can hold lines over the 64KB default.
				scanner.Buffer(nil, 10*1024*1024+1)
				for scanner.Scan() {
					line := scanner.Text()
					if line == "" {
						continue
					}
					for _, subdomain := range extractSubdomains(session.Extractor, domain, line) {
						if seen != nil {
							seen[strings.ToLower(subdomain)] = struct{}{}
						}
						results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: subdomain}
						run.results.Add(1)
					}
				}
				if err := scanner.Err(); err != nil {
					results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
					run.errors.Add(1)
				}
			}

			if item.Data != "" && ctx.Err() == nil {
				for _, subdomain := range extractSubdomains(session.Extractor, domain, item.Data) {
					if _, dup := seen[strings.ToLower(subdomain)]; dup {
						continue
					}
					results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: subdomain}
					run.results.Add(1)
				}
			}
		}(it)
	}

	linksHeader := linkheader.Parse(resp.Header.Get("Link"))
	for _, link := range linksHeader {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if link.Rel == "next" {
			if session.MaxResults > 0 {
				// The file fetches for this page may still be running; wait so
				// the count includes what they found.
				wg.Wait()
				if limitReached(session, run) {
					return
				}
			}
			s.enumerate(ctx, domain, link.URL, keys, session, results, run)
		}
	}
}

// markdownAsterisks replaces the asterisks of Markdown emphasis with spaces and
// keeps only the "*." of a wildcard.
var markdownAsterisks = strings.NewReplacer("**", " ", "*.", "*.", "*", " ")

// fileExtension matches a file extension that ends a file named after a host,
// as in api.example.com.crt or shop.example.com.conf. The extractor would take
// the extension for another label and drop the host, so a space is put before it.
var fileExtension = regexp.MustCompile(`(?i)\.(conf|crt|cer|csr|der|key|pem|pfx|p12|json|ya?ml|txt|log|cfg|ini|bak|xml|html?)($|[^a-zA-Z0-9_.-]|\.($|[^a-zA-Z0-9]))`)

// extractSubdomains returns the hosts found in content. The extractor accepts
// asterisks and leading dots, so bold markers are removed first, or they would
// join the hosts around them. The dots of a cookie domain do not belong to the
// host. The "*." of a wildcard is kept, but a pattern with a wildcard after
// another label is not a host, and neither is the domain itself after an ellipsis.
func extractSubdomains(extractor subscraping.SubdomainExtractor, domain, content string) []string {
	var subdomains []string
	if strings.Contains(content, "*") {
		content = markdownAsterisks.Replace(content)
	}
	if fileExtension.MatchString(content) {
		content = fileExtension.ReplaceAllString(content, " .$1$2")
	}
	for _, match := range extractor.Extract(content) {
		end := strings.LastIndex(match, "*") + 1
		prefix, host := match[:end], strings.TrimLeft(match[end:], ".")
		if prefix != "" {
			if strings.Trim(prefix, "*.") != "" {
				continue
			}
			host = "*." + host
		} else if strings.EqualFold(host, domain) {
			continue
		}
		subdomains = append(subdomains, host)
	}
	return subdomains
}

// Name returns the name of the source
func (s *Source) Name() string {
	return "gitlab"
}

func (s *Source) IsDefault() bool {
	return false
}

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
