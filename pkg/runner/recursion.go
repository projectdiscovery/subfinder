package runner

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"

	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// minZoneHosts keeps zones with only a handful of known hosts out of the
// re-query: on measured targets they rarely returned new names.
const minZoneHosts = 10

// enumerate runs the passive sources on domain, then on up to
// -recursive-zones of its busiest sub-zones. Recursive sources cap what an
// apex query returns, so a sub-zone query surfaces names the apex run missed.
// Every run shares the -max-time budget, and statistics are summed because a
// source keeps only those of its latest run.
func (r *Runner) enumerate(ctx context.Context, domain string) (<-chan subscraping.Result, map[string]subscraping.Statistics) {
	results := make(chan subscraping.Result)
	stats := make(map[string]subscraping.Statistics)
	domain = normalizeSubdomain(domain)
	maxEnumTime := time.Duration(r.options.MaxEnumerationTime) * time.Minute

	go func() {
		defer close(results)
		interrupted := &interruptedSources{}
		defer func(ctx context.Context) {
			// A caller that stopped the run itself knows the results are partial.
			if ctx.Err() == nil {
				interrupted.report(domain, maxEnumTime)
			}
		}(ctx)
		ctx, cancel := context.WithTimeout(ctx, maxEnumTime)
		defer cancel()

		limiter := r.sharedRateLimiter
		if limiter == nil && r.options.RecursiveZones > 0 {
			// A direct call has no batch limiter. One limiter for every pass
			// keeps per-period limits such as hackertarget=2/m from resetting.
			own, err := r.passiveAgent.NewRateLimiter(ctx, r.options.RateLimit, r.rateLimit)
			if err != nil {
				results <- subscraping.Result{Type: subscraping.Error, Error: err}
			} else {
				defer func() { _ = own.Close() }()
				limiter = own
			}
		}

		hosts := make(map[string]struct{})
		r.forward(ctx, r.passiveAgent, domain, maxEnumTime, limiter, results, interrupted, func(host string) {
			if strings.HasSuffix(host, "."+domain) {
				hosts[host] = struct{}{}
			}
		})
		addStatistics(stats, r.passiveAgent.GetStatistics())

		if r.options.RecursiveZones == 0 {
			return
		}
		agent := r.passiveAgent.RecursiveOnly()
		for _, zone := range busiestZones(domain, hosts, r.options.RecursiveZones) {
			if ctx.Err() != nil {
				return
			}
			gologger.Info().Msgf("Enumerating subdomains for sub-zone %s\n", zone)
			r.forward(ctx, agent, zone, maxEnumTime, limiter, results, interrupted, nil)
			addStatistics(stats, agent.GetStatistics())
		}
	}()
	return results, stats
}

func (r *Runner) forward(ctx context.Context, agent *passive.Agent, domain string, maxEnumTime time.Duration, limiter subscraping.RequestLimiter, results chan<- subscraping.Result, interrupted *interruptedSources, onHost func(string)) {
	for result := range agent.EnumerateSubdomainsWithCtx(ctx, domain, r.options.Proxy, r.options.RateLimit, r.options.Timeout, maxEnumTime, passive.WithCustomRateLimit(r.rateLimit), passive.WithMaxResults(r.options.MaxResults), passive.WithMaxResponseBodySize(int64(r.options.MaxResponseBodySize)), passive.WithRateLimiter(limiter), passive.WithInterruptedCallback(interrupted.add)) {
		if onHost != nil && result.Type == subscraping.Subdomain {
			onHost(sourceSubdomain(result.Value))
		}
		results <- result
	}
}

// interruptedSources collects the sources that -max-time stopped before they
// finished.
type interruptedSources struct {
	mu    sync.Mutex
	names map[string]struct{}
}

func (i *interruptedSources) add(source string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.names == nil {
		i.names = make(map[string]struct{})
	}
	i.names[source] = struct{}{}
}

// report names the collected sources, so that a list cut short by the time limit
// is not taken for a complete one. It logs at the level of the "Found" line,
// because warnings are only shown with -v.
func (i *interruptedSources) report(domain string, maxEnumTime time.Duration) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.names) == 0 {
		return
	}
	names := strings.Join(slices.Sorted(maps.Keys(i.names)), ", ")
	gologger.Info().Msgf("Results for %s may be incomplete, -max-time (%s) was reached before these sources finished: %s\n", domain, maxEnumTime, names)
}

// busiestZones returns up to limit sub-zones of domain with the most hosts
// under them. A zone inside an already chosen one is skipped, since querying
// the parent returns its whole subtree.
func busiestZones(domain string, hosts map[string]struct{}, limit int) []string {
	counts := make(map[string]int)
	for host := range hosts {
		// The output drops invalid names, so they must not take a zone slot.
		if !isValidSubdomain(host) {
			continue
		}
		labels := strings.Split(strings.TrimSuffix(host, "."+domain), ".")
		for i := 1; i < len(labels); i++ {
			// Underscore labels such as _domainkey hold DNS records, not hosts.
			if slices.ContainsFunc(labels[i:], func(label string) bool { return strings.HasPrefix(label, "_") }) {
				continue
			}
			counts[strings.Join(labels[i:], ".")+"."+domain]++
		}
	}

	zones := slices.SortedFunc(maps.Keys(counts), func(a, b string) int {
		return cmp.Or(cmp.Compare(counts[b], counts[a]), cmp.Compare(len(a), len(b)), strings.Compare(a, b))
	})

	var chosen []string
	for _, zone := range zones {
		if len(chosen) == limit || counts[zone] < minZoneHosts {
			break
		}
		if !slices.ContainsFunc(chosen, func(parent string) bool { return strings.HasSuffix(zone, "."+parent) }) {
			chosen = append(chosen, zone)
		}
	}
	return chosen
}

func addStatistics(total, run map[string]subscraping.Statistics) {
	for source, stat := range run {
		sum, seen := total[source]
		sum.TimeTaken += stat.TimeTaken
		sum.Requests += stat.Requests
		sum.Errors += stat.Errors
		sum.Results += stat.Results
		sum.Skipped = stat.Skipped && (!seen || sum.Skipped)
		total[source] = sum
	}
}
