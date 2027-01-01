package passive

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

type EnumerationOptions struct {
	rateLimiter         subscraping.RequestLimiter
	customRateLimiter   *subscraping.CustomRateLimit
	maxResults          int
	maxResponseBodySize int64
	onInterrupted       func(source string)
}

type EnumerateOption func(opts *EnumerationOptions)

// WithRateLimiter borrows a request budget shared across enumerations.
// It overrides per-enumeration limits; sessions do not own its lifetime.
func WithRateLimiter(limiter subscraping.RequestLimiter) EnumerateOption {
	return func(opts *EnumerationOptions) {
		opts.rateLimiter = limiter
	}
}

func WithCustomRateLimit(crl *subscraping.CustomRateLimit) EnumerateOption {
	return func(opts *EnumerationOptions) {
		opts.customRateLimiter = crl
	}
}

// WithMaxResults sets a per-source limit on the number of results emitted.
// A value of 0 (the default) means no limit. Sources that paginate can honor
// this to avoid unnecessary requests (e.g. to stay within API quotas).
func WithMaxResults(maxResults int) EnumerateOption {
	return func(opts *EnumerationOptions) {
		opts.maxResults = maxResults
	}
}

// WithMaxResponseBodySize sets a cap on bytes read from passive-source HTTP
// response bodies. A value of 0 (the default) means no limit.
func WithMaxResponseBodySize(maxResponseBodySize int64) EnumerateOption {
	return func(opts *EnumerationOptions) {
		opts.maxResponseBodySize = maxResponseBodySize
	}
}

// WithInterruptedCallback sets a function that receives the name of each source
// that was still running when maxEnumTime, or an earlier deadline of the
// context, ran out, so its results are partial. It is not called for a canceled
// context. Calls can be concurrent, and all of them return before the results
// channel is closed.
func WithInterruptedCallback(onInterrupted func(source string)) EnumerateOption {
	return func(opts *EnumerationOptions) {
		opts.onInterrupted = onInterrupted
	}
}

// EnumerateSubdomains wraps EnumerateSubdomainsWithCtx with an empty context
func (a *Agent) EnumerateSubdomains(domain string, proxy string, rateLimit int, timeout int, maxEnumTime time.Duration, options ...EnumerateOption) chan subscraping.Result {
	return a.EnumerateSubdomainsWithCtx(context.Background(), domain, proxy, rateLimit, timeout, maxEnumTime, options...)
}

// EnumerateSubdomainsWithCtx enumerates all the subdomains for a given domain
func (a *Agent) EnumerateSubdomainsWithCtx(ctx context.Context, domain string, proxy string, rateLimit int, timeout int, maxEnumTime time.Duration, options ...EnumerateOption) chan subscraping.Result {
	results := make(chan subscraping.Result)

	go func() {
		defer close(results)

		var enumerateOptions EnumerationOptions
		for _, enumerateOption := range options {
			enumerateOption(&enumerateOptions)
		}

		var multiRateLimiter *ratelimit.MultiLimiter
		var err error
		borrowedLegacy := false
		if limiter, ok := enumerateOptions.rateLimiter.(*RateLimiter); ok && limiter.legacy != nil {
			multiRateLimiter = limiter.legacy
			borrowedLegacy = true
		} else if enumerateOptions.rateLimiter == nil {
			multiRateLimiter, err = a.buildMultiRateLimiter(ctx, rateLimit, enumerateOptions.customRateLimiter)
		}
		if err != nil {
			results <- subscraping.Result{
				Type: subscraping.Error, Error: fmt.Errorf("could not init multi rate limiter for %s: %s", domain, err),
			}
			return
		}
		session, err := subscraping.NewSession(domain, proxy, multiRateLimiter, timeout)
		if err != nil {
			if !borrowedLegacy && multiRateLimiter != nil {
				multiRateLimiter.Stop()
			}
			results <- subscraping.Result{
				Type: subscraping.Error, Error: fmt.Errorf("could not init passive session for %s: %s", domain, err),
			}
			return
		}
		session.RequestLimiter = enumerateOptions.rateLimiter
		if borrowedLegacy {
			defer session.Client.CloseIdleConnections()
		} else {
			defer session.Close()
		}
		session.MaxResults = enumerateOptions.maxResults
		session.MaxResponseBodySize = enumerateOptions.maxResponseBodySize

		ctx, cancel := context.WithTimeout(ctx, maxEnumTime)

		wg := &sync.WaitGroup{}
		// Run each source in parallel on the target domain
		for _, runner := range a.sources {
			wg.Add(1)
			go func(source subscraping.Source) {
				defer wg.Done()
				defer func() {
					// The source has closed its channel by now, so one that finished
					// in time sees no error here.
					if enumerateOptions.onInterrupted != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
						enumerateOptions.onInterrupted(source.Name())
					}
				}()
				ctxWithValue := context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())
				sourceResults := source.Run(ctxWithValue, domain, session)
				for resp := range sourceResults {
					select {
					case <-ctx.Done():
						// stop forwarding but keep draining so the source goroutine
						// is never blocked on a send and can exit instead of leaking
						for range sourceResults {
						}
						return
					case results <- resp:
					}
				}
			}(runner)
		}
		wg.Wait()
		cancel()
	}()
	return results
}

func (a *Agent) buildMultiRateLimiter(ctx context.Context, globalRateLimit int, rateLimit *subscraping.CustomRateLimit) (*ratelimit.MultiLimiter, error) {
	var multiRateLimiter *ratelimit.MultiLimiter
	var err error
	if rateLimit == nil {
		rateLimit = &subscraping.CustomRateLimit{
			Custom: mapsutil.SyncLockMap[string, uint]{
				Map: make(map[string]uint),
			},
			CustomDuration: mapsutil.SyncLockMap[string, time.Duration]{
				Map: make(map[string]time.Duration),
			},
		}
	}
	for _, source := range a.sources {
		rl, duration := resolveSourceRateLimit(globalRateLimit, rateLimit, source.Name())

		if rl > 0 {
			multiRateLimiter, err = addRateLimiter(ctx, multiRateLimiter, source.Name(), rl, duration)
		} else {
			multiRateLimiter, err = addRateLimiter(ctx, multiRateLimiter, source.Name(), math.MaxUint32, time.Millisecond)
		}

		if err != nil {
			if multiRateLimiter != nil {
				multiRateLimiter.Stop()
			}
			return nil, err
		}
	}
	return multiRateLimiter, err
}

// resolveSourceRateLimit returns the effective rate limit and duration for a source.
// Priority: per-source custom limit > global -rl limit > unlimited.
// Duration comes from -rls (e.g. hackertarget=2/m → 2 per minute), defaulting to per-second.
func resolveSourceRateLimit(globalRateLimit int, rateLimit *subscraping.CustomRateLimit, sourceName string) (uint, time.Duration) {
	duration := time.Second // default: requests per second

	sourceLower := strings.ToLower(sourceName)
	if sourceRL, ok := rateLimit.Custom.Get(sourceLower); ok {
		rl := sourceRateLimitOrDefault(uint(max(globalRateLimit, 0)), sourceRL)
		// Use per-source duration from -rls if set (e.g. "2/m" → time.Minute)
		if d, ok := rateLimit.CustomDuration.Get(sourceLower); ok && d > 0 {
			duration = d
		}
		return rl, duration
	}

	// No per-source limit: fall back to global -rl
	if globalRateLimit > 0 {
		return uint(globalRateLimit), duration
	}

	return 0, duration
}

func sourceRateLimitOrDefault(defaultRateLimit uint, sourceRateLimit uint) uint {
	if sourceRateLimit > 0 {
		return sourceRateLimit
	}
	return defaultRateLimit
}

func addRateLimiter(ctx context.Context, multiRateLimiter *ratelimit.MultiLimiter, key string, maxCount uint, duration time.Duration) (*ratelimit.MultiLimiter, error) {
	if multiRateLimiter == nil {
		mrl, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
			Key:         key,
			IsUnlimited: maxCount == math.MaxUint32,
			MaxCount:    maxCount,
			Duration:    duration,
		})
		return mrl, err
	}
	err := multiRateLimiter.Add(&ratelimit.Options{
		Key:         key,
		IsUnlimited: maxCount == math.MaxUint32,
		MaxCount:    maxCount,
		Duration:    duration,
	})
	return multiRateLimiter, err
}

func (a *Agent) GetStatistics() map[string]subscraping.Statistics {
	stats := make(map[string]subscraping.Statistics, len(a.sources))
	for _, source := range a.sources {
		stats[source.Name()] = source.Statistics()
	}
	return stats
}
