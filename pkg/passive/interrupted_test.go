package passive

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// timedSource reports one subdomain, then keeps running until its delay is over
// or the context is done.
type timedSource struct {
	blockingSource
	name  string
	delay time.Duration
}

func (s *timedSource) Name() string { return s.name }

func (s *timedSource) Run(ctx context.Context, domain string, _ *subscraping.Session) <-chan subscraping.Result {
	results := make(chan subscraping.Result)
	go func() {
		defer close(results)
		results <- subscraping.Result{Source: s.name, Type: subscraping.Subdomain, Value: s.name + "." + domain}
		select {
		case <-ctx.Done():
		case <-time.After(s.delay):
		}
	}()
	return results
}

func TestInterruptedCallback(t *testing.T) {
	const maxEnumTime = 10 * time.Minute
	for _, tt := range []struct {
		name        string
		cancelAfter time.Duration
		want        []string
	}{
		{name: "time limit", want: []string{"slow"}},
		{name: "canceled by the caller", cancelAfter: time.Minute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				agent := &Agent{sources: []subscraping.Source{
					&timedSource{name: "fast", delay: time.Second},
					&timedSource{name: "slow", delay: time.Hour},
				}}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tt.cancelAfter > 0 {
					time.AfterFunc(tt.cancelAfter, cancel)
				}

				var mu sync.Mutex
				var interrupted []string
				results := agent.EnumerateSubdomainsWithCtx(ctx, "example.com", "", 0, 5, maxEnumTime,
					WithInterruptedCallback(func(source string) {
						mu.Lock()
						defer mu.Unlock()
						interrupted = append(interrupted, source)
					}))
				found := 0
				for result := range results {
					if result.Type == subscraping.Subdomain {
						found++
					}
				}

				require.Equal(t, 2, found)
				require.Equal(t, tt.want, interrupted)
			})
		})
	}
}
