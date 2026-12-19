package passive

import (
	"context"
	"sync"
	"testing"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type statsStubSource struct {
	name  string
	stats subscraping.Statistics
}

func (s *statsStubSource) Run(_ context.Context, _ string, _ *subscraping.Session) <-chan subscraping.Result {
	ch := make(chan subscraping.Result)
	close(ch)
	return ch
}

func (s *statsStubSource) Name() string                       { return s.name }
func (s *statsStubSource) IsDefault() bool                    { return true }
func (s *statsStubSource) HasRecursiveSupport() bool          { return false }
func (s *statsStubSource) NeedsKey() bool                     { return false }
func (s *statsStubSource) AddApiKeys(_ []string)              {}
func (s *statsStubSource) Statistics() subscraping.Statistics { return s.stats }
func (s *statsStubSource) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.NoKey
}

func TestAgentGetStatisticsConcurrent(t *testing.T) {
	agent := &Agent{
		sources: []subscraping.Source{
			&statsStubSource{name: "alpha", stats: subscraping.Statistics{Results: 1}},
			&statsStubSource{name: "beta", stats: subscraping.Statistics{Results: 2}},
			&statsStubSource{name: "gamma", stats: subscraping.Statistics{Results: 3}},
		},
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				stats := agent.GetStatistics()
				if len(stats) != 3 || stats["alpha"].Results != 1 || stats["beta"].Results != 2 || stats["gamma"].Results != 3 {
					t.Errorf("unexpected stats: %+v", stats)
					return
				}
			}
		}()
	}
	wg.Wait()

	if agent.sources[0].Name() != "alpha" || agent.sources[1].Name() != "beta" || agent.sources[2].Name() != "gamma" {
		t.Fatalf("GetStatistics mutated source order: %s, %s, %s", agent.sources[0].Name(), agent.sources[1].Name(), agent.sources[2].Name())
	}
}
