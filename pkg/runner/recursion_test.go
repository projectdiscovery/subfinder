package runner

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

func TestBusiestZones(t *testing.T) {
	hosts := make(map[string]struct{})
	add := func(zone string, n int) {
		for i := range n {
			hosts[fmt.Sprintf("h%d.%s", i, zone)] = struct{}{}
		}
	}
	add("a.dev.example.com", 30)
	add("dev.example.com", 5)
	add("prod.example.com", 12)
	add("cfe.example.com", 11)
	add("_domainkey.example.com", 40)
	add("selector._domainkey.example.com", 40)
	add("-bad.example.com", 40)
	add("small.example.com", minZoneHosts-1)
	hosts["www.example.com"] = struct{}{}

	require.Equal(t, []string{"dev.example.com", "prod.example.com", "cfe.example.com"}, busiestZones("example.com", hosts, 10))
	require.Equal(t, []string{"dev.example.com", "prod.example.com"}, busiestZones("example.com", hosts, 2))
	require.Empty(t, busiestZones("example.com", map[string]struct{}{"www.example.com": {}}, 10))
}

func TestAddStatistics(t *testing.T) {
	total := make(map[string]subscraping.Statistics)
	addStatistics(total, map[string]subscraping.Statistics{"a": {Requests: 1, Results: 2}, "b": {Skipped: true}})
	addStatistics(total, map[string]subscraping.Statistics{"a": {Requests: 3, Errors: 1}, "b": {Skipped: true}})
	require.Equal(t, subscraping.Statistics{Requests: 4, Results: 2, Errors: 1}, total["a"])
	require.True(t, total["b"].Skipped)

	addStatistics(total, map[string]subscraping.Statistics{"b": {Results: 1}})
	require.False(t, total["b"].Skipped)
}

// zoneSource answers an apex query with hosts under dev, and a dev query with
// one host the apex query did not return. It records every queried domain.
type zoneSource struct {
	name      string
	recursive bool
	mu        sync.Mutex
	queried   []string
	limiters  []subscraping.RequestLimiter
}

func (s *zoneSource) Run(_ context.Context, domain string, session *subscraping.Session) <-chan subscraping.Result {
	s.mu.Lock()
	s.queried = append(s.queried, domain)
	s.limiters = append(s.limiters, session.RequestLimiter)
	s.mu.Unlock()
	results := make(chan subscraping.Result)
	go func() {
		defer close(results)
		if domain == "dev.example.com" {
			results <- subscraping.Result{Type: subscraping.Subdomain, Source: s.name, Value: "deep." + domain}
			return
		}
		for i := range minZoneHosts {
			results <- subscraping.Result{Type: subscraping.Subdomain, Source: s.name, Value: fmt.Sprintf("h%d.dev.%s", i, domain)}
		}
	}()
	return results
}
func (s *zoneSource) Name() string                             { return s.name }
func (*zoneSource) IsDefault() bool                            { return false }
func (s *zoneSource) HasRecursiveSupport() bool                { return s.recursive }
func (*zoneSource) NeedsKey() bool                             { return false }
func (*zoneSource) KeyRequirement() subscraping.KeyRequirement { return subscraping.NoKey }
func (*zoneSource) AddApiKeys([]string)                        {}
func (*zoneSource) Statistics() subscraping.Statistics         { return subscraping.Statistics{Requests: 1} }

func TestEnumerateRecursiveZones(t *testing.T) {
	for _, tt := range []struct {
		name  string
		zones int
		deep  bool
	}{
		{name: "disabled"},
		{name: "enabled", zones: 1, deep: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			recursive := &zoneSource{name: "test-zone-recursive", recursive: true}
			flat := &zoneSource{name: "test-zone-flat"}
			for _, source := range []*zoneSource{recursive, flat} {
				passive.NameSourceMap[source.name] = source
				t.Cleanup(func() { delete(passive.NameSourceMap, source.name) })
			}
			r := &Runner{
				options:      &Options{Threads: 1, Timeout: 1, MaxEnumerationTime: 1, RecursiveZones: tt.zones, Statistics: true},
				passiveAgent: passive.New([]string{recursive.name, flat.name}, nil, false, false),
			}

			var output strings.Builder
			_, err := r.EnumerateSingleDomainWithCtx(context.Background(), "example.com", []io.Writer{&output})
			require.NoError(t, err)

			require.Equal(t, tt.deep, strings.Contains(output.String(), "deep.dev.example.com\n"))
			require.Equal(t, []string{"example.com"}, flat.queried)
			want := []string{"example.com"}
			if tt.deep {
				want = append(want, "dev.example.com")
			}
			require.Equal(t, want, recursive.queried)
			if tt.deep {
				require.NotNil(t, recursive.limiters[0])
				require.Same(t, recursive.limiters[0], recursive.limiters[1], "every pass must share one request budget")
			}
		})
	}
}
