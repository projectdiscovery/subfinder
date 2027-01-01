package runner

import (
	"context"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/require"
)

// countingSource reports the same hosts for every domain it is run on, and
// records the domains it was asked about.
type countingSource struct {
	name  string
	hosts []string
	runs  atomic.Int32
	mu    sync.Mutex
	asked []string
}

func (s *countingSource) Run(ctx context.Context, domain string, _ *subscraping.Session) <-chan subscraping.Result {
	s.runs.Add(1)
	s.mu.Lock()
	s.asked = append(s.asked, domain)
	s.mu.Unlock()

	results := make(chan subscraping.Result)
	go func() {
		defer close(results)
		for _, host := range s.hosts {
			select {
			case results <- subscraping.Result{Type: subscraping.Subdomain, Source: s.Name(), Value: host}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return results
}

func (s *countingSource) domains() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.asked...)
}

func (*countingSource) Name() string                               { return "test-counting" }
func (*countingSource) IsDefault() bool                            { return false }
func (*countingSource) HasRecursiveSupport() bool                  { return false }
func (*countingSource) NeedsKey() bool                             { return false }
func (*countingSource) KeyRequirement() subscraping.KeyRequirement { return subscraping.NoKey }
func (*countingSource) AddApiKeys([]string)                        {}
func (*countingSource) Statistics() subscraping.Statistics         { return subscraping.Statistics{} }

func newCountingRunner(t *testing.T, source *countingSource, options *Options) *Runner {
	t.Helper()
	name := source.Name()
	previous, existed := passive.NameSourceMap[name]
	passive.NameSourceMap[name] = source
	t.Cleanup(func() {
		if existed {
			passive.NameSourceMap[name] = previous
			return
		}
		delete(passive.NameSourceMap, name)
	})
	options.Threads = 1
	options.Timeout = 5
	options.MaxEnumerationTime = 1
	return &Runner{
		options:         options,
		passiveAgent:    passive.New([]string{name}, nil, false, false),
		newPassiveAgent: func() *passive.Agent { return passive.New([]string{name}, nil, false, false) },
	}
}

// An internationalized domain has to be enumerated in its ASCII form: sources
// and DNS only answer for the punycode name, and the Unicode form never passes
// the domain suffix check, so the run used to report nothing at all.
func TestIDNDomainIsEnumeratedInASCII(t *testing.T) {
	source := &countingSource{name: "test-idn", hosts: []string{"a.münchen.de", "b.xn--mnchen-3ya.de", "a.xn--mnchen-3ya.de"}}
	runner := newCountingRunner(t, source, &Options{})

	var out strings.Builder
	require.NoError(t, runner.EnumerateMultipleDomainsWithCtx(context.Background(), strings.NewReader("münchen.de\n"), []io.Writer{&out}))

	require.Equal(t, []string{"xn--mnchen-3ya.de"}, source.domains())
	require.Equal(t, []string{"a.xn--mnchen-3ya.de", "b.xn--mnchen-3ya.de"}, sortedLines(out.String()))
}

// A library caller can hand in a domain as typed; the sources, the wildcard
// probes and the output then work on the normalized form.
func TestEnumerateSingleDomainNormalizesInput(t *testing.T) {
	source := &countingSource{name: "test-sdk", hosts: []string{"a.münchen.de", "*.b.münchen.de", "_dmarc.münchen.de"}}
	name := source.Name()
	passive.NameSourceMap[name] = source
	t.Cleanup(func() { delete(passive.NameSourceMap, name) })

	runner := &Runner{
		options:         &Options{Threads: 1, Timeout: 5, MaxEnumerationTime: 1},
		passiveAgent:    passive.New([]string{name}, nil, false, false),
		newPassiveAgent: func() *passive.Agent { return passive.New([]string{name}, nil, false, false) },
	}

	var out strings.Builder
	if _, err := runner.EnumerateSingleDomainWithCtx(context.Background(), "münchen.de", []io.Writer{&out}); err != nil {
		t.Fatal(err)
	}

	require.Equal(t, []string{"xn--mnchen-3ya.de"}, source.domains())
	require.Equal(t, []string{"_dmarc.xn--mnchen-3ya.de", "a.xn--mnchen-3ya.de", "b.xn--mnchen-3ya.de"}, sortedLines(out.String()))
}

func TestEnumerateSingleDomainDropsPort(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		hosts     []string
		wantAsked string
		wantOut   []string
	}{
		{
			name:      "domain with port",
			input:     "example.com:8443",
			hosts:     []string{"a.example.com"},
			wantAsked: "example.com",
			wantOut:   []string{"a.example.com"},
		},
		{
			name:      "url with port and path",
			input:     "https://example.com:8443/path",
			hosts:     []string{"a.example.com"},
			wantAsked: "example.com",
			wantOut:   []string{"a.example.com"},
		},
		{
			name:      "uppercase trailing dot with port",
			input:     "EXAMPLE.COM.:8443",
			hosts:     []string{"a.example.com"},
			wantAsked: "example.com",
			wantOut:   []string{"a.example.com"},
		},
		{
			name:      "ipv4 with port",
			input:     "8.8.8.8:53",
			hosts:     []string{},
			wantAsked: "8.8.8.8",
			wantOut:   nil,
		},
		{
			name:      "non-numeric port stays invalid",
			input:     "example.com:abc",
			hosts:     []string{"a.example.com"},
			wantAsked: "example.com:abc",
			wantOut:   nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := &countingSource{name: "test-single-port", hosts: tt.hosts}
			runner := newCountingRunner(t, source, &Options{})

			var out strings.Builder
			_, err := runner.EnumerateSingleDomainWithCtx(context.Background(), tt.input, []io.Writer{&out})
			require.NoError(t, err)
			require.Equal(t, []string{tt.wantAsked}, source.domains())
			if len(tt.wantOut) == 0 {
				require.Empty(t, strings.TrimSpace(out.String()))
			} else {
				require.Equal(t, tt.wantOut, sortedLines(out.String()))
			}
		})
	}
}

// The same domain listed twice, or spelled with a trailing dot, mixed case or a
// leading wildcard, is one enumeration: repeating it spends the provider quota
// again and writes every host again.
func TestDuplicateInputDomainsAreEnumeratedOnce(t *testing.T) {
	source := &countingSource{name: "test-duplicates", hosts: []string{"a.example.com", "b.example.com"}}
	runner := newCountingRunner(t, source, &Options{})

	var out strings.Builder
	domains := "example.com\nExample.COM.\nexample.com\n*.example.com\nexample.com...\n"
	require.NoError(t, runner.EnumerateMultipleDomainsWithCtx(context.Background(), strings.NewReader(domains), []io.Writer{&out}))

	require.EqualValues(t, 1, source.runs.Load())
	require.Equal(t, []string{"example.com"}, source.domains())
	require.Equal(t, []string{"a.example.com", "b.example.com"}, sortedLines(out.String()))
}

// Distinct domains are still enumerated separately, and in the same run as a
// repeated one.
func TestDistinctInputDomainsAllRun(t *testing.T) {
	source := &countingSource{name: "test-distinct", hosts: []string{"a.example.com"}}
	runner := newCountingRunner(t, source, &Options{})

	var out strings.Builder
	domains := "example.com\nexample.com\nsecond.test\n"
	require.NoError(t, runner.EnumerateMultipleDomainsWithCtx(context.Background(), strings.NewReader(domains), []io.Writer{&out}))

	asked := source.domains()
	sort.Strings(asked)
	require.Equal(t, []string{"example.com", "second.test"}, asked)
}
