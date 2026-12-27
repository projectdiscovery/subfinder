package runner

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/subfinder/v2/pkg/resolve"
	"github.com/stretchr/testify/require"
)

// A host's sources come out of a map, so without an order the same scan writes
// the same host differently on every run and two runs cannot be diffed.
func TestCollectedSourcesAreOrdered(t *testing.T) {
	sourceMap := map[string]map[string]struct{}{
		"a.example.com": {"virustotal": {}, "crtsh": {}, "alienvault": {}, "github": {}},
		"b.example.com": {"waybackarchive": {}, "crtsh": {}},
	}
	hosts := map[string]resolve.HostEntry{}

	for i := 0; i < 20; i++ {
		var sb strings.Builder
		require.NoError(t, (&OutputWriter{}).WriteSourceHost("example.com", sourceMap, &sb))
		lines := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(sb.String()), "\n") {
			host, sources, ok := strings.Cut(line, ",")
			require.True(t, ok, "unexpected line %q", line)
			lines[host] = sources
		}
		require.Equal(t, "[alienvault,crtsh,github,virustotal]", lines["a.example.com"])
		require.Equal(t, "[crtsh,waybackarchive]", lines["b.example.com"])
	}

	for i := 0; i < 20; i++ {
		var sb strings.Builder
		require.NoError(t, (&OutputWriter{JSON: true}).writeSourceHostEntries("example.com", sourceMap, hosts, &sb))
		require.Contains(t, sb.String(), `"sources":["alienvault","crtsh","github","virustotal"]`)
		require.Contains(t, sb.String(), `"sources":["crtsh","waybackarchive"]`)
	}
}
