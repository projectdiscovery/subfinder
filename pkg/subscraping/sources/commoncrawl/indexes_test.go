package commoncrawl

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSearchIndexes(t *testing.T) {
	oldYear := year
	t.Cleanup(func() { year = oldYear })

	var indexes []indexResponse
	for _, id := range []string{"2026-51", "2026-47", "2025-51", "2024-51", "2023-50", "2022-49", "2021-49"} {
		indexes = append(indexes, indexResponse{ID: "CC-MAIN-" + id, APIURL: id})
	}
	tests := []struct {
		name string
		year int
		want []string
	}{
		{"newest index of each year", 2026, []string{"2026-51", "2025-51", "2024-51", "2023-50", "2022-49"}},
		{"no crawl this year yet", 2027, []string{"2026-51", "2025-51", "2024-51", "2023-50", "2022-49"}},
		{"fewer years than wanted", 2023, []string{"2023-50", "2022-49", "2021-49"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			year = tt.year
			assert.Equal(t, tt.want, searchIndexes(indexes))
		})
	}
}

// One index that fails or has nothing for the domain must not hide the others.
func TestCommoncrawlSearchesEveryIndex(t *testing.T) {
	others := []string{"year1.example.com", "year2.example.com", "year3.example.com", "year4.example.com"}
	tests := []struct {
		status   int
		want     []string
		wantErrs int
	}{
		{http.StatusNotFound, others, 0}, // no captures of the domain
		{http.StatusGatewayTimeout, others, 1},
		{http.StatusTooManyRequests, nil, 1}, // all indexes share the limit
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			subs, errs := run(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/collinfo.json" {
					var entries []string
					for i := range maxYearsBack {
						entries = append(entries, fmt.Sprintf(`{"id":"CC-MAIN-%d-01","cdx-api":"https://index.commoncrawl.org/%d"}`, year-i, i))
					}
					_, _ = fmt.Fprintf(w, "[%s]", strings.Join(entries, ","))
					return
				}
				if r.URL.Path == "/0" {
					w.WriteHeader(tt.status)
					return
				}
				_, _ = fmt.Fprintf(w, "https://year%s.example.com/\n", strings.TrimPrefix(r.URL.Path, "/"))
			})
			assert.Equal(t, tt.want, subs)
			require.Len(t, errs, tt.wantErrs)
		})
	}
}
