package sources_test

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping/sources/quake"
)

// Quake masks hosts the key may not see with a placeholder phrase. Only that
// phrase may be skipped; a host that merely shares one character with it is real.
func TestQuakeKeepsHostsSharingCharsWithPlaceholder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	body := `{"code":0,"data":[` +
		`{"service":{"http":{"host":"权.example.com"}}},` +
		`{"service":{"http":{"host":"www.example.com"}}},` +
		`{"service":{"http":{"host":"暂无权限"}}}],` +
		`"meta":{"pagination":{"total":3}}}`
	transport := transportFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Request:    req,
		}, nil
	})

	source := &quake.Source{}
	source.AddApiKeys([]string{"key"})
	mockChaosClient(t, source, transport)
	got := awaitRun(t, ctx, startRun(t, ctx, source, "example.com", transport, 0))

	want := []string{"www.example.com", "权.example.com"}
	slices.Sort(want)
	if !slices.Equal(got.values, want) {
		t.Fatalf("values = %v, want %v", got.values, want)
	}
}
