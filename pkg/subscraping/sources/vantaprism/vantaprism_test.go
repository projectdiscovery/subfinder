package vantaprism

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type unlimitedLimiter struct{}

func (unlimitedLimiter) Wait(ctx context.Context, _ string) error { return ctx.Err() }

func newTestSession(t *testing.T, domain string, transport http.RoundTripper) *subscraping.Session {
	t.Helper()
	extractor, err := subscraping.NewSubdomainExtractor(domain)
	if err != nil {
		t.Fatal(err)
	}
	return &subscraping.Session{
		Client:         &http.Client{Transport: transport},
		Extractor:      extractor,
		RequestLimiter: unlimitedLimiter{},
	}
}

func TestSourceRun(t *testing.T) {
	for _, tt := range []struct {
		name string
		key  string
	}{
		{name: "without api key"},
		{name: "with api key", key: "test-key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "vantaprism")

			source := &Source{}
			if tt.key != "" {
				source.AddApiKeys([]string{tt.key})
			}
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "api.vantaprism.io" {
					t.Errorf("unexpected host: %s", req.URL.Host)
				}
				if req.URL.Path != "/v1/osint/domain" {
					t.Errorf("unexpected path: %s", req.URL.Path)
				}
				if got := req.URL.Query().Get("value"); got != "example.com" {
					t.Errorf("value parameter = %q, want %q", got, "example.com")
				}
				if got := req.Header.Get("api-key"); got != tt.key {
					t.Errorf("api-key header = %q, want %q", got, tt.key)
				}
				body := `{"data":{"subdomains":["vpn.example.com","shop.example.com","app.example.com"]}}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(body)),
					Header:     make(http.Header),
				}, nil
			})

			var values []string
			for result := range source.Run(ctx, "example.com", newTestSession(t, "example.com", transport)) {
				if result.Type != subscraping.Subdomain {
					t.Fatalf("unexpected result: %+v", result)
				}
				values = append(values, result.Value)
			}
			want := []string{"vpn.example.com", "shop.example.com", "app.example.com"}
			if strings.Join(values, ",") != strings.Join(want, ",") {
				t.Errorf("values = %v, want %v", values, want)
			}
			stats := source.Statistics()
			if stats.Requests != 1 || stats.Results != len(want) || stats.Errors != 0 || stats.Skipped {
				t.Errorf("unexpected statistics: %+v", stats)
			}
		})
	}
}

func TestSourceMetadata(t *testing.T) {
	source := &Source{}
	if got := source.Name(); got != "vantaprism" {
		t.Errorf("Name() = %q, want vantaprism", got)
	}
	if source.IsDefault() {
		t.Error("IsDefault() = true, want false")
	}
	if source.HasRecursiveSupport() {
		t.Error("HasRecursiveSupport() = true, want false")
	}
	if got := source.KeyRequirement(); got != subscraping.OptionalKey {
		t.Errorf("KeyRequirement() = %v, want OptionalKey", got)
	}
	if source.NeedsKey() {
		t.Error("NeedsKey() = true, want false")
	}
}

func TestSourceRunRotatesRejectedKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "vantaprism")

	var requests int
	var rejected int
	var keys []string
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		keys = append(keys, req.Header.Get("api-key"))
		if requests == 1 {
			rejected++
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		}
		body := `{"data":{"subdomains":["one.example.com","two.example.com"]}}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})

	source := &Source{}
	source.AddApiKeys([]string{"key-a", "key-b"})
	var values []string
	for result := range source.Run(ctx, "example.com", newTestSession(t, "example.com", transport)) {
		if result.Type != subscraping.Subdomain {
			t.Fatalf("unexpected result: %+v", result)
		}
		values = append(values, result.Value)
	}
	if rejected != 1 || len(keys) != 2 || keys[0] == keys[1] {
		t.Fatalf("keys = %v, rejected = %d; expected retry with the other key", keys, rejected)
	}
	if keys[1] != "key-a" && keys[1] != "key-b" {
		t.Fatalf("second key = %q, want one of configured keys", keys[1])
	}
	want := []string{"one.example.com", "two.example.com"}
	if strings.Join(values, ",") != strings.Join(want, ",") {
		t.Errorf("values = %v, want %v", values, want)
	}
	stats := source.Statistics()
	if stats.Requests != 2 || stats.Results != len(want) || stats.Errors != 0 || stats.Skipped {
		t.Errorf("unexpected statistics: %+v", stats)
	}
}

func TestSourceRunMaxResults(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "vantaprism")

	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		body := `{"data":{"subdomains":["one.example.com","two.example.com"]}}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
		}, nil
	})
	session := newTestSession(t, "example.com", transport)
	session.MaxResults = 1

	var values []string
	for result := range (&Source{}).Run(ctx, "example.com", session) {
		if result.Type != subscraping.Subdomain {
			t.Fatalf("unexpected result: %+v", result)
		}
		values = append(values, result.Value)
	}
	if len(values) != 1 || values[0] != "one.example.com" {
		t.Errorf("values = %v, want [one.example.com]", values)
	}
}
