package subanalyzer

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

const scanID = "3f7c2a1e-8b4d-4c6a-9e2f-1d5b7a9c0e42"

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

func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

// collect runs the source and returns its subdomains and errors.
func collect(t *testing.T, source *Source, session *subscraping.Session) ([]string, []error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "subanalyzer")
	var values []string
	var errs []error
	for result := range source.Run(ctx, "Example.com", session) {
		switch result.Type {
		case subscraping.Subdomain:
			values = append(values, result.Value)
		case subscraping.Error:
			errs = append(errs, result.Error)
		}
	}
	return values, errs
}

func TestSourceRunFollowsPages(t *testing.T) {
	var paths []string
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "subanalyzer.com" {
			t.Errorf("unexpected host: %s", req.URL.Host)
		}
		if got := req.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Errorf("Authorization header = %q", got)
		}
		paths = append(paths, req.URL.RequestURI())
		switch req.URL.RequestURI() {
		case "/api/v1/domains/example.com":
			return reply(http.StatusOK, `{"id":"`+scanID+`","domain":"example.com","status":"completed"}`), nil
		case "/api/v1/scans/" + scanID + "/subdomains?limit=200":
			return reply(http.StatusOK, `{"next":"https://subanalyzer.com/api/v1/scans/`+scanID+`/subdomains?cursor=abc&limit=200",`+
				`"previous":null,"results":[{"subdomain":"api.example.com"},{"subdomain":"www.example.com"}]}`), nil
		case "/api/v1/scans/" + scanID + "/subdomains?cursor=abc&limit=200":
			return reply(http.StatusOK, `{"next":null,"previous":"https://subanalyzer.com/x","results":[{"subdomain":"old.example.com","ips":[]}]}`), nil
		}
		t.Errorf("unexpected request: %s", req.URL)
		return reply(http.StatusNotFound, `{"detail":"Not found","code":"NOT_FOUND"}`), nil
	})

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	values, errs := collect(t, source, newTestSession(t, "example.com", transport))

	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	want := []string{"api.example.com", "www.example.com", "old.example.com"}
	if strings.Join(values, ",") != strings.Join(want, ",") {
		t.Errorf("values = %v, want %v", values, want)
	}
	if len(paths) != 3 {
		t.Errorf("requests = %v, want 3", paths)
	}
	stats := source.Statistics()
	if stats.Requests != 3 || stats.Results != 3 || stats.Errors != 0 || stats.Skipped {
		t.Errorf("unexpected statistics: %+v", stats)
	}
}

func TestSourceRunUnscannedDomain(t *testing.T) {
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return reply(http.StatusNotFound, `{"detail":"No scan found for this domain.","code":"NOT_FOUND"}`), nil
	})
	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	values, errs := collect(t, source, newTestSession(t, "example.com", transport))
	if len(values) != 0 || len(errs) != 0 {
		t.Errorf("values = %v, errors = %v; want none", values, errs)
	}
	if stats := source.Statistics(); stats.Requests != 1 || stats.Errors != 0 {
		t.Errorf("unexpected statistics: %+v", stats)
	}
}

func TestSourceRunReportsRejectedKey(t *testing.T) {
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return reply(http.StatusForbidden, `{"detail":"API access requires an active subscription.","code":"PLAN_REQUIRED"}`), nil
	})
	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	values, errs := collect(t, source, newTestSession(t, "example.com", transport))
	if len(values) != 0 || len(errs) != 1 {
		t.Errorf("values = %v, errors = %v; want one error", values, errs)
	}
}

func TestSourceStopsAfterTheFirst429(t *testing.T) {
	requests := 0
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		return reply(http.StatusTooManyRequests, `{"detail":"Reading another new domain this month counts as one of the 100 domains your plan includes, and those are used.","code":"DOMAIN_LIMIT_REACHED"}`), nil
	})
	source := &Source{}
	source.AddApiKeys([]string{"key-one", "key-two"})
	session := newTestSession(t, "example.com", transport)

	values, errs := collect(t, source, session)
	if len(values) != 0 || len(errs) != 1 {
		t.Fatalf("first domain: values = %v, errors = %v; want one error", values, errs)
	}
	if !strings.Contains(errs[0].Error(), "429") || !strings.Contains(errs[0].Error(), "skips subanalyzer") {
		t.Errorf("error = %q, want the 429 and that the run skips the source", errs[0])
	}
	// Both keys were tried before the source gave up.
	if requests != 2 {
		t.Errorf("requests = %d, want 2", requests)
	}

	values, errs = collect(t, source, session)
	if len(values) != 0 || len(errs) != 0 {
		t.Errorf("later domain: values = %v, errors = %v; want neither", values, errs)
	}
	if requests != 2 {
		t.Errorf("requests after the limit = %d, want none", requests-2)
	}
	if source.Statistics().Skipped {
		t.Error("Statistics().Skipped = true, want false: the source has a key")
	}
}

func TestSourceRunReportsOtherErrorsEveryTime(t *testing.T) {
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return reply(http.StatusInternalServerError, `{"detail":"Server error","code":"SERVER_ERROR"}`), nil
	})
	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	session := newTestSession(t, "example.com", transport)
	for run := 1; run <= 2; run++ {
		if _, errs := collect(t, source, session); len(errs) != 1 {
			t.Errorf("run %d: errors = %v, want one", run, errs)
		}
	}
}

func TestSourceRunRefusesForeignNextLink(t *testing.T) {
	var hosts []string
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		hosts = append(hosts, req.URL.Host)
		if strings.HasPrefix(req.URL.Path, "/api/v1/domains/") {
			return reply(http.StatusOK, `{"id":"`+scanID+`"}`), nil
		}
		return reply(http.StatusOK, `{"next":"https://evil.example/steal","results":[{"subdomain":"api.example.com"}]}`), nil
	})
	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	values, errs := collect(t, source, newTestSession(t, "example.com", transport))
	if len(values) != 1 || len(errs) != 1 {
		t.Errorf("values = %v, errors = %v; want one of each", values, errs)
	}
	for _, host := range hosts {
		if host != "subanalyzer.com" {
			t.Errorf("sent the key to %s", host)
		}
	}
}

func TestSourceRunReportsMissingPage(t *testing.T) {
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.RequestURI() {
		case "/api/v1/domains/example.com":
			return reply(http.StatusOK, `{"id":"`+scanID+`"}`), nil
		case "/api/v1/scans/" + scanID + "/subdomains?limit=200":
			return reply(http.StatusOK, `{"next":"https://subanalyzer.com/api/v1/scans/`+scanID+`/subdomains?cursor=abc&limit=200",`+
				`"results":[{"subdomain":"api.example.com"}]}`), nil
		}
		return reply(http.StatusNotFound, `{"detail":"Scan not found.","code":"NOT_FOUND"}`), nil
	})
	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	values, errs := collect(t, source, newTestSession(t, "example.com", transport))
	if len(values) != 1 || values[0] != "api.example.com" || len(errs) != 1 {
		t.Errorf("values = %v, errors = %v; want [api.example.com] and one error", values, errs)
	}
	if stats := source.Statistics(); stats.Requests != 3 || stats.Errors != 1 {
		t.Errorf("unexpected statistics: %+v", stats)
	}
}

func TestSourceRunKeepsKeyWithinOrigin(t *testing.T) {
	tests := []struct {
		name     string
		location string
		follows  bool
	}{
		{"same origin", "https://subanalyzer.com/api/v1/domains/example.com?moved=1", true},
		{"plain http", "http://subanalyzer.com/api/v1/domains/example.com", false},
		{"subdomain", "https://api.subanalyzer.com/api/v1/domains/example.com", false},
		{"other host", "https://evil.example/steal", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sent []string
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				sent = append(sent, req.URL.Scheme+"://"+req.URL.Host)
				if req.URL.Query().Get("moved") == "" {
					resp := reply(http.StatusFound, "")
					resp.Header.Set("Location", tt.location)
					return resp, nil
				}
				return reply(http.StatusNotFound, `{"detail":"No scan found for this domain.","code":"NOT_FOUND"}`), nil
			})
			session := newTestSession(t, "example.com", transport)
			source := &Source{}
			source.AddApiKeys([]string{"test-key"})
			_, errs := collect(t, source, session)

			for _, origin := range sent {
				if origin != "https://subanalyzer.com" {
					t.Errorf("sent the key to %s", origin)
				}
			}
			if tt.follows && (len(sent) != 2 || len(errs) != 0) {
				t.Errorf("requests = %v, errors = %v; want the redirect followed", sent, errs)
			}
			if !tt.follows && (len(sent) != 1 || len(errs) != 1) {
				t.Errorf("requests = %v, errors = %v; want the redirect refused", sent, errs)
			}
			if session.Client.CheckRedirect != nil {
				t.Error("the shared client's redirect policy was changed")
			}
		})
	}
}

func TestSourceRunMaxResults(t *testing.T) {
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasPrefix(req.URL.Path, "/api/v1/domains/") {
			return reply(http.StatusOK, `{"id":"`+scanID+`"}`), nil
		}
		return reply(http.StatusOK, `{"next":"https://subanalyzer.com/api/v1/scans/`+scanID+`/subdomains?cursor=abc",`+
			`"results":[{"subdomain":"one.example.com"},{"subdomain":"two.example.com"}]}`), nil
	})
	session := newTestSession(t, "example.com", transport)
	session.MaxResults = 1
	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	values, errs := collect(t, source, session)
	if len(errs) != 0 || len(values) != 1 || values[0] != "one.example.com" {
		t.Errorf("values = %v, errors = %v; want [one.example.com]", values, errs)
	}
	if stats := source.Statistics(); stats.Requests != 2 {
		t.Errorf("requests = %d, want 2", stats.Requests)
	}
}

func TestSourceMetadata(t *testing.T) {
	source := &Source{}
	if got := source.Name(); got != "subanalyzer" {
		t.Errorf("Name() = %q, want subanalyzer", got)
	}
	if !source.IsDefault() {
		t.Error("IsDefault() = false, want true")
	}
	if source.HasRecursiveSupport() {
		t.Error("HasRecursiveSupport() = true, want false")
	}
	if got := source.KeyRequirement(); got != subscraping.RequiredKey {
		t.Errorf("KeyRequirement() = %v, want RequiredKey", got)
	}
}
