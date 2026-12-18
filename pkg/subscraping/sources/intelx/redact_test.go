package intelx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

const redactTestKey = "intelx-s3cr3t-key"

type redactLogs struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (w *redactLogs) Write(data []byte, _ levels.Level) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(data)
	w.buf.WriteByte('\n')
}

func (w *redactLogs) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func captureDebugLogs(t *testing.T) *redactLogs {
	t.Helper()
	logs := &redactLogs{}
	gologger.DefaultLogger.SetMaxLevel(levels.LevelDebug)
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	gologger.DefaultLogger.SetWriter(logs)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})
	return logs
}

func runIntelX(t *testing.T, transport keyFilterTransport) []subscraping.Result {
	t.Helper()
	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	session := &subscraping.Session{Client: &http.Client{Transport: transport}, RequestLimiter: keyFilterLimiter{}, Extractor: extractor}

	source := &Source{}
	source.AddApiKeys([]string{"2.intelx.io:" + redactTestKey})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())

	var results []subscraping.Result
	for result := range source.Run(ctx, "example.com", session) {
		results = append(results, result)
	}
	return results
}

func firstError(t *testing.T, results []subscraping.Result) string {
	t.Helper()
	for _, result := range results {
		if result.Type == subscraping.Error {
			return result.Error.Error()
		}
	}
	t.Fatal("no error result")
	return ""
}

func jsonResponse(req *http.Request, status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
}

func TestIntelXRedactsKeyFromErrorsAndLogs(t *testing.T) {
	t.Run("search request fails", func(t *testing.T) {
		logs := captureDebugLogs(t)
		results := runIntelX(t, func(req *http.Request) (*http.Response, error) {
			return jsonResponse(req, http.StatusUnauthorized, `{}`)
		})

		errText := firstError(t, results)
		require.NotContains(t, errText, redactTestKey)
		require.Contains(t, errText, "k=redacted")
		require.Contains(t, logs.String(), "k=redacted")
		require.NotContains(t, logs.String(), redactTestKey)
	})

	t.Run("result request fails", func(t *testing.T) {
		logs := captureDebugLogs(t)
		results := runIntelX(t, func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodPost {
				return jsonResponse(req, http.StatusOK, `{"id":"search-id","status":0}`)
			}
			return jsonResponse(req, http.StatusForbidden, `{}`)
		})

		errText := firstError(t, results)
		require.NotContains(t, errText, redactTestKey)
		require.Contains(t, errText, "k=redacted")
		require.Contains(t, errText, "id=search-id")
		require.NotContains(t, logs.String(), redactTestKey)
	})

	t.Run("transport error", func(t *testing.T) {
		results := runIntelX(t, func(*http.Request) (*http.Response, error) {
			return nil, errors.New("connection reset")
		})

		errText := firstError(t, results)
		require.NotContains(t, errText, redactTestKey)
		require.Contains(t, errText, "k=redacted")
	})
}

func TestIntelXRedactAPIKey(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "result URL keeps parameter order",
			in:   "https://2.intelx.io/phonebook/search/result?k=" + redactTestKey + "&id=abc&limit=10000",
			want: "https://2.intelx.io/phonebook/search/result?k=redacted&id=abc&limit=10000",
		},
		{
			name: "no query",
			in:   "https://2.intelx.io/phonebook/search",
			want: "https://2.intelx.io/phonebook/search",
		},
		{
			name: "URL that does not parse",
			in:   "https://%zz/phonebook/search?k=" + redactTestKey,
			want: "https://%zz/phonebook/search?k=redacted",
		},
		{
			name: "value that url.ParseQuery rejects",
			in:   "https://2.intelx.io/phonebook/search?k=" + redactTestKey + ";tail",
			want: "https://2.intelx.io/phonebook/search?k=redacted",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, redactAPIKey(tt.in))
		})
	}
}
