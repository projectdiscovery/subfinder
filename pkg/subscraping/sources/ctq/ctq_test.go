package ctq

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newTestSession(t *testing.T, domain string, rt http.RoundTripper) *subscraping.Session {
	t.Helper()
	extractor, err := subscraping.NewSubdomainExtractor(domain)
	require.NoError(t, err)

	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key:         "ctq",
		IsUnlimited: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { mrl.Stop() })

	return &subscraping.Session{
		Client:           &http.Client{Transport: rt, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
		Extractor:        extractor,
		Timeout:          5,
	}
}

func TestRouteDomain(t *testing.T) {
	wantExample, err := routeDomain("www.example.com")
	require.NoError(t, err)

	tests := []struct {
		input       string
		wantClean   string
		wantRev     string
		wantRootKey string
		wantShard   int
	}{
		{
			input:       "example.com",
			wantClean:   "example.com",
			wantRev:     "moc.elpmaxe",
			wantRootKey: "moc.elpmaxe",
			wantShard:   wantExample.shardID,
		},
		{
			input:       "*.API.Example.COM.",
			wantClean:   "api.example.com",
			wantRev:     "moc.elpmaxe.ipa",
			wantRootKey: "moc.elpmaxe",
			wantShard:   wantExample.shardID,
		},
		{
			input:       "%.sub.example.com",
			wantClean:   "sub.example.com",
			wantRev:     "moc.elpmaxe.bus",
			wantRootKey: "moc.elpmaxe",
			wantShard:   wantExample.shardID,
		},
	}

	for _, tc := range tests {
		ri, err := routeDomain(tc.input)
		require.NoError(t, err)
		assert.Equal(t, tc.wantClean, ri.cleanDomain)
		assert.Equal(t, tc.wantRev, ri.revDomain)
		assert.Equal(t, tc.wantRootKey, ri.rootKey)
		assert.Equal(t, tc.wantShard, ri.shardID)
		assert.Equal(t, fmt.Sprintf("base/v1/data/shard-%03d.parquet", tc.wantShard), ri.shardPath)
		assert.Equal(t, tc.wantRev+".", ri.revPrefixLo)
		assert.Equal(t, tc.wantRev+"/", ri.revPrefixHi)
	}
}

func TestSourceMetadata(t *testing.T) {
	source := &Source{}
	assert.Equal(t, "ctq", source.Name())
	assert.False(t, source.IsDefault())
	assert.True(t, source.HasRecursiveSupport())
	assert.Equal(t, subscraping.OptionalKey, source.KeyRequirement())
	assert.False(t, source.NeedsKey())
}

type testRow struct {
	RevDomain string `parquet:"rev_domain,zstd"`
}

func buildTestParquet(t *testing.T, rowGroups [][]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := parquet.NewGenericWriter[testRow](&buf)
	for _, group := range rowGroups {
		rows := make([]testRow, len(group))
		for i, rv := range group {
			rows[i] = testRow{RevDomain: rv}
		}
		_, err := w.Write(rows)
		require.NoError(t, err)
		require.NoError(t, w.Flush())
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func serveParquetRange(data []byte, req *http.Request, maxSuffix int) *http.Response {
	hdr := make(http.Header)
	rng := req.Header.Get("Range")
	total := len(data)

	if strings.HasPrefix(rng, "bytes=-") {
		n, err := strconv.Atoi(strings.TrimPrefix(rng, "bytes=-"))
		if err == nil && n > 0 {
			if maxSuffix > 0 && n > maxSuffix {
				n = maxSuffix
			}
			start := max(total-n, 0)
			slice := data[start:]
			hdr.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, total-1, total))
			return &http.Response{
				StatusCode: http.StatusPartialContent,
				Header:     hdr,
				Body:       io.NopCloser(bytes.NewReader(slice)),
			}
		}
	} else if strings.HasPrefix(rng, "bytes=") {
		parts := strings.Split(strings.TrimPrefix(rng, "bytes="), "-")
		if len(parts) == 2 {
			start, err1 := strconv.Atoi(parts[0])
			end, err2 := strconv.Atoi(parts[1])
			if err1 == nil && err2 == nil && start >= 0 && end >= start && end < total {
				slice := data[start : end+1]
				hdr.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, total))
				return &http.Response{
					StatusCode: http.StatusPartialContent,
					Header:     hdr,
					Body:       io.NopCloser(bytes.NewReader(slice)),
				}
			}
		}
	}

	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     hdr,
		Body:       io.NopCloser(bytes.NewReader(data)),
	}
}

func TestSource_ZoneMapPruningAndExtraction(t *testing.T) {
	pqBytes := buildTestParquet(t, [][]string{
		{"moc.aaaaa", "moc.bbbbb"},
		{
			"moc.elpmaxe",
			"moc.elpmaxe.ipa",
			"moc.elpmaxe.ipa.*",
			"moc.elpmaxe.ipa",
			"moc.elpmaxe.ipa.1v",
			"moc.elpmaxe2.other",
		},
		{"moc.zzzzz.foo"},
	})

	ri, err := routeDomain("example.com")
	require.NoError(t, err)
	wantPath := "/" + ri.shardPath
	var reqCount atomic.Int32

	footerPlusTrailer := int(binary.LittleEndian.Uint32(pqBytes[len(pqBytes)-8:len(pqBytes)-4])) + 8
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		reqCount.Add(1)
		assert.True(t, strings.HasSuffix(req.URL.Path, wantPath), "unexpected path: %s", req.URL.Path)
		return serveParquetRange(pqBytes, req, footerPlusTrailer), nil
	})

	source := &Source{}
	session := newTestSession(t, "example.com", rt)
	ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, "ctq")

	var got []string
	for res := range source.Run(ctx, "example.com", session) {
		require.Equal(t, subscraping.Subdomain, res.Type, "unexpected error: %v", res.Error)
		got = append(got, res.Value)
	}
	slices.Sort(got)

	assert.Equal(t, []string{"api.example.com", "v1.api.example.com"}, got)
	assert.Equal(t, int32(2), reqCount.Load())
	assert.Equal(t, 2, source.Statistics().Requests)
	assert.Equal(t, 2, source.Statistics().Results)
	assert.Equal(t, 0, source.Statistics().Errors)
}

func TestSource_RecursiveSubzone(t *testing.T) {
	pqBytes := buildTestParquet(t, [][]string{
		{
			"moc.elpmaxe",
			"moc.elpmaxe.ipa",
			"moc.elpmaxe.ipa.1v",
			"moc.elpmaxe.ipa.2v",
			"moc.elpmaxe.www",
		},
	})

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return serveParquetRange(pqBytes, req, 0), nil
	})

	source := &Source{}
	session := newTestSession(t, "api.example.com", rt)
	ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, "ctq")

	var got []string
	for res := range source.Run(ctx, "api.example.com", session) {
		require.Equal(t, subscraping.Subdomain, res.Type, "unexpected error: %v", res.Error)
		got = append(got, res.Value)
	}
	slices.Sort(got)

	assert.Equal(t, []string{"v1.api.example.com", "v2.api.example.com"}, got)
}

func TestSource_MaxResults(t *testing.T) {
	pqBytes := buildTestParquet(t, [][]string{
		{"moc.elpmaxe.a", "moc.elpmaxe.b", "moc.elpmaxe.c"},
	})

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return serveParquetRange(pqBytes, req, 0), nil
	})

	source := &Source{}
	session := newTestSession(t, "example.com", rt)
	session.MaxResults = 2
	ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, "ctq")

	var got []string
	for res := range source.Run(ctx, "example.com", session) {
		require.Equal(t, subscraping.Subdomain, res.Type, "unexpected error: %v", res.Error)
		got = append(got, res.Value)
	}

	assert.Len(t, got, 2)
	assert.Equal(t, 2, source.Statistics().Results)
}

func TestSource_OptionalBearerCommitPinAnd403Refresh(t *testing.T) {
	pqBytes := buildTestParquet(t, [][]string{
		{"moc.elpmaxe.bus"},
	})

	const testCommit = "0123456789abcdef0123456789abcdef01234567"

	var (
		cdnGotAuth     atomic.Bool
		cdnGotRange    atomic.Bool
		cdnCalls       atomic.Int32
		hubGotAuth     atomic.Bool
		hubGotMain     atomic.Int32
		hubGotPinned   atomic.Int32
		failNextSigned atomic.Bool
	)

	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnCalls.Add(1)
		if r.Header.Get("Authorization") != "" {
			cdnGotAuth.Store(true)
		}
		if r.Header.Get("Range") != "" {
			cdnGotRange.Store(true)
		}
		if failNextSigned.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		resp := serveParquetRange(pqBytes, r, 240)
		defer func() { _ = resp.Body.Close() }()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer cdnSrv.Close()

	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer hf_test_secret_token" {
			hubGotAuth.Store(true)
		}
		if strings.Contains(r.URL.Path, "/resolve/main/") {
			hubGotMain.Add(1)
		}
		if strings.Contains(r.URL.Path, "/resolve/"+testCommit+"/") {
			hubGotPinned.Add(1)
		}
		w.Header().Set("X-Repo-Commit", testCommit)
		exp := strconv.FormatInt(time.Now().Add(10*time.Minute).Unix(), 10)
		http.Redirect(w, r, cdnSrv.URL+"/signed-blob?exp="+exp, http.StatusFound)
	}))
	defer hubSrv.Close()

	t.Setenv("HF_ENDPOINT", hubSrv.URL)

	source := &Source{}
	source.AddApiKeys([]string{"hf_test_secret_token"})
	session := newTestSession(t, "example.com", http.DefaultTransport)
	ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, "ctq")

	var got []string
	for res := range source.Run(ctx, "example.com", session) {
		require.Equal(t, subscraping.Subdomain, res.Type, "unexpected error: %v", res.Error)
		got = append(got, res.Value)
	}
	assert.Equal(t, []string{"sub.example.com"}, got)
	assert.True(t, hubGotAuth.Load(), "hub should receive Bearer token")
	assert.False(t, cdnGotAuth.Load(), "cross-host CDN redirect must NOT receive Authorization header")
	assert.True(t, cdnGotRange.Load(), "redirect must preserve Range header")
	assert.Equal(t, int32(1), hubGotMain.Load(), "hub /resolve/main should be hit once")

	failNextSigned.Store(true)
	got = nil
	for res := range source.Run(ctx, "example.com", session) {
		require.Equal(t, subscraping.Subdomain, res.Type, "unexpected error: %v", res.Error)
		got = append(got, res.Value)
	}
	assert.Equal(t, []string{"sub.example.com"}, got)
	assert.Equal(t, int32(1), hubGotMain.Load(), "cached footer should not re-query /resolve/main")
	assert.Equal(t, int32(1), hubGotPinned.Load(), "403 refresh should re-resolve against pinned /resolve/<commit>/")
}

func TestSource_RejectsOversized200AndInvalid206(t *testing.T) {
	t.Run("oversized 200", func(t *testing.T) {
		rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(make([]byte, maxFull200Bytes+64))),
			}, nil
		})
		source := &Source{}
		session := newTestSession(t, "example.com", rt)
		ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, "ctq")

		var errs []error
		for res := range source.Run(ctx, "example.com", session) {
			if res.Type == subscraping.Error {
				errs = append(errs, res.Error)
			}
		}
		require.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "exceeds limit")
	})

	t.Run("mismatched 206 Content-Range", func(t *testing.T) {
		rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			hdr.Set("Content-Range", "bytes 0-10/100")
			return &http.Response{
				StatusCode: http.StatusPartialContent,
				Header:     hdr,
				Body:       io.NopCloser(bytes.NewReader(make([]byte, 20))),
			}, nil
		})
		source := &Source{}
		session := newTestSession(t, "example.com", rt)
		ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, "ctq")

		var errs []error
		for res := range source.Run(ctx, "example.com", session) {
			if res.Type == subscraping.Error {
				errs = append(errs, res.Error)
			}
		}
		require.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "invalid Content-Range")
	})
}

func TestSource_HTTPError(t *testing.T) {
	rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusNotFound,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("not found")),
		}, nil
	})

	source := &Source{}
	session := newTestSession(t, "example.com", rt)
	ctx := context.WithValue(context.Background(), subscraping.CtxSourceArg, "ctq")

	var errs []error
	for res := range source.Run(ctx, "example.com", session) {
		if res.Type == subscraping.Error {
			errs = append(errs, res.Error)
		}
	}

	assert.Len(t, errs, 1)
	assert.Equal(t, 1, source.Statistics().Errors)
	assert.Equal(t, 0, source.Statistics().Results)
}
