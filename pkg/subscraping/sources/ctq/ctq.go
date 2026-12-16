// Package ctq implements a passive subdomain enumeration source backed by the
// open Certificate Transparency Parquet dataset (miniopendata/tls-ct) on Hugging Face,
// using deterministic 256-shard routing, 1-RTT Parquet footer prefetching,
// Zone-Map RowGroup pruning, and Late-Materialized HTTP Range reads.
package ctq

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

const (
	defaultHFMainResolveURL = "https://huggingface.co/datasets/miniopendata/tls-ct/resolve/main"
	// 1.25 MiB covers ~939 KiB main data shard footers in a single RTT.
	footerPrefetchWindow = 1310720
	maxRAMFooters        = 64
	userAgent            = "ctq/subfinder (miniopendata-tls-ct; +https://huggingface.co/datasets/miniopendata/tls-ct)"
)

type cachedFooter struct {
	meta *fileMetaData
}

type cachedRedirect struct {
	signedURL string
	expiresAt time.Time
}

// Source is the passive scraping agent for miniopendata/tls-ct.
type Source struct {
	mu      sync.Mutex
	stats   subscraping.Statistics
	apiKeys []string

	cacheMu   sync.RWMutex
	footers   map[string]cachedFooter
	redirects map[string]cachedRedirect
}

func resolveBaseURL() string {
	if ep := strings.TrimSpace(os.Getenv("HF_ENDPOINT")); ep != "" {
		return strings.TrimRight(ep, "/") + "/datasets/miniopendata/tls-ct/resolve/main"
	}
	return defaultHFMainResolveURL
}

// Run returns all subdomains discovered for domain from the CT Parquet shard.
func (s *Source) Run(ctx context.Context, domain string, session *subscraping.Session) <-chan subscraping.Result {
	results := make(chan subscraping.Result)

	s.mu.Lock()
	apiKeys := slices.Clone(s.apiKeys)
	s.mu.Unlock()

	go func() {
		var stats subscraping.Statistics
		defer func(startTime time.Time) {
			stats.TimeTaken = time.Since(startTime)
			s.mu.Lock()
			s.stats = stats
			s.mu.Unlock()
			close(results)
		}(time.Now())

		ri := routeDomain(domain)
		if ri.cleanDomain == "" {
			return
		}

		token := selectToken(apiKeys)
		baseURL := resolveBaseURL()
		rc := s.newRangeClient(session, baseURL, token)

		meta, err := rc.getFooter(ctx, ri.shardPath, &stats)
		if err != nil {
			results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
			stats.Errors++
			return
		}

		revCol, hasRev := meta.leafByPath["rev_domain"]
		if !hasRev {
			results <- subscraping.Result{
				Source: s.Name(),
				Type:   subscraping.Error,
				Error:  fmt.Errorf("parquet shard %s lacks rev_domain column", ri.shardPath),
			}
			stats.Errors++
			return
		}

		seen := make(map[string]struct{})
		for _, rg := range meta.rowGroups {
			done, err := s.scanRowGroup(ctx, rc, ri, meta.leaves[revCol], revCol, rg, seen, session, results, &stats)
			if err != nil {
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				stats.Errors++
				return
			}
			if done {
				return
			}
		}
	}()

	return results
}

func (s *Source) scanRowGroup(
	ctx context.Context,
	rc *rangeClient,
	ri routeInfo,
	leaf leafColumn,
	revCol int,
	rg rowGroupMeta,
	seen map[string]struct{},
	session *subscraping.Session,
	results chan<- subscraping.Result,
	stats *subscraping.Statistics,
) (bool, error) {
	if ctx.Err() != nil {
		return true, nil
	}
	if revCol >= len(rg.columns) {
		return false, nil
	}
	cc := rg.columns[revCol]
	if !zoneMapOverlapsRange(cc.stats, []byte(ri.revDomain), []byte(ri.revPrefixHi)) {
		return false, nil
	}
	offset, length := cc.chunkRange()
	if length <= 0 {
		return false, nil
	}
	raw, err := rc.readRange(ctx, ri.shardPath, offset, length, stats)
	if err != nil {
		return true, err
	}
	vals, err := decodeStringColumnChunk(leaf, cc, raw, int(rg.numRows))
	if err != nil {
		return true, err
	}
	return s.emitMatchingSubdomains(ctx, ri, vals, seen, session, results, stats), nil
}

func (s *Source) emitMatchingSubdomains(
	ctx context.Context,
	ri routeInfo,
	vals []string,
	seen map[string]struct{},
	session *subscraping.Session,
	results chan<- subscraping.Result,
	stats *subscraping.Statistics,
) bool {
	maxResults := session.MaxResults
	for _, rv := range vals {
		if rv == "" || (rv != ri.revDomain && (rv < ri.revPrefixLo || rv >= ri.revPrefixHi)) {
			continue
		}
		dom := strings.TrimPrefix(reverseCodepoints(rv), "*.")
		if dom == "" {
			continue
		}
		for _, extracted := range session.Extractor.Extract(dom) {
			if extracted == "" {
				continue
			}
			if _, dup := seen[extracted]; dup {
				continue
			}
			seen[extracted] = struct{}{}

			select {
			case <-ctx.Done():
				return true
			case results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: extracted}:
				stats.Results++
			}
			if maxResults > 0 && stats.Results >= maxResults {
				return true
			}
		}
	}
	return false
}

// Name returns the name of the source.
func (s *Source) Name() string {
	return "ctq"
}

// IsDefault returns whether this source is enabled by default.
func (s *Source) IsDefault() bool {
	return true
}

// HasRecursiveSupport returns whether this source supports enumerating sub-zones.
func (s *Source) HasRecursiveSupport() bool {
	return true
}

// KeyRequirement indicates an optional Hugging Face token (also read from HF_TOKEN).
func (s *Source) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.OptionalKey
}

// NeedsKey returns false because miniopendata/tls-ct is publicly accessible without authentication.
func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == subscraping.RequiredKey
}

// AddApiKeys configures optional Hugging Face Bearer tokens.
func (s *Source) AddApiKeys(keys []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apiKeys = slices.Clone(keys)
}

// Statistics returns a snapshot of the most recently completed run.
func (s *Source) Statistics() subscraping.Statistics {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

func selectToken(apiKeys []string) string {
	for _, k := range apiKeys {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			return trimmed
		}
	}
	return strings.TrimSpace(os.Getenv("HF_TOKEN"))
}

type rangeClient struct {
	source     *Source
	session    *subscraping.Session
	httpClient *http.Client
	baseURL    string
	token      string
	useCache   bool
}

func (s *Source) newRangeClient(session *subscraping.Session, baseURL, token string) *rangeClient {
	var transport http.RoundTripper
	var timeout time.Duration
	useCache := true
	if session != nil && session.Client != nil {
		transport = session.Client.Transport
		timeout = session.Client.Timeout
		if transport != nil {
			if _, isStdTransport := transport.(*http.Transport); !isStdTransport {
				// Avoid cross-test cache pollution when tests supply a custom RoundTripper.
				useCache = false
			}
		}
	}
	if timeout <= 0 && session != nil && session.Timeout > 0 {
		timeout = time.Duration(session.Timeout) * time.Second
	}

	rc := &rangeClient{
		source:   s,
		session:  session,
		baseURL:  strings.TrimRight(baseURL, "/"),
		token:    token,
		useCache: useCache,
	}
	rc.httpClient = &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if len(via) > 0 {
				if rng := via[0].Header.Get("Range"); rng != "" && req.Header.Get("Range") == "" {
					req.Header.Set("Range", rng)
				}
				if req.URL.Host != via[0].URL.Host {
					req.Header.Del("Authorization")
				}
				if rc.useCache && strings.HasPrefix(via[0].URL.String(), rc.baseURL+"/") {
					rel := strings.TrimPrefix(via[0].URL.String(), rc.baseURL+"/")
					rc.recordRedirect(rel, req.URL.String())
				}
			}
			return nil
		},
	}
	return rc
}

func (rc *rangeClient) cacheKey(relPath string) string {
	return rc.baseURL + "|" + strings.TrimLeft(relPath, "/")
}

func (rc *rangeClient) targetURL(relPath string) (u string, sendToken bool) {
	clean := strings.TrimLeft(relPath, "/")
	rawURL := rc.baseURL + "/" + clean
	if !rc.useCache {
		return rawURL, rc.token != ""
	}
	rc.source.cacheMu.RLock()
	cr, ok := rc.source.redirects[rc.cacheKey(clean)]
	rc.source.cacheMu.RUnlock()
	if ok && time.Now().Before(cr.expiresAt) && cr.signedURL != "" {
		return cr.signedURL, false
	}
	return rawURL, rc.token != ""
}

func (rc *rangeClient) recordRedirect(relPath, signedURL string) {
	if signedURL == "" {
		return
	}
	exp := parseSignedExpiry(signedURL)
	rc.source.cacheMu.Lock()
	if rc.source.redirects == nil {
		rc.source.redirects = make(map[string]cachedRedirect)
	}
	rc.source.redirects[rc.cacheKey(relPath)] = cachedRedirect{
		signedURL: signedURL,
		expiresAt: exp,
	}
	rc.source.cacheMu.Unlock()
}

func (rc *rangeClient) evictRedirect(relPath string) {
	rc.source.cacheMu.Lock()
	delete(rc.source.redirects, rc.cacheKey(relPath))
	rc.source.cacheMu.Unlock()
}

func parseSignedExpiry(signedURL string) time.Time {
	def := time.Now().Add(8 * time.Minute)
	u, err := url.Parse(signedURL)
	if err != nil {
		return def
	}
	for _, key := range []string{"exp", "Expires", "X-Amz-Expires"} {
		if v := u.Query().Get(key); v != "" {
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 1_700_000_000 {
				t := time.Unix(sec-45, 0)
				if t.After(time.Now().Add(30 * time.Second)) {
					return t
				}
			}
		}
	}
	return def
}

func (rc *rangeClient) waitRateLimit(ctx context.Context) error {
	if rc.session == nil {
		return nil
	}
	sourceName, _ := ctx.Value(subscraping.CtxSourceArg).(string)
	if sourceName == "" {
		sourceName = "ctq"
	}
	if rc.session.RequestLimiter != nil {
		return rc.session.RequestLimiter.Wait(ctx, sourceName)
	}
	if rc.session.MultiRateLimiter != nil {
		return rc.session.MultiRateLimiter.Take(sourceName)
	}
	return nil
}

func (rc *rangeClient) doRangeRequest(ctx context.Context, relPath, rangeHeader string, stats *subscraping.Statistics) (*http.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		if err := rc.waitRateLimit(ctx); err != nil {
			return nil, err
		}
		target, sendAuth := rc.targetURL(relPath)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Range", rangeHeader)
		if sendAuth && rc.token != "" {
			req.Header.Set("Authorization", "Bearer "+rc.token)
		}

		stats.Requests++
		resp, err := rc.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		if rc.session != nil {
			subscraping.LimitResponseBody(resp, rc.session.MaxResponseBodySize)
		}

		// If a cached signed redirect URL expired, evict and retry once via the base URL.
		if (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) && rc.useCache && !sendAuth {
			rc.session.DiscardHTTPResponse(resp)
			rc.evictRedirect(relPath)
			continue
		}
		return resp, nil
	}
	return nil, fmt.Errorf("failed range request for %s after redirect refresh", relPath)
}

func (rc *rangeClient) loadCachedFooter(key string) *fileMetaData {
	if !rc.useCache {
		return nil
	}
	rc.source.cacheMu.RLock()
	defer rc.source.cacheMu.RUnlock()
	return rc.source.footers[key].meta
}

func (rc *rangeClient) storeCachedFooter(key string, meta *fileMetaData) {
	if !rc.useCache {
		return
	}
	rc.source.cacheMu.Lock()
	defer rc.source.cacheMu.Unlock()
	if rc.source.footers == nil {
		rc.source.footers = make(map[string]cachedFooter)
	}
	if len(rc.source.footers) >= maxRAMFooters {
		for k := range rc.source.footers {
			delete(rc.source.footers, k)
			break
		}
	}
	rc.source.footers[key] = cachedFooter{meta: meta}
}

func (rc *rangeClient) fetchFooterBytes(ctx context.Context, relPath string, stats *subscraping.Statistics) ([]byte, error) {
	resp, err := rc.doRangeRequest(ctx, relPath, fmt.Sprintf("bytes=-%d", footerPrefetchWindow), stats)
	if err != nil {
		return nil, err
	}
	body, rerr := io.ReadAll(resp.Body)
	rc.session.DiscardHTTPResponse(resp)
	if rerr != nil {
		return nil, rerr
	}
	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		return nil, &subscraping.StatusCodeError{StatusCode: resp.StatusCode, URL: rc.baseURL + "/" + relPath}
	}
	if len(body) < 12 {
		return nil, fmt.Errorf("short parquet footer response (%d B) on %s", len(body), relPath)
	}

	tail := body[len(body)-8:]
	if string(tail[4:8]) != "PAR1" {
		return nil, fmt.Errorf("invalid parquet magic on %s: %q", relPath, tail[4:8])
	}
	flen := int(binary.LittleEndian.Uint32(tail[0:4]))
	totalSz := parseContentRangeTotal(resp.Header.Get("Content-Range"))
	if totalSz <= 0 && resp.StatusCode == http.StatusOK {
		totalSz = int64(len(body))
	}
	if totalSz <= 0 || int64(flen)+12 > totalSz {
		return nil, fmt.Errorf("invalid footer length %d for total size %d on %s", flen, totalSz, relPath)
	}
	if flen+8 <= len(body) {
		return body[len(body)-8-flen : len(body)-8], nil
	}

	haveBytes := len(body) - 8
	needPrefix := flen - haveBytes
	prefix, err := rc.readRange(ctx, relPath, totalSz-8-int64(flen), int64(needPrefix), stats)
	if err != nil {
		return nil, err
	}
	footerBytes := make([]byte, flen)
	copy(footerBytes[:needPrefix], prefix)
	copy(footerBytes[needPrefix:], body[:haveBytes])
	return footerBytes, nil
}

func (rc *rangeClient) getFooter(ctx context.Context, relPath string, stats *subscraping.Statistics) (*fileMetaData, error) {
	key := rc.cacheKey(relPath)
	if meta := rc.loadCachedFooter(key); meta != nil {
		return meta, nil
	}
	footerBytes, err := rc.fetchFooterBytes(ctx, relPath, stats)
	if err != nil {
		return nil, err
	}
	meta, err := parseFileMetaData(footerBytes)
	if err != nil {
		return nil, fmt.Errorf("parse parquet footer %s: %w", relPath, err)
	}
	rc.storeCachedFooter(key, meta)
	return meta, nil
}

func (rc *rangeClient) readRange(ctx context.Context, relPath string, offset, length int64, stats *subscraping.Statistics) ([]byte, error) {
	if length <= 0 {
		return nil, nil
	}
	rangeHdr := fmt.Sprintf("bytes=%d-%d", offset, offset+length-1)
	resp, err := rc.doRangeRequest(ctx, relPath, rangeHdr, stats)
	if err != nil {
		return nil, err
	}
	defer rc.session.DiscardHTTPResponse(resp)

	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		return nil, &subscraping.StatusCodeError{StatusCode: resp.StatusCode, URL: rc.baseURL + "/" + relPath}
	}

	if resp.StatusCode == http.StatusOK {
		all, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		if offset+length > int64(len(all)) {
			return nil, fmt.Errorf("truncated full response (%d B) for range %d-%d on %s", len(all), offset, offset+length-1, relPath)
		}
		return all[offset : offset+length], nil
	}

	out := make([]byte, length)
	if _, err := io.ReadFull(resp.Body, out); err != nil {
		return nil, fmt.Errorf("short range read on %s: %w", relPath, err)
	}
	return out, nil
}

func parseContentRangeTotal(cr string) int64 {
	slash := strings.LastIndexByte(cr, '/')
	if slash < 0 {
		return -1
	}
	n, err := strconv.ParseInt(strings.TrimSpace(cr[slash+1:]), 10, 64)
	if err != nil {
		return -1
	}
	return n
}
