// Package ctq implements an opt-in passive source backed by the miniopendata/tls-ct
// Certificate Transparency Parquet dataset on Hugging Face.
package ctq

import (
	"bytes"
	"context"
	"errors"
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

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/format"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

const (
	defaultHFMainResolveURL = "https://huggingface.co/datasets/miniopendata/tls-ct/resolve/main"
	footerPrefetchWindow    = 1310720
	maxFull200Bytes         = 4 * 1024 * 1024
	maxColumnChunkBytes     = 32 * 1024 * 1024
	maxRAMShards            = 64
	userAgent               = "ctq/subfinder (miniopendata-tls-ct; +https://huggingface.co/datasets/miniopendata/tls-ct)"
)

type cachedShard struct {
	commit        string
	pinnedBaseURL string
	totalSize     int64
	tailStart     int64
	tailBuf       []byte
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
	shards    map[string]cachedShard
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

		ri, err := routeDomain(domain)
		if err != nil {
			results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
			stats.Errors++
			return
		}
		if ri.cleanDomain == "" {
			return
		}

		rc := s.newRangeClient(session, resolveBaseURL(), selectToken(apiKeys))
		shard, fromCache, finalURL, err := rc.getShardTail(ctx, ri.shardPath, &stats)
		if err != nil {
			results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
			stats.Errors++
			return
		}

		ra := &rangeReaderAt{
			ctx:       ctx,
			rc:        rc,
			baseURL:   shard.pinnedBaseURL,
			relPath:   ri.shardPath,
			stats:     &stats,
			totalSize: shard.totalSize,
			tailStart: shard.tailStart,
			tailBuf:   shard.tailBuf,
		}
		pf, err := parquet.OpenFile(
			ra,
			shard.totalSize,
			parquet.SkipMagicBytes(true),
			parquet.SkipPageIndex(true),
			parquet.SkipBloomFilters(true),
		)
		if err != nil {
			results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: fmt.Errorf("open parquet %s: %w", ri.shardPath, err)}
			stats.Errors++
			return
		}
		if !fromCache {
			rc.cacheShard(ri.shardPath, shard, finalURL)
		}

		revCol := findColumnIndex(pf.Schema(), "rev_domain")
		if revCol < 0 {
			results <- subscraping.Result{
				Source: s.Name(),
				Type:   subscraping.Error,
				Error:  fmt.Errorf("parquet shard %s lacks rev_domain column", ri.shardPath),
			}
			stats.Errors++
			return
		}

		seen := make(map[string]struct{})
		metaRGs := pf.Metadata().RowGroups
		rowGroups := pf.RowGroups()
		for rgIdx, rg := range rowGroups {
			if rgIdx >= len(metaRGs) {
				break
			}
			done, err := s.scanRowGroup(ctx, ra, ri, revCol, rg, metaRGs[rgIdx], seen, session, results, &stats)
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

func findColumnIndex(schema *parquet.Schema, name string) int {
	for i, path := range schema.Columns() {
		if len(path) == 1 && path[0] == name {
			return i
		}
	}
	return -1
}

func columnChunkRange(md format.ColumnMetaData) (int64, int64) {
	start := md.DataPageOffset
	if md.DictionaryPageOffset > 0 && md.DictionaryPageOffset < start {
		start = md.DictionaryPageOffset
	}
	return start, md.TotalCompressedSize
}

func zoneMapOverlapsRange(st format.Statistics, loKey, hiKeyExclusive []byte) bool {
	minB := st.MinValue
	if len(minB) == 0 {
		minB = st.Min
	}
	maxB := st.MaxValue
	if len(maxB) == 0 {
		maxB = st.Max
	}
	if len(minB) == 0 && len(maxB) == 0 {
		return true
	}
	if len(loKey) > 0 && len(maxB) > 0 && bytes.Compare(maxB, loKey) < 0 {
		return false
	}
	if len(hiKeyExclusive) > 0 && len(minB) > 0 && bytes.Compare(minB, hiKeyExclusive) >= 0 {
		return false
	}
	return true
}

func (s *Source) scanRowGroup(
	ctx context.Context,
	ra *rangeReaderAt,
	ri routeInfo,
	revCol int,
	rg parquet.RowGroup,
	rgMeta format.RowGroup,
	seen map[string]struct{},
	session *subscraping.Session,
	results chan<- subscraping.Result,
	stats *subscraping.Statistics,
) (bool, error) {
	if ctx.Err() != nil {
		return true, nil
	}
	if revCol >= len(rgMeta.Columns) || revCol >= len(rg.ColumnChunks()) {
		return false, nil
	}
	colMeta := rgMeta.Columns[revCol].MetaData
	if !zoneMapOverlapsRange(colMeta.Statistics, []byte(ri.revDomain), []byte(ri.revPrefixHi)) {
		return false, nil
	}

	offset, length := columnChunkRange(colMeta)
	if length <= 0 {
		return false, nil
	}
	if length > maxColumnChunkBytes {
		return true, fmt.Errorf("column chunk length %d exceeds limit %d", length, maxColumnChunkBytes)
	}
	if err := ra.prefetchChunk(offset, length); err != nil {
		return true, err
	}
	defer ra.clearChunk()

	pages := rg.ColumnChunks()[revCol].Pages()
	defer func() { _ = pages.Close() }()

	var valBuf [1024]parquet.Value
	for {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return true, err
		}
		vr := page.Values()
		for {
			n, rerr := vr.ReadValues(valBuf[:])
			if s.emitValues(ctx, ri, valBuf[:n], seen, session, results, stats) {
				return true, nil
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				return true, rerr
			}
		}
	}
}

func (s *Source) emitValues(
	ctx context.Context,
	ri routeInfo,
	vals []parquet.Value,
	seen map[string]struct{},
	session *subscraping.Session,
	results chan<- subscraping.Result,
	stats *subscraping.Statistics,
) bool {
	maxResults := session.MaxResults
	for _, v := range vals {
		if v.IsNull() {
			continue
		}
		rv := string(v.ByteArray())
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

// IsDefault returns false; ctq is opt-in.
func (s *Source) IsDefault() bool {
	return false
}

// HasRecursiveSupport returns whether this source supports enumerating sub-zones.
func (s *Source) HasRecursiveSupport() bool {
	return true
}

// KeyRequirement indicates an optional Hugging Face Bearer token.
func (s *Source) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.OptionalKey
}

// NeedsKey returns false because miniopendata/tls-ct is publicly accessible.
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
	return ""
}

type rangeReaderAt struct {
	ctx       context.Context
	rc        *rangeClient
	baseURL   string
	relPath   string
	stats     *subscraping.Statistics
	totalSize int64

	tailStart int64
	tailBuf   []byte

	chunkStart int64
	chunkBuf   []byte
}

func (ra *rangeReaderAt) prefetchChunk(offset, length int64) error {
	if offset < 0 || length <= 0 || offset > ra.totalSize-length {
		return fmt.Errorf("invalid column chunk range [%d, +%d) for size %d", offset, length, ra.totalSize)
	}
	if offset >= ra.tailStart && offset-ra.tailStart+length <= int64(len(ra.tailBuf)) {
		start := offset - ra.tailStart
		ra.chunkStart = offset
		ra.chunkBuf = ra.tailBuf[start : start+length]
		return nil
	}
	data, err := ra.rc.readRange(ra.ctx, ra.baseURL, ra.relPath, offset, length, ra.stats)
	if err != nil {
		return err
	}
	ra.chunkStart = offset
	ra.chunkBuf = data
	return nil
}

func (ra *rangeReaderAt) clearChunk() {
	ra.chunkStart = 0
	ra.chunkBuf = nil
}

func (ra *rangeReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= ra.totalSize {
		return 0, io.EOF
	}
	want := min(int64(len(p)), ra.totalSize-off)
	if want == 0 {
		return 0, nil
	}
	if len(ra.chunkBuf) > 0 && off >= ra.chunkStart && off+want <= ra.chunkStart+int64(len(ra.chunkBuf)) {
		n := copy(p[:want], ra.chunkBuf[off-ra.chunkStart:off-ra.chunkStart+want])
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
	if len(ra.tailBuf) > 0 && off >= ra.tailStart && off+want <= ra.tailStart+int64(len(ra.tailBuf)) {
		n := copy(p[:want], ra.tailBuf[off-ra.tailStart:off-ra.tailStart+want])
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
	data, err := ra.rc.readRange(ra.ctx, ra.baseURL, ra.relPath, off, want, ra.stats)
	if err != nil {
		return 0, err
	}
	n := copy(p, data)
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

type rangeClient struct {
	source     *Source
	session    *subscraping.Session
	httpClient *http.Client
	baseURL    string
	token      string
}

func (s *Source) newRangeClient(session *subscraping.Session, baseURL, token string) *rangeClient {
	var transport http.RoundTripper
	var timeout time.Duration
	if session != nil && session.Client != nil {
		transport = session.Client.Transport
		timeout = session.Client.Timeout
	}
	if timeout <= 0 && session != nil && session.Timeout > 0 {
		timeout = time.Duration(session.Timeout) * time.Second
	}

	rc := &rangeClient{
		source:  s,
		session: session,
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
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
				if req.Response != nil {
					if commit := sanitizeCommit(req.Response.Header.Get("X-Repo-Commit")); commit != "" {
						if holder, ok := req.Context().Value(commitCtxKey{}).(*string); ok && *holder == "" {
							*holder = commit
						}
					}
				}
				if originKey, ok := req.Context().Value(redirectKeyCtxKey{}).(string); ok && originKey != "" {
					rc.recordRedirect(originKey, req.URL.String())
				}
			}
			return nil
		},
	}
	return rc
}

type (
	commitCtxKey      struct{}
	redirectKeyCtxKey struct{}
)

func sanitizeCommit(raw string) string {
	c := strings.TrimSpace(raw)
	if len(c) < 7 || len(c) > 64 {
		return ""
	}
	for i := range len(c) {
		ch := c[i]
		isHex := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
		if !isHex {
			return ""
		}
	}
	return c
}

func pinBaseURLToCommit(baseURL, commit string) string {
	if commit == "" {
		return baseURL
	}
	if prefix, ok := strings.CutSuffix(baseURL, "/resolve/main"); ok {
		return prefix + "/resolve/" + commit
	}
	return baseURL
}

func cacheKey(baseURL, relPath string) string {
	return strings.TrimRight(baseURL, "/") + "|" + strings.TrimLeft(relPath, "/")
}

func (rc *rangeClient) targetURL(baseURL, relPath string) (u string, fromCache bool) {
	clean := strings.TrimLeft(relPath, "/")
	rawURL := strings.TrimRight(baseURL, "/") + "/" + clean
	rc.source.cacheMu.RLock()
	cr, ok := rc.source.redirects[cacheKey(baseURL, clean)]
	rc.source.cacheMu.RUnlock()
	if ok && time.Now().Before(cr.expiresAt) && cr.signedURL != "" {
		return cr.signedURL, true
	}
	return rawURL, false
}

func (rc *rangeClient) recordRedirect(key, signedURL string) {
	if signedURL == "" {
		return
	}
	exp := parseSignedExpiry(signedURL)
	rc.source.cacheMu.Lock()
	if rc.source.redirects == nil {
		rc.source.redirects = make(map[string]cachedRedirect)
	}
	rc.source.redirects[key] = cachedRedirect{
		signedURL: signedURL,
		expiresAt: exp,
	}
	rc.source.cacheMu.Unlock()
}

func (rc *rangeClient) evictRedirect(key string) {
	rc.source.cacheMu.Lock()
	delete(rc.source.redirects, key)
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

func (rc *rangeClient) doRangeRequest(ctx context.Context, baseURL, relPath, rangeHeader string, stats *subscraping.Statistics) (*http.Response, string, error) {
	key := cacheKey(baseURL, relPath)
	for range 2 {
		if err := rc.waitRateLimit(ctx); err != nil {
			return nil, "", err
		}
		target, fromCache := rc.targetURL(baseURL, relPath)
		var commit string
		reqCtx := context.WithValue(ctx, commitCtxKey{}, &commit)
		if !fromCache {
			reqCtx = context.WithValue(reqCtx, redirectKeyCtxKey{}, key)
		}
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Range", rangeHeader)
		if !fromCache && rc.token != "" {
			req.Header.Set("Authorization", "Bearer "+rc.token)
		}

		stats.Requests++
		resp, err := rc.httpClient.Do(req)
		if err != nil {
			return nil, "", err
		}
		if rc.session != nil {
			subscraping.LimitResponseBody(resp, rc.session.MaxResponseBodySize)
		}
		if commit == "" {
			commit = sanitizeCommit(resp.Header.Get("X-Repo-Commit"))
		}

		if (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) && fromCache {
			rc.session.DiscardHTTPResponse(resp)
			rc.evictRedirect(key)
			continue
		}
		return resp, commit, nil
	}
	return nil, "", fmt.Errorf("failed range request for %s after redirect refresh", relPath)
}

func (rc *rangeClient) loadCachedShard(key string) (cachedShard, bool) {
	rc.source.cacheMu.RLock()
	defer rc.source.cacheMu.RUnlock()
	cs, ok := rc.source.shards[key]
	return cs, ok
}

func (rc *rangeClient) storeCachedShard(key string, cs cachedShard) {
	rc.source.cacheMu.Lock()
	defer rc.source.cacheMu.Unlock()
	if rc.source.shards == nil {
		rc.source.shards = make(map[string]cachedShard)
	}
	if len(rc.source.shards) >= maxRAMShards {
		for k := range rc.source.shards {
			delete(rc.source.shards, k)
			break
		}
	}
	rc.source.shards[key] = cs
}

func (rc *rangeClient) cacheShard(relPath string, cs cachedShard, finalURL string) {
	key := cacheKey(rc.baseURL, relPath)
	rc.storeCachedShard(key, cs)
	if cs.pinnedBaseURL != rc.baseURL {
		pinnedKey := cacheKey(cs.pinnedBaseURL, relPath)
		rc.storeCachedShard(pinnedKey, cs)
		rawURL := strings.TrimRight(rc.baseURL, "/") + "/" + strings.TrimLeft(relPath, "/")
		if finalURL != "" && finalURL != rawURL {
			rc.recordRedirect(pinnedKey, finalURL)
		}
	}
}

func (rc *rangeClient) getShardTail(ctx context.Context, relPath string, stats *subscraping.Statistics) (cachedShard, bool, string, error) {
	key := cacheKey(rc.baseURL, relPath)
	if cs, ok := rc.loadCachedShard(key); ok {
		return cs, true, "", nil
	}

	resp, commit, err := rc.doRangeRequest(ctx, rc.baseURL, relPath, fmt.Sprintf("bytes=-%d", footerPrefetchWindow), stats)
	if err != nil {
		return cachedShard{}, false, "", err
	}
	closeOnly := false
	defer func() {
		if closeOnly {
			_ = resp.Body.Close()
			return
		}
		rc.session.DiscardHTTPResponse(resp)
	}()

	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		return cachedShard{}, false, "", &subscraping.StatusCodeError{StatusCode: resp.StatusCode, URL: rc.baseURL + "/" + relPath}
	}

	maxRead := int64(footerPrefetchWindow)
	if resp.StatusCode == http.StatusOK {
		maxRead = maxFull200Bytes
	}
	body, err := readBounded(resp.Body, maxRead)
	if err != nil {
		closeOnly = true
		return cachedShard{}, false, "", fmt.Errorf("read footer tail on %s: %w", relPath, err)
	}
	if len(body) < 12 {
		return cachedShard{}, false, "", fmt.Errorf("short parquet footer response (%d B) on %s", len(body), relPath)
	}

	var totalSz, tailStart int64
	if resp.StatusCode == http.StatusPartialContent {
		start, end, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
		if !ok || end != total-1 || end-start+1 != int64(len(body)) {
			return cachedShard{}, false, "", fmt.Errorf("invalid Content-Range %q on %s", resp.Header.Get("Content-Range"), relPath)
		}
		totalSz = total
		tailStart = start
	} else {
		totalSz = int64(len(body))
		tailStart = 0
	}

	var finalURL string
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	cs := cachedShard{
		commit:        commit,
		pinnedBaseURL: pinBaseURLToCommit(rc.baseURL, commit),
		totalSize:     totalSz,
		tailStart:     tailStart,
		tailBuf:       body,
	}
	return cs, false, finalURL, nil
}

func (rc *rangeClient) readRange(ctx context.Context, baseURL, relPath string, offset, length int64, stats *subscraping.Statistics) ([]byte, error) {
	if length <= 0 {
		return nil, nil
	}
	endWant := offset + length - 1
	rangeHdr := fmt.Sprintf("bytes=%d-%d", offset, endWant)
	resp, _, err := rc.doRangeRequest(ctx, baseURL, relPath, rangeHdr, stats)
	if err != nil {
		return nil, err
	}
	closeOnly := false
	defer func() {
		if closeOnly {
			_ = resp.Body.Close()
			return
		}
		rc.session.DiscardHTTPResponse(resp)
	}()

	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		return nil, &subscraping.StatusCodeError{StatusCode: resp.StatusCode, URL: baseURL + "/" + relPath}
	}

	if resp.StatusCode == http.StatusOK {
		if offset+length > maxFull200Bytes {
			closeOnly = true
			return nil, fmt.Errorf("server ignored Range header for %s (HTTP 200)", relPath)
		}
		all, err := readBounded(resp.Body, maxFull200Bytes)
		if err != nil {
			closeOnly = true
			return nil, fmt.Errorf("server ignored Range header for %s: %w", relPath, err)
		}
		if offset+length > int64(len(all)) {
			return nil, fmt.Errorf("truncated full response (%d B) for range %d-%d on %s", len(all), offset, endWant, relPath)
		}
		return all[offset : offset+length], nil
	}

	start, end, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
	if !ok || start != offset || end != endWant || end >= total {
		closeOnly = true
		return nil, fmt.Errorf("unexpected Content-Range %q for range %d-%d on %s", resp.Header.Get("Content-Range"), offset, endWant, relPath)
	}

	out := make([]byte, length)
	if _, err := io.ReadFull(resp.Body, out); err != nil {
		closeOnly = true
		return nil, fmt.Errorf("short range read on %s: %w", relPath, err)
	}
	return out, nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response body exceeds limit of %d bytes", limit)
	}
	return data, nil
}

func parseContentRange(cr string) (start, end, total int64, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(cr), "bytes ")
	if !found {
		return 0, 0, 0, false
	}
	span, totalStr, found := strings.Cut(rest, "/")
	if !found {
		return 0, 0, 0, false
	}
	startStr, endStr, found := strings.Cut(span, "-")
	if !found {
		return 0, 0, 0, false
	}
	s, err1 := strconv.ParseInt(strings.TrimSpace(startStr), 10, 64)
	e, err2 := strconv.ParseInt(strings.TrimSpace(endStr), 10, 64)
	t, err3 := strconv.ParseInt(strings.TrimSpace(totalStr), 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || s < 0 || e < s || t <= e {
		return 0, 0, 0, false
	}
	return s, e, t, true
}
