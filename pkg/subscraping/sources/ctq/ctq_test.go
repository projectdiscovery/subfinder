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

	"github.com/klauspost/compress/zstd"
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
			wantShard:   routeDomain("www.example.com").shardID,
		},
		{
			input:       "*.API.Example.COM.",
			wantClean:   "api.example.com",
			wantRev:     "moc.elpmaxe.ipa",
			wantRootKey: "moc.elpmaxe",
			wantShard:   routeDomain("example.com").shardID,
		},
		{
			input:       "%.sub.example.com",
			wantClean:   "sub.example.com",
			wantRev:     "moc.elpmaxe.bus",
			wantRootKey: "moc.elpmaxe",
			wantShard:   routeDomain("example.com").shardID,
		},
		{
			input:       "localhost",
			wantClean:   "localhost",
			wantRev:     "tsohlacol",
			wantRootKey: "tsohlacol.",
			wantShard:   routeDomain("localhost").shardID,
		},
	}

	for _, tc := range tests {
		ri := routeDomain(tc.input)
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
	assert.True(t, source.IsDefault())
	assert.True(t, source.HasRecursiveSupport())
	assert.Equal(t, subscraping.OptionalKey, source.KeyRequirement())
	assert.False(t, source.NeedsKey())
}

// --- Minimal Parquet fixture writer for offline end-to-end tests ---

type thriftWriter struct {
	buf bytes.Buffer
}

func (w *thriftWriter) writeVarint(v uint64) {
	for v >= 0x80 {
		w.buf.WriteByte(byte(v) | 0x80)
		v >>= 7
	}
	w.buf.WriteByte(byte(v))
}

func (w *thriftWriter) writeZigZag32(v int32) {
	u := uint32((v << 1) ^ (v >> 31))
	w.writeVarint(uint64(u))
}

func (w *thriftWriter) writeZigZag64(v int64) {
	u := uint64((v << 1) ^ (v >> 63))
	w.writeVarint(u)
}

func (w *thriftWriter) writeFieldHeader(lastID, fid int16, ttype byte) int16 {
	delta := fid - lastID
	if delta > 0 && delta <= 15 {
		w.buf.WriteByte(byte(delta<<4) | (ttype & 0x0f))
	} else {
		w.buf.WriteByte(ttype & 0x0f)
		w.writeZigZag32(int32(fid))
	}
	return fid
}

func (w *thriftWriter) writeStop() {
	w.buf.WriteByte(0)
}

func (w *thriftWriter) writeListHeader(count int, elemType byte) {
	if count < 15 {
		w.buf.WriteByte(byte(count<<4) | (elemType & 0x0f))
	} else {
		w.buf.WriteByte(0xf0 | (elemType & 0x0f))
		w.writeVarint(uint64(count))
	}
}

func (w *thriftWriter) writeBytes(b []byte) {
	w.writeVarint(uint64(len(b)))
	w.buf.Write(b)
}

func (w *thriftWriter) writeString(s string) {
	w.writeBytes([]byte(s))
}

// buildTestParquet builds a valid Parquet file with a single REQUIRED BYTE_ARRAY
// column "rev_domain" split across rowGroups, compressed with Zstd or Uncompressed.
func buildTestParquet(t *testing.T, rowGroups [][]string, useZstd bool) []byte {
	t.Helper()

	var file bytes.Buffer
	file.WriteString("PAR1")

	var enc *zstd.Encoder
	codec := codecUncompressed
	if useZstd {
		var err error
		enc, err = zstd.NewWriter(nil)
		require.NoError(t, err)
		defer func() { _ = enc.Close() }()
		codec = codecZstd
	}

	type rgInfo struct {
		offset         int64
		compressedSize int64
		numRows        int64
		minVal         []byte
		maxVal         []byte
	}
	var rgs []rgInfo

	for _, rows := range rowGroups {
		var plain bytes.Buffer
		var minV, maxV string
		for i, r := range rows {
			var lenBuf [4]byte
			binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(r)))
			plain.Write(lenBuf[:])
			plain.WriteString(r)
			if i == 0 || r < minV {
				minV = r
			}
			if i == 0 || r > maxV {
				maxV = r
			}
		}

		uncomp := plain.Bytes()
		payload := uncomp
		if useZstd {
			payload = enc.EncodeAll(uncomp, nil)
		}

		var ph thriftWriter
		var last int16
		last = ph.writeFieldHeader(last, 1, 5) // type = DATA_PAGE
		ph.writeZigZag32(pageData)
		last = ph.writeFieldHeader(last, 2, 5) // uncompressed_page_size
		ph.writeZigZag32(int32(len(uncomp)))
		last = ph.writeFieldHeader(last, 3, 5) // compressed_page_size
		ph.writeZigZag32(int32(len(payload)))
		_ = ph.writeFieldHeader(last, 5, 12) // data_page_header
		{
			var l2 int16
			l2 = ph.writeFieldHeader(l2, 1, 5) // num_values
			ph.writeZigZag32(int32(len(rows)))
			_ = ph.writeFieldHeader(l2, 2, 5) // encoding = PLAIN
			ph.writeZigZag32(encPlain)
			ph.writeStop()
		}
		ph.writeStop()

		off := int64(file.Len())
		file.Write(ph.buf.Bytes())
		file.Write(payload)
		compSz := int64(file.Len()) - off

		rgs = append(rgs, rgInfo{
			offset:         off,
			compressedSize: compSz,
			numRows:        int64(len(rows)),
			minVal:         []byte(minV),
			maxVal:         []byte(maxV),
		})
	}

	var md thriftWriter
	var last int16
	last = md.writeFieldHeader(last, 1, 5) // version
	md.writeZigZag32(1)
	last = md.writeFieldHeader(last, 2, 9) // schema (list<SchemaElement>)
	md.writeListHeader(2, 12)
	// Root SchemaElement
	{
		var l2 int16
		l2 = md.writeFieldHeader(l2, 4, 8) // name
		md.writeString("schema")
		_ = md.writeFieldHeader(l2, 5, 5) // num_children
		md.writeZigZag32(1)
		md.writeStop()
	}
	// Leaf SchemaElement: rev_domain (REQUIRED BYTE_ARRAY)
	{
		var l2 int16
		l2 = md.writeFieldHeader(l2, 1, 5) // type = BYTE_ARRAY
		md.writeZigZag32(typeByteArray)
		l2 = md.writeFieldHeader(l2, 3, 5) // repetition_type = REQUIRED (0)
		md.writeZigZag32(0)
		_ = md.writeFieldHeader(l2, 4, 8) // name
		md.writeString("rev_domain")
		md.writeStop()
	}

	_ = md.writeFieldHeader(last, 4, 9) // row_groups (list<RowGroup>)
	md.writeListHeader(len(rgs), 12)
	for _, rg := range rgs {
		var l2 int16
		l2 = md.writeFieldHeader(l2, 1, 9) // columns
		md.writeListHeader(1, 12)
		{
			var l3 int16
			_ = md.writeFieldHeader(l3, 3, 12) // meta_data
			{
				var l4 int16
				l4 = md.writeFieldHeader(l4, 4, 5) // codec
				md.writeZigZag32(codec)
				l4 = md.writeFieldHeader(l4, 5, 6) // num_values
				md.writeZigZag64(rg.numRows)
				l4 = md.writeFieldHeader(l4, 7, 6) // total_compressed_size
				md.writeZigZag64(rg.compressedSize)
				l4 = md.writeFieldHeader(l4, 9, 6) // data_page_offset
				md.writeZigZag64(rg.offset)
				_ = md.writeFieldHeader(l4, 12, 12) // statistics
				{
					var l5 int16
					l5 = md.writeFieldHeader(l5, 5, 8) // max_value
					md.writeBytes(rg.maxVal)
					_ = md.writeFieldHeader(l5, 6, 8) // min_value
					md.writeBytes(rg.minVal)
					md.writeStop()
				}
				md.writeStop()
			}
			md.writeStop()
		}
		_ = md.writeFieldHeader(l2, 3, 6) // num_rows
		md.writeZigZag64(rg.numRows)
		md.writeStop()
	}
	md.writeStop()

	footerBytes := md.buf.Bytes()
	file.Write(footerBytes)

	var flen [4]byte
	binary.LittleEndian.PutUint32(flen[:], uint32(len(footerBytes)))
	file.Write(flen[:])
	file.WriteString("PAR1")
	return file.Bytes()
}

func serveParquetRange(data []byte, req *http.Request) *http.Response {
	hdr := make(http.Header)
	rng := req.Header.Get("Range")
	total := len(data)

	if strings.HasPrefix(rng, "bytes=-") {
		n, err := strconv.Atoi(strings.TrimPrefix(rng, "bytes=-"))
		if err == nil && n > 0 {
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
	// RG0: strictly before "moc.elpmaxe" -> pruned!
	// RG1: overlaps "moc.elpmaxe" (contains apex, subs, wildcard, duplicate, and unrelated sibling) -> scanned!
	// RG2: strictly after "moc.elpmaxe/" -> pruned!
	pqBytes := buildTestParquet(t, [][]string{
		{"moc.aaaaa", "moc.bbbbb"},
		{
			"moc.elpmaxe",
			"moc.elpmaxe.ipa",
			"moc.elpmaxe.ipa.*",
			"moc.elpmaxe.ipa", // duplicate
			"moc.elpmaxe.ipa.1v",
			"moc.elpmaxe2.other", // must NOT match example.com
		},
		{"moc.zzzzz.foo"},
	}, true)

	wantPath := "/" + routeDomain("example.com").shardPath
	var reqCount atomic.Int32

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		reqCount.Add(1)
		assert.True(t, strings.HasSuffix(req.URL.Path, wantPath), "unexpected path: %s", req.URL.Path)
		return serveParquetRange(pqBytes, req), nil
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
	// Exactly 2 requests: 1 footer prefetch + 1 overlapping RowGroup (RG0 and RG2 pruned!)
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
	}, false)

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return serveParquetRange(pqBytes, req), nil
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
		{
			"moc.elpmaxe.a",
			"moc.elpmaxe.b",
			"moc.elpmaxe.c",
		},
	}, false)

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return serveParquetRange(pqBytes, req), nil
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

func TestSource_OptionalBearerAndCrossHostRedirect(t *testing.T) {
	pqBytes := buildTestParquet(t, [][]string{
		{"moc.elpmaxe.bus"},
	}, true)

	// CDN server (different host/port) must NOT receive Authorization header, MUST receive Range header.
	var cdnGotAuth atomic.Bool
	var cdnGotRange atomic.Bool
	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			cdnGotAuth.Store(true)
		}
		if r.Header.Get("Range") != "" {
			cdnGotRange.Store(true)
		}
		resp := serveParquetRange(pqBytes, r)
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

	// HF Hub server redirects to CDN and checks that it received the Bearer token.
	var hubGotAuth atomic.Bool
	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer hf_test_secret_token" {
			hubGotAuth.Store(true)
		}
		http.Redirect(w, r, cdnSrv.URL+"/signed-blob?exp="+strconv.FormatInt(time.Now().Add(10*time.Minute).Unix(), 10), http.StatusFound)
	}))
	defer hubSrv.Close()

	t.Setenv("HF_ENDPOINT", hubSrv.URL)

	source := &Source{}
	source.AddApiKeys([]string{"hf_test_secret_token"})

	extractor, err := subscraping.NewSubdomainExtractor("example.com")
	require.NoError(t, err)
	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{Key: "ctq", IsUnlimited: true})
	require.NoError(t, err)
	defer mrl.Stop()

	session := &subscraping.Session{
		Client:           &http.Client{Transport: http.DefaultTransport, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
		Extractor:        extractor,
		Timeout:          5,
	}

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

func TestDecodeRLEBitPacked(t *testing.T) {
	// RLE run: header=(4<<1)|0 = 8, value=0x03 (1 byte for bitWidth=2)
	got, err := decodeRLEBitPacked([]byte{8, 3}, 2, 4)
	require.NoError(t, err)
	assert.Equal(t, []uint32{3, 3, 3, 3}, got)

	// Bit-packed run: 1 group of 8 2-bit values [0,1,2,3,3,2,1,0]
	// header=(1<<1)|1 = 3; byte0 = 0|(1<<2)|(2<<4)|(3<<6) = 0xe4; byte1 = 3|(2<<2)|(1<<4)|(0<<6) = 0x1b
	got, err = decodeRLEBitPacked([]byte{3, 0xe4, 0x1b}, 2, 8)
	require.NoError(t, err)
	assert.Equal(t, []uint32{0, 1, 2, 3, 3, 2, 1, 0}, got)

	// Hybrid: RLE(2x value 1) + Bit-Packed(8 values, truncated to count=5)
	got, err = decodeRLEBitPacked([]byte{4, 1, 3, 0xe4, 0x1b}, 2, 5)
	require.NoError(t, err)
	assert.Equal(t, []uint32{1, 1, 0, 1, 2}, got)

	// Zero bitWidth returns zero slice without reading input
	got, err = decodeRLEBitPacked(nil, 0, 3)
	require.NoError(t, err)
	assert.Equal(t, []uint32{0, 0, 0}, got)

	// Truncated RLE value returns error
	_, err = decodeRLEBitPacked([]byte{4}, 2, 2)
	assert.Error(t, err)
}

func TestDecodeDictionaryColumnChunk(t *testing.T) {
	enc, err := zstd.NewWriter(nil)
	require.NoError(t, err)
	defer func() { _ = enc.Close() }()

	// Dictionary page with 2 entries: "moc.elpmaxe.a", "moc.elpmaxe.b"
	var dictPlain bytes.Buffer
	for _, s := range []string{"moc.elpmaxe.a", "moc.elpmaxe.b"} {
		var lb [4]byte
		binary.LittleEndian.PutUint32(lb[:], uint32(len(s)))
		dictPlain.Write(lb[:])
		dictPlain.WriteString(s)
	}
	dictComp := enc.EncodeAll(dictPlain.Bytes(), nil)

	var dph thriftWriter
	var l int16
	l = dph.writeFieldHeader(l, 1, 5)
	dph.writeZigZag32(pageDictionary)
	l = dph.writeFieldHeader(l, 2, 5)
	dph.writeZigZag32(int32(dictPlain.Len()))
	l = dph.writeFieldHeader(l, 3, 5)
	dph.writeZigZag32(int32(len(dictComp)))
	_ = dph.writeFieldHeader(l, 7, 12)
	{
		var l2 int16
		_ = dph.writeFieldHeader(l2, 1, 5)
		dph.writeZigZag32(2)
		dph.writeStop()
	}
	dph.writeStop()

	// Data page (OPTIONAL maxDef=1): 3 rows -> [present(idx 1), NULL, present(idx 0)]
	// defLevels (bitWidth=1): bit-packed 1 group = [1,0,1,0,0,0,0,0] -> header=3, byte=0b00000101=0x05
	// dict indices (bitWidth=1): byte0=bitWidth(1), bit-packed 1 group = [1,0,...] -> header=3, byte=0x01
	var dataUncomp bytes.Buffer
	var dlLen [4]byte
	binary.LittleEndian.PutUint32(dlLen[:], 2)
	dataUncomp.Write(dlLen[:])
	dataUncomp.Write([]byte{3, 0x05})
	dataUncomp.Write([]byte{1, 3, 0x01})
	dataComp := enc.EncodeAll(dataUncomp.Bytes(), nil)

	var ph thriftWriter
	l = 0
	l = ph.writeFieldHeader(l, 1, 5)
	ph.writeZigZag32(pageData)
	l = ph.writeFieldHeader(l, 2, 5)
	ph.writeZigZag32(int32(dataUncomp.Len()))
	l = ph.writeFieldHeader(l, 3, 5)
	ph.writeZigZag32(int32(len(dataComp)))
	_ = ph.writeFieldHeader(l, 5, 12)
	{
		var l2 int16
		l2 = ph.writeFieldHeader(l2, 1, 5)
		ph.writeZigZag32(3)
		_ = ph.writeFieldHeader(l2, 2, 5)
		ph.writeZigZag32(encRLEDict)
		ph.writeStop()
	}
	ph.writeStop()

	var chunk bytes.Buffer
	chunk.Write(dph.buf.Bytes())
	chunk.Write(dictComp)
	chunk.Write(ph.buf.Bytes())
	chunk.Write(dataComp)

	leaf := leafColumn{path: "rev_domain", physType: typeByteArray, maxDef: 1}
	cc := columnChunkMeta{codec: codecZstd, numValues: 3}
	vals, err := decodeStringColumnChunk(leaf, cc, chunk.Bytes(), 3)
	require.NoError(t, err)
	assert.Equal(t, []string{"moc.elpmaxe.b", "", "moc.elpmaxe.a"}, vals)
}
