package ctq

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const (
	typeByteArray     int32 = 6
	repOptional       int32 = 1
	repRepeated       int32 = 2
	encPlain          int32 = 0
	encPlainDict      int32 = 2
	encRLEDict        int32 = 8
	codecUncompressed int32 = 0
	codecZstd         int32 = 6
	pageData          int32 = 0
	pageDictionary    int32 = 2
	pageDataV2        int32 = 3
)

type schemaElement struct {
	physType       int32
	hasType        bool
	repetitionType int32
	hasRepetition  bool
	name           string
	numChildren    int32
}

type leafColumn struct {
	path     string
	physType int32
	maxDef   int
	maxRep   int
}

type statistics struct {
	maxDeprecated, minDeprecated []byte
	maxValue, minValue           []byte
}

func (s statistics) min() []byte {
	if len(s.minValue) > 0 {
		return s.minValue
	}
	return s.minDeprecated
}

func (s statistics) max() []byte {
	if len(s.maxValue) > 0 {
		return s.maxValue
	}
	return s.maxDeprecated
}

type columnChunkMeta struct {
	codec                int32
	numValues            int64
	totalCompressedSize  int64
	dataPageOffset       int64
	dictionaryPageOffset int64
	hasDictionaryOffset  bool
	stats                statistics
}

func (c columnChunkMeta) chunkRange() (int64, int64) {
	start := c.dataPageOffset
	if c.hasDictionaryOffset && c.dictionaryPageOffset > 0 && c.dictionaryPageOffset < start {
		start = c.dictionaryPageOffset
	}
	return start, c.totalCompressedSize
}

type rowGroupMeta struct {
	columns []columnChunkMeta
	numRows int64
}

type fileMetaData struct {
	rowGroups  []rowGroupMeta
	leaves     []leafColumn
	leafByPath map[string]int
}

type pageHeader struct {
	pageType, uncompSize, compSize int32
	numValues, encoding            int32
	dictNumValues                  int32
	isV2, v2IsCompressed           bool
	v2DefByteLen, v2RepByteLen     int32
}

// thriftReader implements a minimal Apache Thrift Compact Protocol reader.
type thriftReader struct {
	buf []byte
	pos int
}

func (r *thriftReader) readByte() (byte, error) {
	if r.pos >= len(r.buf) {
		return 0, fmt.Errorf("thrift EOF at %d", r.pos)
	}
	b := r.buf[r.pos]
	r.pos++
	return b, nil
}

func (r *thriftReader) readVarint() (uint64, error) {
	var res uint64
	for shift := uint(0); shift < 64; shift += 7 {
		b, err := r.readByte()
		if err != nil {
			return 0, err
		}
		res |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return res, nil
		}
	}
	return 0, fmt.Errorf("thrift varint overflow")
}

func (r *thriftReader) readZZ32() (int32, error) {
	v, err := r.readVarint()
	u := uint32(v)
	return int32((u >> 1) ^ uint32(-(int32(u & 1)))), err
}

func (r *thriftReader) readZZ64() (int64, error) {
	v, err := r.readVarint()
	return int64((v >> 1) ^ uint64(-(int64(v & 1)))), err
}

func (r *thriftReader) readBytes() ([]byte, error) {
	lnU, err := r.readVarint()
	if err != nil {
		return nil, err
	}
	ln := int(lnU)
	if ln < 0 || r.pos+ln > len(r.buf) {
		return nil, fmt.Errorf("thrift binary len %d out of bounds", ln)
	}
	out := append([]byte(nil), r.buf[r.pos:r.pos+ln]...)
	r.pos += ln
	return out, nil
}

func (r *thriftReader) readListHeader() (int, byte, error) {
	b, err := r.readByte()
	if err != nil {
		return 0, 0, err
	}
	sz := int((b >> 4) & 0x0f)
	if sz == 15 {
		v, err := r.readVarint()
		if err != nil {
			return 0, 0, err
		}
		sz = int(v)
	}
	return sz, b & 0x0f, nil
}

// readStruct iterates over Thrift Compact struct fields, invoking fn for each field.
// Unhandled fields are skipped automatically when fn returns (false, nil).
func (r *thriftReader) readStruct(fn func(fid int16, ft byte) (handled bool, err error)) error {
	var last int16
	for {
		hdr, err := r.readByte()
		if err != nil {
			return err
		}
		if hdr == 0 {
			return nil
		}
		delta, ft := int16((hdr>>4)&0x0f), hdr&0x0f
		var fid int16
		if delta == 0 {
			z, err := r.readZZ32()
			if err != nil {
				return err
			}
			fid = int16(z)
		} else {
			fid = last + delta
		}
		last = fid
		handled, err := fn(fid, ft)
		if err != nil {
			return err
		}
		if !handled {
			if err := r.skipValue(ft, 0); err != nil {
				return err
			}
		}
	}
}

func (r *thriftReader) skipValue(ttype byte, depth int) error {
	if depth > 32 {
		return fmt.Errorf("thrift skip depth exceeded")
	}
	switch ttype {
	case 1, 2:
		return nil
	case 3:
		_, err := r.readByte()
		return err
	case 4, 5, 6:
		_, err := r.readVarint()
		return err
	case 7, 13:
		n := 8
		if ttype == 13 {
			n = 16
		}
		if r.pos+n > len(r.buf) {
			return fmt.Errorf("thrift skip fixed EOF")
		}
		r.pos += n
		return nil
	case 8:
		lnU, err := r.readVarint()
		if err != nil {
			return err
		}
		if ln := int(lnU); ln < 0 || r.pos+ln > len(r.buf) {
			return fmt.Errorf("thrift skip binary EOF")
		} else {
			r.pos += ln
		}
		return nil
	case 9, 10:
		cnt, et, err := r.readListHeader()
		if err != nil {
			return err
		}
		for range cnt {
			if err := r.skipValue(et, depth+1); err != nil {
				return err
			}
		}
		return nil
	case 11:
		cntU, err := r.readVarint()
		if err != nil || cntU == 0 {
			return err
		}
		kv, err := r.readByte()
		if err != nil {
			return err
		}
		kt, vt := (kv>>4)&0x0f, kv&0x0f
		for range int(cntU) {
			if err := r.skipValue(kt, depth+1); err != nil {
				return err
			}
			if err := r.skipValue(vt, depth+1); err != nil {
				return err
			}
		}
		return nil
	case 12:
		return r.readStruct(func(_ int16, ft byte) (bool, error) {
			return true, r.skipValue(ft, depth+1)
		})
	default:
		return fmt.Errorf("unknown thrift compact type %d", ttype)
	}
}

func parseFileMetaData(raw []byte) (*fileMetaData, error) {
	r := &thriftReader{buf: raw}
	md := &fileMetaData{leafByPath: make(map[string]int)}
	var schema []schemaElement

	err := r.readStruct(func(fid int16, ft byte) (bool, error) {
		switch {
		case fid == 2 && ft == 9: // schema
			cnt, _, err := r.readListHeader()
			if err != nil {
				return true, err
			}
			schema = make([]schemaElement, cnt)
			for i := range cnt {
				se := &schema[i]
				if err := r.readStruct(func(f int16, t byte) (bool, error) {
					switch {
					case f == 1 && t == 5:
						v, e := r.readZZ32()
						se.physType, se.hasType = v, true
						return true, e
					case f == 3 && t == 5:
						v, e := r.readZZ32()
						se.repetitionType, se.hasRepetition = v, true
						return true, e
					case f == 4 && t == 8:
						b, e := r.readBytes()
						se.name = string(b)
						return true, e
					case f == 5 && t == 5:
						v, e := r.readZZ32()
						se.numChildren = v
						return true, e
					}
					return false, nil
				}); err != nil {
					return true, err
				}
			}
			return true, nil

		case fid == 4 && ft == 9: // row_groups
			cnt, _, err := r.readListHeader()
			if err != nil {
				return true, err
			}
			md.rowGroups = make([]rowGroupMeta, cnt)
			for i := range cnt {
				if err := parseRowGroup(r, &md.rowGroups[i]); err != nil {
					return true, err
				}
			}
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	buildSchemaLeaves(md, schema)
	return md, nil
}

func parseRowGroup(r *thriftReader, rg *rowGroupMeta) error {
	return r.readStruct(func(fid int16, ft byte) (bool, error) {
		switch {
		case fid == 1 && ft == 9: // columns
			cnt, _, err := r.readListHeader()
			if err != nil {
				return true, err
			}
			rg.columns = make([]columnChunkMeta, cnt)
			for i := range cnt {
				cc := &rg.columns[i]
				if err := r.readStruct(func(cf int16, ct byte) (bool, error) {
					if cf == 3 && ct == 12 { // meta_data
						return true, parseColumnMetaData(r, cc)
					}
					return false, nil
				}); err != nil {
					return true, err
				}
			}
			return true, nil
		case fid == 3 && ft == 6: // num_rows
			v, err := r.readZZ64()
			rg.numRows = v
			return true, err
		}
		return false, nil
	})
}

func parseColumnMetaData(r *thriftReader, cc *columnChunkMeta) error {
	return r.readStruct(func(fid int16, ft byte) (bool, error) {
		switch {
		case fid == 4 && ft == 5:
			v, e := r.readZZ32()
			cc.codec = v
			return true, e
		case fid == 5 && ft == 6:
			v, e := r.readZZ64()
			cc.numValues = v
			return true, e
		case fid == 7 && ft == 6:
			v, e := r.readZZ64()
			cc.totalCompressedSize = v
			return true, e
		case fid == 9 && ft == 6:
			v, e := r.readZZ64()
			cc.dataPageOffset = v
			return true, e
		case fid == 11 && ft == 6:
			v, e := r.readZZ64()
			cc.dictionaryPageOffset, cc.hasDictionaryOffset = v, true
			return true, e
		case fid == 12 && ft == 12:
			return true, r.readStruct(func(sf int16, st byte) (bool, error) {
				if st != 8 {
					return false, nil
				}
				switch sf {
				case 1:
					b, e := r.readBytes()
					cc.stats.maxDeprecated = b
					return true, e
				case 2:
					b, e := r.readBytes()
					cc.stats.minDeprecated = b
					return true, e
				case 5:
					b, e := r.readBytes()
					cc.stats.maxValue = b
					return true, e
				case 6:
					b, e := r.readBytes()
					cc.stats.minValue = b
					return true, e
				}
				return false, nil
			})
		}
		return false, nil
	})
}

func buildSchemaLeaves(md *fileMetaData, schema []schemaElement) {
	if len(schema) == 0 {
		return
	}
	idx := 1
	var walk func(n int, path []string, def, rep int)
	walk = func(n int, path []string, def, rep int) {
		for c := 0; c < n && idx < len(schema); c++ {
			se := schema[idx]
			idx++
			d, rp := def, rep
			if se.hasRepetition {
				if se.repetitionType == repOptional {
					d++
				} else if se.repetitionType == repRepeated {
					d++
					rp++
				}
			}
			cur := append(append([]string(nil), path...), se.name)
			if se.numChildren > 0 && !se.hasType {
				walk(int(se.numChildren), cur, d, rp)
			} else {
				joined := strings.Join(cur, ".")
				md.leafByPath[joined] = len(md.leaves)
				md.leaves = append(md.leaves, leafColumn{path: joined, physType: se.physType, maxDef: d, maxRep: rp})
			}
		}
	}
	walk(int(schema[0].numChildren), nil, 0, 0)
}

func parsePageHeader(buf []byte, offset int) (pageHeader, int, error) {
	r := &thriftReader{buf: buf[offset:]}
	ph := pageHeader{v2IsCompressed: true}
	err := r.readStruct(func(fid int16, ft byte) (bool, error) {
		switch {
		case fid == 1 && ft == 5:
			v, e := r.readZZ32()
			ph.pageType = v
			return true, e
		case fid == 2 && ft == 5:
			v, e := r.readZZ32()
			ph.uncompSize = v
			return true, e
		case fid == 3 && ft == 5:
			v, e := r.readZZ32()
			ph.compSize = v
			return true, e
		case fid == 5 && ft == 12: // DataPageHeader
			return true, r.readStruct(func(f int16, t byte) (bool, error) {
				if t != 5 {
					return false, nil
				}
				switch f {
				case 1:
					v, e := r.readZZ32()
					ph.numValues = v
					return true, e
				case 2:
					v, e := r.readZZ32()
					ph.encoding = v
					return true, e
				}
				return false, nil
			})
		case fid == 7 && ft == 12: // DictionaryPageHeader
			return true, r.readStruct(func(f int16, t byte) (bool, error) {
				if f == 1 && t == 5 {
					v, e := r.readZZ32()
					ph.dictNumValues = v
					return true, e
				}
				return false, nil
			})
		case fid == 8 && ft == 12: // DataPageHeaderV2
			ph.isV2 = true
			return true, r.readStruct(func(f int16, t byte) (bool, error) {
				switch {
				case f == 1 && t == 5:
					v, e := r.readZZ32()
					ph.numValues = v
					return true, e
				case f == 4 && t == 5:
					v, e := r.readZZ32()
					ph.encoding = v
					return true, e
				case f == 5 && t == 5:
					v, e := r.readZZ32()
					ph.v2DefByteLen = v
					return true, e
				case f == 6 && t == 5:
					v, e := r.readZZ32()
					ph.v2RepByteLen = v
					return true, e
				case f == 7 && (t == 1 || t == 2):
					ph.v2IsCompressed = (t == 1)
					return true, nil
				}
				return false, nil
			})
		}
		return false, nil
	})
	return ph, r.pos, err
}

func zoneMapOverlapsRange(st statistics, loKey, hiKeyExclusive []byte) bool {
	minB, maxB := st.min(), st.max()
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

var (
	zstdOnce sync.Once
	zstdDec  *zstd.Decoder
)

func decompressBytes(codec int32, src []byte, uncompLen int) ([]byte, error) {
	switch codec {
	case codecUncompressed:
		return src, nil
	case codecZstd:
		zstdOnce.Do(func() {
			var err error
			if zstdDec, err = zstd.NewReader(nil, zstd.WithDecoderConcurrency(0)); err != nil {
				panic(err)
			}
		})
		return zstdDec.DecodeAll(src, make([]byte, 0, max(uncompLen, len(src))))
	default:
		return nil, fmt.Errorf("unsupported parquet codec %d", codec)
	}
}

func readULEB128(buf []byte, pos int) (uint64, int, error) {
	var hdr uint64
	for shift := uint(0); shift < 64; shift += 7 {
		if pos >= len(buf) {
			return 0, pos, fmt.Errorf("RLE header EOF")
		}
		b := buf[pos]
		pos++
		hdr |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return hdr, pos, nil
		}
	}
	return 0, pos, fmt.Errorf("RLE header overflow")
}

func decodeRLERun(buf []byte, pos, byteWidth, runLen int, out []uint32, produced int) (int, int, error) {
	if pos+byteWidth > len(buf) {
		return pos, produced, fmt.Errorf("RLE value EOF")
	}
	var val uint32
	for b := range byteWidth {
		val |= uint32(buf[pos+b]) << uint(8*b)
	}
	pos += byteWidth
	for end := min(produced+runLen, len(out)); produced < end; produced++ {
		out[produced] = val
	}
	return pos, produced, nil
}

func decodeBitPackedRun(buf []byte, pos, bitWidth, numGroups int, mask uint64, out []uint32, produced int) (int, int) {
	availBytes := min(numGroups*bitWidth, len(buf)-pos)
	packSlice := buf[pos : pos+availBytes]
	pos += availBytes

	toRead := min(numGroups*8, len(out)-produced)
	for v, bitPos := 0, 0; v < toRead; v, bitPos = v+1, bitPos+bitWidth {
		byteIdx, bitOff := bitPos>>3, uint(bitPos&7)
		var acc uint64
		for k := 0; k < 8 && byteIdx+k < len(packSlice); k++ {
			acc |= uint64(packSlice[byteIdx+k]) << uint(8*k)
		}
		out[produced] = uint32((acc >> bitOff) & mask)
		produced++
	}
	return pos, produced
}

func decodeRLEBitPacked(buf []byte, bitWidth, count int) ([]uint32, error) {
	out := make([]uint32, count)
	if count == 0 || bitWidth == 0 {
		return out, nil
	}
	byteWidth := (bitWidth + 7) / 8
	mask := uint64((1 << uint(bitWidth)) - 1)
	if bitWidth == 32 {
		mask = 0xFFFFFFFF
	}

	for pos, produced := 0, 0; produced < count && pos < len(buf); {
		hdr, nextPos, err := readULEB128(buf, pos)
		if err != nil {
			return out, err
		}
		if hdr&1 == 0 {
			pos, produced, err = decodeRLERun(buf, nextPos, byteWidth, int(hdr>>1), out, produced)
			if err != nil {
				return out, err
			}
		} else {
			pos, produced = decodeBitPackedRun(buf, nextPos, bitWidth, int(hdr>>1), mask, out, produced)
		}
	}
	return out, nil
}

func decodePlainByteArray(buf []byte, count int) ([][]byte, error) {
	out := make([][]byte, count)
	pos := 0
	for i := range count {
		if pos+4 > len(buf) {
			return nil, fmt.Errorf("plain byte_array len EOF at %d/%d", i, count)
		}
		ln := int(binary.LittleEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		if ln < 0 || pos+ln > len(buf) {
			return nil, fmt.Errorf("plain byte_array payload len %d out of bounds", ln)
		}
		out[i] = buf[pos : pos+ln]
		pos += ln
	}
	return out, nil
}

func decodeDictionaryPage(codec int32, ph pageHeader, payload []byte) ([][]byte, error) {
	uncomp, err := decompressBytes(codec, payload, int(ph.uncompSize))
	if err != nil {
		return nil, fmt.Errorf("dict decompress: %w", err)
	}
	dictBytes, err := decodePlainByteArray(uncomp, int(ph.dictNumValues))
	if err != nil {
		return nil, fmt.Errorf("dict decode: %w", err)
	}
	return dictBytes, nil
}

func decodeDataPageStrings(leaf leafColumn, codec int32, ph pageHeader, payload []byte, dictBytes [][]byte, out []string) ([]string, error) {
	nVals := int(ph.numValues)
	defLevels, valBuf, err := decodeDataPageLevels(leaf, codec, ph, payload, nVals)
	if err != nil {
		return nil, err
	}
	nonNullCount := nVals
	if leaf.maxDef > 0 {
		nonNullCount = 0
		for _, dl := range defLevels {
			if dl == uint32(leaf.maxDef) {
				nonNullCount++
			}
		}
	}
	pageBytes, err := decodePageByteArrays(ph.encoding, valBuf, dictBytes, nonNullCount)
	if err != nil {
		return nil, err
	}
	valIdx := 0
	for i := range nVals {
		if leaf.maxDef == 0 || defLevels[i] == uint32(leaf.maxDef) {
			out = append(out, string(pageBytes[valIdx]))
			valIdx++
		} else {
			out = append(out, "")
		}
	}
	return out, nil
}

// decodeStringColumnChunk decodes a scalar BYTE_ARRAY Parquet ColumnChunk into
// a per-row slice of strings (empty string for NULL).
func decodeStringColumnChunk(leaf leafColumn, cc columnChunkMeta, raw []byte, numRows int) ([]string, error) {
	if leaf.maxRep > 0 || leaf.physType != typeByteArray {
		return nil, fmt.Errorf("col %s: unsupported scalar byte_array schema (rep=%d, type=%d)", leaf.path, leaf.maxRep, leaf.physType)
	}

	out := make([]string, 0, numRows)
	var dictBytes [][]byte

	for pos, totalValsSeen := 0, int64(0); pos < len(raw) && totalValsSeen < cc.numValues; {
		ph, hdrLen, err := parsePageHeader(raw, pos)
		if err != nil {
			return nil, fmt.Errorf("col %s page header at %d: %w", leaf.path, pos, err)
		}
		pos += hdrLen
		compLen := int(ph.compSize)
		if compLen < 0 || pos+compLen > len(raw) {
			return nil, fmt.Errorf("col %s page payload %d exceeds chunk len %d", leaf.path, compLen, len(raw))
		}
		payload := raw[pos : pos+compLen]
		pos += compLen

		switch ph.pageType {
		case pageDictionary:
			dictBytes, err = decodeDictionaryPage(cc.codec, ph, payload)
		case pageData, pageDataV2:
			totalValsSeen += int64(ph.numValues)
			out, err = decodeDataPageStrings(leaf, cc.codec, ph, payload, dictBytes, out)
		}
		if err != nil {
			return nil, fmt.Errorf("col %s: %w", leaf.path, err)
		}
	}
	return out, nil
}

func decodeDataPageLevels(leaf leafColumn, codec int32, ph pageHeader, payload []byte, nVals int) ([]uint32, []byte, error) {
	if !ph.isV2 {
		uncomp, err := decompressBytes(codec, payload, int(ph.uncompSize))
		if err != nil {
			return nil, nil, fmt.Errorf("page decompress: %w", err)
		}
		if leaf.maxDef == 0 {
			return nil, uncomp, nil
		}
		if len(uncomp) < 4 {
			return nil, nil, fmt.Errorf("def len EOF")
		}
		dLen := int(binary.LittleEndian.Uint32(uncomp[:4]))
		if 4+dLen > len(uncomp) {
			return nil, nil, fmt.Errorf("def payload EOF")
		}
		defLevels, err := decodeRLEBitPacked(uncomp[4:4+dLen], bits.Len(uint(leaf.maxDef)), nVals)
		return defLevels, uncomp[4+dLen:], err
	}

	rLen, dLen := int(ph.v2RepByteLen), int(ph.v2DefByteLen)
	if rLen+dLen > len(payload) {
		return nil, nil, fmt.Errorf("v2 rep+def overrun")
	}
	var defLevels []uint32
	if leaf.maxDef > 0 && dLen > 0 {
		var err error
		if defLevels, err = decodeRLEBitPacked(payload[rLen:rLen+dLen], bits.Len(uint(leaf.maxDef)), nVals); err != nil {
			return nil, nil, err
		}
	}
	rem := payload[rLen+dLen:]
	if ph.v2IsCompressed && codec != codecUncompressed && len(rem) > 0 {
		valBuf, err := decompressBytes(codec, rem, int(ph.uncompSize)-rLen-dLen)
		return defLevels, valBuf, err
	}
	return defLevels, rem, nil
}

func decodePageByteArrays(encoding int32, valBuf []byte, dictBytes [][]byte, count int) ([][]byte, error) {
	if count == 0 {
		return nil, nil
	}
	switch encoding {
	case encPlainDict, encRLEDict:
		if len(valBuf) == 0 {
			return nil, fmt.Errorf("empty dict index buffer for %d non-nulls", count)
		}
		idxs, err := decodeRLEBitPacked(valBuf[1:], int(valBuf[0]), count)
		if err != nil {
			return nil, fmt.Errorf("dict rle: %w", err)
		}
		out := make([][]byte, count)
		for i, ix := range idxs {
			if int(ix) >= len(dictBytes) {
				return nil, fmt.Errorf("dict idx %d >= %d", ix, len(dictBytes))
			}
			out[i] = dictBytes[ix]
		}
		return out, nil
	case encPlain:
		return decodePlainByteArray(valBuf, count)
	default:
		return nil, fmt.Errorf("unsupported page encoding %d", encoding)
	}
}
