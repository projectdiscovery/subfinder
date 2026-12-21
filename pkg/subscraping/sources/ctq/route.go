package ctq

import (
	"crypto/md5"
	"fmt"
	"strings"
)

const defaultMainBasePrefix = "base/v1"

type routeInfo struct {
	cleanDomain string
	revDomain   string
	revPrefixLo string
	revPrefixHi string
	rootKey     string
	shardID     int
	shardPath   string
}

func cleanDomain(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	for strings.HasPrefix(s, "*.") || strings.HasPrefix(s, "%.") {
		s = s[2:]
	}
	return strings.TrimRight(s, ".")
}

// reverseCodepoints reverses a UTF-8 string rune-by-rune (bit-exact match with
// DuckDB reverse() and the C++/Go ctq implementations).
func reverseCodepoints(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

func routeDomain(domain string) routeInfo {
	clean := cleanDomain(domain)
	rev := reverseCodepoints(clean)
	dot1 := strings.IndexByte(rev, '.')
	var rootKey string
	if dot1 < 0 {
		rootKey = rev + "."
	} else {
		dot2 := strings.IndexByte(rev[dot1+1:], '.')
		if dot2 < 0 {
			rootKey = rev
		} else {
			rootKey = rev[:dot1+1+dot2]
		}
	}
	sid := int(md5.Sum([]byte(rootKey))[0])
	return routeInfo{
		cleanDomain: clean,
		revDomain:   rev,
		revPrefixLo: rev + ".",
		revPrefixHi: rev + "/",
		rootKey:     rootKey,
		shardID:     sid,
		shardPath:   fmt.Sprintf("%s/data/shard-%03d.parquet", defaultMainBasePrefix, sid),
	}
}
