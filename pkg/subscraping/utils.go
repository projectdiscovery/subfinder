package subscraping

import (
	"math/rand"
	"strings"

	"github.com/projectdiscovery/gologger"
)

const MultipleKeyPartsLength = 2

// Deprecated: Use NewKeyRing, which also moves past rejected keys.
func PickRandom[T any](v []T, sourceName string) T {
	var result T
	length := len(v)
	if length == 0 {
		gologger.Debug().Msgf("Cannot use the %s source because there was no API key/secret defined for it.", sourceName)
		return result
	}
	return v[rand.Intn(length)]
}

func CreateApiKeys[T any](keys []string, provider func(k, v string) T) []T {
	var result []T
	for _, key := range keys {
		if keyPartA, keyPartB, ok := createMultiPartKey(key); ok {
			result = append(result, provider(keyPartA, keyPartB))
		}
	}
	return result
}

// createMultiPartKey splits key at its first colon. The second part may hold
// colons of its own, as a password can, so a key such as "user:pa:ss" gives
// "user" and "pa:ss" instead of being dropped.
func createMultiPartKey(key string) (keyPartA, keyPartB string, ok bool) {
	keyPartA, keyPartB, ok = strings.Cut(key, ":")
	if !ok {
		return "", "", false
	}
	return keyPartA, keyPartB, true
}
