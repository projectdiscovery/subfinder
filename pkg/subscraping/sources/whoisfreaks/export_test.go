package whoisfreaks

import (
	"net/http"
	"time"
)

// ResetWait exposes resetWait to the tests.
func ResetWait(resp *http.Response) (time.Duration, bool) {
	return resetWait(resp)
}
