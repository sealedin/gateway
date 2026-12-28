package upstream_test

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/router/egress/upstream"
)

// A refusal keeps the start of what the upstream answered, for the operator's stats only: never in the error's text.
func TestRefusedKeepsABoundedBody(t *testing.T) {
	t.Parallel()
	header := http.Header{"Retry-After": []string{"30"}}
	refusal := upstream.Refused(http.StatusTooManyRequests, header, []byte("rate\n\tlimit\x00 hit\n"), "withheld")
	require.Equal(t, http.StatusTooManyRequests, refusal.Status)
	require.Equal(t, "rate  limit  hit", refusal.Body, "control characters become spaces")
	require.Equal(t, "30", refusal.RetryAfter)
	require.Equal(t, "upstream: HTTP 429: withheld", refusal.Error())

	long := upstream.Refused(http.StatusBadGateway, nil, []byte(strings.Repeat("я", 400)), "withheld")
	require.LessOrEqual(t, len(long.Body), upstream.MaxErrorBody)
	require.Greater(t, len(long.Body), upstream.MaxErrorBody-utf8.UTFMax)
	require.True(t, utf8.ValidString(long.Body), "a rune cut in half is dropped")
	require.Empty(t, long.RetryAfter)
}
