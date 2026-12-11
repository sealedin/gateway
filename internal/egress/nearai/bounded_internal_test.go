package nearai

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A long reply of ordinary events passes whole, whichever line ending the relay uses.
func TestBoundedEventsPassesALongStreamOfShortEvents(t *testing.T) {
	t.Parallel()
	for _, ending := range []string{"\n\n", "\r\n\r\n"} {
		stream := strings.Repeat("data: "+strings.Repeat("a", 1000)+ending, 2*maxRecord/1000)
		out, err := io.ReadAll(&boundedEvents{body: io.NopCloser(strings.NewReader(stream))})
		require.NoError(t, err)
		require.Len(t, out, len(stream))
	}
}

func TestBoundedEventsRefusesAnEventThatDoesNotEnd(t *testing.T) {
	t.Parallel()
	stream := strings.Repeat("data: "+strings.Repeat("a", 1000)+"\n", 2*maxRecord/1000)
	bounded := &boundedEvents{body: io.NopCloser(strings.NewReader(stream))}
	_, err := io.ReadAll(bounded)
	require.ErrorIs(t, err, errRecord)
	_, err = bounded.Read(make([]byte, 1))
	require.ErrorIs(t, err, errRecord)
}
