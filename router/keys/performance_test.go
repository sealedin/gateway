package keys_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/router/callstats"
	"github.com/sealedin/gateway/router/keys"
)

type figures struct {
	SuccessRate           *float64 `json:"success_rate"`
	FirstTokenMSP50       *int64   `json:"first_token_ms_p50"`
	FirstTokenMSP95       *int64   `json:"first_token_ms_p95"`
	OutputTokensPerSecond *float64 `json:"output_tokens_per_second"`
}

type performance struct {
	Since    string `json:"since"`
	Today    string `json:"today"`
	WeekFrom string `json:"week_from"`
	MinCalls int    `json:"min_calls"`
	Models   []struct {
		ID        string  `json:"id"`
		Today     figures `json:"today"`
		Week      figures `json:"week"`
		Upstreams []struct {
			Provider string  `json:"provider"`
			Today    figures `json:"today"`
			Week     figures `json:"week"`
		} `json:"upstreams"`
	} `json:"models"`
}

func performanceService(t *testing.T, read func(context.Context) (callstats.Snapshot, error), now *time.Time) *httptest.Server {
	t.Helper()
	svc := &keys.Service{Operator: operatorKey, Models: []string{"class", "chutes/org/solo", "nearai/org/quiet"},
		Now: func() time.Time { return *now }, Upstream: read}
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func getPerformance(t *testing.T, srv *httptest.Server) (int, performance, string) {
	t.Helper()
	status, _, raw := call(t, srv, http.MethodGet, "/v1/performance", "", "")
	var reply performance
	if status == http.StatusOK {
		require.NoError(t, json.Unmarshal([]byte(raw), &reply))
	}
	return status, reply, raw
}

// The public figures need no key, name every catalog id, split a class by the upstream that answered, leave the
// request's own faults out of the rate, and publish neither a count nor a status.
func TestPerformancePublishesRatesAndTimingsOnly(t *testing.T) {
	t.Parallel()
	now := statsNow()
	class := upstreamEntry("2026-12-11", "class", "nearai", 40, 0)
	failing := upstreamEntry("2026-12-10", "class", "chutes", 40, 10)
	failing.Statuses = map[string]int64{"200": 30, "502": 6, "400": 3, "client_gone": 1}
	srv := performanceService(t, func(context.Context) (callstats.Snapshot, error) {
		return callstats.Snapshot{Since: time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC), BoundsMS: []int64{1000, 2000},
			Entries: []callstats.Entry{class, failing,
				upstreamEntry("2026-12-11", "org/solo", "chutes", 5, 5),
				upstreamEntry("2026-12-01", "org/solo", "chutes", 99, 99)}}, nil
	}, &now)

	status, reply, raw := getPerformance(t, srv)
	require.Equal(t, http.StatusOK, status, raw)
	require.Equal(t, "2026-12-09T08:00:00Z", reply.Since)
	require.Equal(t, "2026-12-11", reply.Today)
	require.Equal(t, "2026-12-05", reply.WeekFrom)
	require.Equal(t, keys.PerformanceMinCalls, reply.MinCalls)
	require.Len(t, reply.Models, 3)
	require.Equal(t, "chutes/org/solo", reply.Models[0].ID)
	require.Nil(t, reply.Models[0].Week.SuccessRate, "five calls are below the minimum; the day outside the week is left out")
	require.Empty(t, reply.Models[2].Upstreams, "a model nobody called is listed with no figure")
	require.Nil(t, reply.Models[2].Week.FirstTokenMSP50)

	got := reply.Models[1]
	require.Equal(t, "class", got.ID)
	require.InDelta(t, 1.0, *got.Today.SuccessRate, 0)
	require.InDelta(t, 70.0/76.0, *got.Week.SuccessRate, 1e-4, "the 400s and the client that left count for nobody")
	require.Equal(t, int64(1500), *got.Week.FirstTokenMSP50)
	require.InDelta(t, 50.0, *got.Week.OutputTokensPerSecond, 0)
	require.Len(t, got.Upstreams, 2)
	require.Equal(t, "chutes", got.Upstreams[0].Provider)
	require.Nil(t, got.Upstreams[0].Today.SuccessRate, "nothing of chutes today")
	require.InDelta(t, 30.0/36.0, *got.Upstreams[0].Week.SuccessRate, 1e-4)
	require.Equal(t, "nearai", got.Upstreams[1].Provider)
	for _, private := range []string{"calls", "statuses", "reasons", "failed", "alias", "spend"} {
		require.NotContains(t, raw, `"`+private, "no count, status or key")
	}
}

// One reading of the egress serves every reader for a minute, and a reading that failed is a 503, not old figures.
func TestPerformanceReadsTheEgressOnceAMinute(t *testing.T) {
	t.Parallel()
	now := statsNow()
	reads := 0
	var fail error
	srv := performanceService(t, func(context.Context) (callstats.Snapshot, error) {
		reads++
		return callstats.Snapshot{Since: now}, fail
	}, &now)
	for range 3 {
		status, _, _ := getPerformance(t, srv)
		require.Equal(t, http.StatusOK, status)
	}
	require.Equal(t, 1, reads)
	now = now.Add(61 * time.Second)
	fail = errors.New("egress down")
	status, _, _ := getPerformance(t, srv)
	require.Equal(t, http.StatusServiceUnavailable, status)
	status, _, _ = getPerformance(t, srv)
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Equal(t, 2, reads, "a failed reading is not asked for again at once")
}
