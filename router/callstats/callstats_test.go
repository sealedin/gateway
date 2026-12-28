package callstats_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/router/callstats"
)

func at(day, ms int) time.Time {
	return time.Date(2026, 12, day, 10, 0, 0, 0, time.UTC).Add(time.Duration(ms) * time.Millisecond)
}

func find(t *testing.T, snapshot callstats.Snapshot, date, model, provider string) callstats.Entry {
	t.Helper()
	for _, entry := range snapshot.Entries {
		if entry.Date == date && entry.Model == model && entry.Provider == provider {
			return entry
		}
	}
	require.Failf(t, "no entry", "%s %s %s in %+v", date, model, provider, snapshot.Entries)
	return callstats.Entry{}
}

func TestRecorderSumsByDayModelAndProvider(t *testing.T) {
	t.Parallel()
	r := callstats.NewRecorder(at(1, 0))
	// A served stream: 400 ms to its first byte, 300 of them the upstream's, 2 s of generation.
	r.Record(callstats.Call{Model: "m", Provider: "chutes", Status: callstats.StatusOK, Stream: true, Start: at(1, 0),
		Sent: at(1, 100), FirstByte: at(1, 400), End: at(1, 2400), AttestWait: 50 * time.Millisecond, CompletionTokens: new(100)})
	// One that a slow first member handed to the second.
	r.Record(callstats.Call{Model: "m", Provider: "chutes", Status: callstats.StatusOK, Stream: true, Skipped: 1, SlowStarts: 1,
		Start: at(1, 0), Sent: at(1, 5000), FirstByte: at(1, 5600), End: at(1, 6600), CompletionTokens: new(200)})
	r.Record(callstats.Call{Model: "m", Provider: "chutes", Status: "502", Reason: "send_timeout", Start: at(1, 0), End: at(1, 10)})
	r.Record(callstats.Call{Model: "m", Provider: "chutes", Status: callstats.StatusClientGone, Reason: "send", Start: at(1, 0),
		End: at(1, 10)})
	r.Record(callstats.Call{Model: "m", Provider: "nearai", Status: callstats.StatusOK, Start: at(2, 0), End: at(2, 700)})

	snapshot := r.Snapshot()
	require.Equal(t, at(1, 0), snapshot.Since)
	require.Len(t, snapshot.Entries, 2)
	chutes := find(t, snapshot, "2026-12-01", "m", "chutes")
	require.Equal(t, int64(4), chutes.Calls)
	require.Equal(t, int64(1), chutes.Failed, "a client that left is no failure")
	require.Equal(t, map[string]int64{"200": 2, "502": 1, "client_gone": 1}, chutes.Statuses)
	require.Equal(t, map[string]int64{"send_timeout": 1}, chutes.Reasons, "only a failure has a reason")
	var sum callstats.Sums
	sum.Add(chutes.Sums)
	sum.Add(chutes.Sums)
	require.Equal(t, map[string]int64{"send_timeout": 2}, sum.Reasons)
	require.Equal(t, int64(1), chutes.FailedOver)
	require.Equal(t, int64(1), chutes.SlowStarts)
	require.Equal(t, int64(2), chutes.FirstToken.Count())
	require.Equal(t, int64(400+5600), chutes.FirstToken.SumMS)
	require.Equal(t, int64(300+600), chutes.UpstreamFirstToken.SumMS)
	require.Equal(t, int64(2), chutes.Total.Count(), "only served calls are timed")
	require.Equal(t, int64(300), chutes.OutputTokens)
	require.Equal(t, int64(3000), chutes.OutputMS)
	require.Equal(t, int64(50), chutes.AttestWaitMS)
	near := find(t, snapshot, "2026-12-02", "m", "nearai")
	require.Equal(t, int64(0), near.FirstToken.Count(), "a plain reply has no first token")
	require.Equal(t, int64(700), near.Total.SumMS)
}

// The last three distinct answers of failed calls are kept, each with its status and the time it was last seen.
func TestSumsKeepTheLastDistinctBodiesOfFailedCalls(t *testing.T) {
	t.Parallel()
	r := callstats.NewRecorder(at(1, 0))
	failed := func(ms int, status, body, retryAfter string) {
		r.Record(callstats.Call{Model: "m", Provider: "p", Status: status, Body: body, RetryAfter: retryAfter, Start: at(1, 0),
			End: at(1, ms)})
	}
	failed(1000, "429", "busy", "")
	failed(2000, "500", "boom", "")
	failed(3000, "429", "busy", "30")
	failed(4000, "502", "", "")
	r.Record(callstats.Call{Model: "m", Provider: "p", Status: callstats.StatusOK, Body: "served", Start: at(1, 0), End: at(1, 5000)})
	entry := find(t, r.Snapshot(), "2026-12-01", "m", "p")
	require.Equal(t, []callstats.FailedReply{
		{At: at(1, 2000), Status: "500", Body: "boom"},
		{At: at(1, 3000), Status: "429", Body: "busy", RetryAfter: "30"},
	}, entry.Bodies, "a repeated answer is kept once, at its last time; a call without an answer or a served one adds none")

	failed(6000, "503", "down", "")
	failed(7000, "404", "gone", "")
	entry = find(t, r.Snapshot(), "2026-12-01", "m", "p")
	require.Equal(t, []string{"busy", "down", "gone"}, bodies(entry.Sums), "the oldest leaves")

	other := callstats.Sums{Bodies: []callstats.FailedReply{{At: at(1, 6500), Status: "500", Body: "between"},
		{At: at(1, 100), Status: "500", Body: "old"}}}
	var sum callstats.Sums
	sum.Add(other)
	sum.Add(entry.Sums)
	require.Equal(t, []string{"down", "between", "gone"}, bodies(sum), "a sum keeps the last three by time")
	require.Len(t, entry.Bodies, 3, "adding does not change what was added")
}

func bodies(sums callstats.Sums) []string {
	out := []string{}
	for _, reply := range sums.Bodies {
		out = append(out, reply.Body)
	}
	return out
}

func TestRecorderKeepsEightDays(t *testing.T) {
	t.Parallel()
	r := callstats.NewRecorder(at(1, 0))
	for day := 1; day <= 10; day++ {
		r.Record(callstats.Call{Model: "m", Provider: "p", Status: callstats.StatusOK, Start: at(day, 0), End: at(day, 1)})
	}
	dates := []string{}
	for _, entry := range r.Snapshot().Entries {
		dates = append(dates, entry.Date)
	}
	require.ElementsMatch(t, []string{"2026-12-03", "2026-12-04", "2026-12-05", "2026-12-06", "2026-12-07", "2026-12-08",
		"2026-12-09", "2026-12-10"}, dates)
}

func TestQuantileIsLinearInsideABucket(t *testing.T) {
	t.Parallel()
	bounds := []int64{100, 200, 400}
	timing := callstats.Timing{Counts: []int64{0, 4, 4, 2}}
	require.Equal(t, int64(200), timing.Quantile(bounds, 0.4))
	require.Equal(t, int64(250), timing.Quantile(bounds, 0.5))
	require.Equal(t, int64(400), timing.Quantile(bounds, 0.95), "the open bucket answers its lower bound")
	require.Equal(t, int64(0), (&callstats.Timing{}).Quantile(bounds, 0.5))
}

func TestAddKeepsTimingsAfterSumsWithoutAny(t *testing.T) {
	t.Parallel()
	r := callstats.NewRecorder(at(1, 0))
	r.Record(callstats.Call{Model: "failed", Provider: "p", Status: "502", Start: at(1, 0), End: at(1, 10)})
	r.Record(callstats.Call{Model: "served", Provider: "p", Status: callstats.StatusOK, Stream: true, Start: at(1, 0),
		Sent: at(1, 100), FirstByte: at(1, 400), End: at(1, 2400)})
	snapshot := r.Snapshot()

	var total callstats.Sums
	total.Add(find(t, snapshot, "2026-12-01", "failed", "p").Sums)
	total.Add(find(t, snapshot, "2026-12-01", "served", "p").Sums)
	require.Equal(t, int64(1), total.FirstToken.Count(), "sums without a timing must not hide the timings added after them")
	require.Equal(t, int64(1), total.Total.Count())
}

func TestFetchReadsWhatTheHandlerServes(t *testing.T) {
	t.Parallel()
	r := callstats.NewRecorder(at(1, 0))
	r.Record(callstats.Call{Model: "m", Provider: "p", Status: callstats.StatusOK, Stream: true, Start: at(1, 0),
		Sent: at(1, 10), FirstByte: at(1, 150), End: at(1, 900), CompletionTokens: new(7)})
	r.Record(callstats.Call{Model: "m", Provider: "p", Status: "429", Body: "busy", RetryAfter: "5", Start: at(1, 0), End: at(1, 950)})
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+callstats.Route, r.Handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	got, err := callstats.Fetch(t.Context(), srv.Client(), srv.URL)
	require.NoError(t, err)
	require.Equal(t, r.Snapshot(), got)

	_, err = callstats.Fetch(t.Context(), srv.Client(), srv.URL+"/missing")
	require.ErrorContains(t, err, "HTTP 404")
}
