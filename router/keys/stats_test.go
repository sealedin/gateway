package keys_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/router/callstats"
	"github.com/sealedin/gateway/router/gateway"
	"github.com/sealedin/gateway/router/keys"
	"github.com/sealedin/gateway/router/testsupport"
)

func statsNow() time.Time { return time.Date(2026, 12, 11, 15, 30, 0, 0, time.UTC) }

func statsService(t *testing.T, rows []testsupport.ActivityRow) (*httptest.Server, *testsupport.FakeGateway) {
	t.Helper()
	fake := &testsupport.FakeGateway{MasterKey: masterKey, Activity: rows}
	svc := &keys.Service{Gateway: fake.Client(t), Operator: operatorKey, Models: gateway.CatalogModels(),
		Now: statsNow}
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, fake
}

func tokenOf(n string) string { return strings.Repeat(n, 64) }

func statsRows() []testsupport.ActivityRow {
	kimi, glm := gateway.CatalogModels()[0], gateway.CatalogModels()[1]
	return []testsupport.ActivityRow{
		{Date: "2026-12-09", Model: kimi, Token: tokenOf("a"), Alias: "bonus-x-one", Requests: 4, Failed: 1, SpendUSD: 0.5,
			PromptTokens: 400, CompletionTokens: 40},
		{Date: "2026-12-10", Model: glm, Token: tokenOf("a"), Alias: "bonus-x-one", Requests: 1, SpendUSD: 0.25,
			PromptTokens: 100, CompletionTokens: 10},
		{Date: "2026-12-10", Model: kimi, Token: tokenOf("b"), Alias: "alice", Requests: 10, Failed: 2, SpendUSD: 3,
			PromptTokens: 1000, CompletionTokens: 100},
		{Date: "2026-12-11", Model: glm, Token: tokenOf("c"), Requests: 2, SpendUSD: 0.125, PromptTokens: 20, CompletionTokens: 2},
		{Date: "2026-12-11", Model: glm, Token: tokenOf("d"), Requests: 3, Failed: 3},
		{Date: "2026-12-11", Model: "a client typed this", Token: tokenOf("b"), Alias: "alice", Requests: 1, Failed: 1},
		{Date: "2026-11-01", Model: kimi, Token: tokenOf("e"), Alias: "old", Requests: 99, SpendUSD: 99},
	}
}

func getStats(t *testing.T, srv *httptest.Server, query string) (int, string) {
	t.Helper()
	status, _, raw := call(t, srv, http.MethodGet, "/v1/stats"+query, operatorKey, "")
	return status, raw
}

func TestStatsAggregatesThePeriod(t *testing.T) {
	t.Parallel()
	srv, fake := statsService(t, statsRows())
	kimi, glm := gateway.CatalogModels()[0], gateway.CatalogModels()[1]
	status, raw := getStats(t, srv, "")
	require.Equal(t, http.StatusOK, status, raw)
	require.JSONEq(t, `{
		"period": {"since": "2026-12-04T00:00:00Z", "until": "2026-12-12T00:00:00Z"},
		"totals": {"requests": 21, "failed": 7, "spend_usd": 3.875, "prompt_tokens": 1520, "completion_tokens": 152,
			"active_keys": 4},
		"by_model": [
			{"model": "`+kimi+`", "requests": 14, "failed": 3, "spend_usd": 3.5, "prompt_tokens": 1400,
				"completion_tokens": 140, "keys": 2},
			{"model": "`+glm+`", "requests": 6, "failed": 3, "spend_usd": 0.375, "prompt_tokens": 120,
				"completion_tokens": 12, "keys": 3},
			{"model": "other", "requests": 1, "failed": 1, "spend_usd": 0, "prompt_tokens": 0, "completion_tokens": 0,
				"keys": 1}
		],
		"by_key": [
			{"alias": "alice", "kind": "paid", "requests": 11, "failed": 3, "spend_usd": 3,
				"first_request": "2026-12-10", "last_request": "2026-12-11", "top_model": "`+kimi+`"},
			{"alias": "bonus-x-one", "kind": "bonus", "requests": 5, "failed": 1, "spend_usd": 0.75,
				"first_request": "2026-12-09", "last_request": "2026-12-10", "top_model": "`+kimi+`"},
			{"alias": "", "kind": "paid", "requests": 5, "failed": 3, "spend_usd": 0.125,
				"first_request": "2026-12-11", "last_request": "2026-12-11", "top_model": "`+glm+`"}
		],
		"by_day": [
			{"date": "2026-12-09", "requests": 4, "spend_usd": 0.5, "active_keys": 1},
			{"date": "2026-12-10", "requests": 11, "spend_usd": 3.25, "active_keys": 2},
			{"date": "2026-12-11", "requests": 6, "spend_usd": 0.125, "active_keys": 3}
		]
	}`, raw)
	queries := fake.ActivityQueries()
	require.NotEmpty(t, queries)
	require.Equal(t, "2026-12-04", queries[0].StartDate, "the default period is the last 7 days")
	require.Equal(t, "2026-12-11", queries[0].EndDate)
}

func upstreamEntry(date, model, provider string, calls, failed int64) callstats.Entry {
	entry := callstats.Entry{Date: date, Model: model, Provider: provider}
	entry.Calls, entry.Failed, entry.Statuses = calls, failed, map[string]int64{"200": calls - failed, "502": failed}
	entry.FailedOver, entry.SlowStarts, entry.AttestWaitMS = failed, failed, 10*calls
	entry.FirstToken = callstats.Timing{Counts: []int64{0, calls}, SumMS: 1500 * calls}
	entry.UpstreamFirstToken, entry.Total = entry.FirstToken, entry.FirstToken
	entry.OutputTokens, entry.OutputMS = 50*calls, 1000*calls
	return entry
}

// The egress's sums of the period's days are added up by provider and by catalog id; a day outside is left out.
func TestStatsAddsTheUpstreamCalls(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey, Activity: statsRows()}
	since := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	var fail error
	svc := &keys.Service{Gateway: fake.Client(t), Operator: operatorKey, Models: gateway.CatalogModels(), Now: statsNow,
		Upstream: func(context.Context) (callstats.Snapshot, error) {
			return callstats.Snapshot{Since: since, BoundsMS: []int64{1000, 2000}, Entries: []callstats.Entry{
				upstreamEntry("2026-12-10", "class", "chutes", 8, 2),
				upstreamEntry("2026-12-11", "class", "nearai", 2, 0),
				upstreamEntry("2026-12-11", "solo", "chutes", 4, 0),
				upstreamEntry("2026-12-01", "solo", "chutes", 99, 99),
			}}, fail
		}}
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	status, raw := getStats(t, srv, "")
	require.Equal(t, http.StatusOK, status, raw)
	var reply struct {
		Upstream json.RawMessage `json:"upstream"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &reply))
	calls := func(name string, n, failed int64, statuses string) string {
		return fmt.Sprintf(`{"name": %q, "calls": %d, "failed": %d, "failed_over": %d, "slow_starts": %d, "statuses": %s,
			"first_token_ms_p50": 1500, "first_token_ms_p95": 1950, "upstream_first_token_ms_p50": 1500, "total_ms_p50": 1500,
			"total_ms_p95": 1950, "output_tokens_per_second": 50, "attest_wait_ms_mean": 10}`, name, n, failed, failed, failed, statuses)
	}
	require.JSONEq(t, `{"since": "2026-12-09T08:00:00Z",
		"totals": `+calls("", 14, 2, `{"200": 12, "502": 2}`)+`,
		"by_provider": [`+calls("chutes", 12, 2, `{"200": 10, "502": 2}`)+`, `+calls("nearai", 2, 0, `{"200": 2, "502": 0}`)+`],
		"by_model": [`+calls("class", 10, 2, `{"200": 8, "502": 2}`)+`, `+calls("solo", 4, 0, `{"200": 4, "502": 0}`)+`]}`,
		string(reply.Upstream))

	fail = errors.New("egress down")
	status, raw = getStats(t, srv, "")
	require.Equal(t, http.StatusOK, status, "the usage still goes out")
	require.NotContains(t, raw, `"upstream"`)
}

// What the upstreams answered the last failed calls with goes out with the sums they belong to.
func TestStatsCarriesTheBodiesOfFailedCalls(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey, Activity: statsRows()}
	at := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	entry := upstreamEntry("2026-12-11", "refused", "nearai", 1, 1)
	entry.Bodies = []callstats.FailedReply{{At: at, Status: "429", Body: "busy", RetryAfter: "30"}}
	svc := &keys.Service{Gateway: fake.Client(t), Operator: operatorKey, Models: gateway.CatalogModels(), Now: statsNow,
		Upstream: func(context.Context) (callstats.Snapshot, error) {
			return callstats.Snapshot{Since: at, BoundsMS: []int64{1000}, Entries: []callstats.Entry{entry}}, nil
		}}
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	status, raw := getStats(t, srv, "")
	require.Equal(t, http.StatusOK, status, raw)
	type sums struct {
		Bodies json.RawMessage `json:"bodies"`
	}
	var reply struct {
		Upstream struct {
			Totals     sums   `json:"totals"`
			ByProvider []sums `json:"by_provider"`
			ByModel    []sums `json:"by_model"`
		} `json:"upstream"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &reply))
	want := `[{"at": "2026-12-11T09:00:00Z", "status": "429", "body": "busy", "retry_after": "30"}]`
	require.JSONEq(t, want, string(reply.Upstream.Totals.Bodies))
	require.JSONEq(t, want, string(reply.Upstream.ByProvider[0].Bodies))
	require.JSONEq(t, want, string(reply.Upstream.ByModel[0].Bodies))
}

// Nothing of a key but its alias leaves the route, and nothing a client typed.
func TestStatsReturnsAggregatesOnly(t *testing.T) {
	t.Parallel()
	srv, _ := statsService(t, statsRows())
	status, raw := getStats(t, srv, "")
	require.Equal(t, http.StatusOK, status)
	for _, n := range []string{"a", "b", "c", "d"} {
		require.NotContains(t, raw, tokenOf(n)[:16], "a token hash")
	}
	require.NotContains(t, raw, "a client typed this")
	require.NotContains(t, raw, "owner@example.com")
	require.NotContains(t, raw, "hosted_vllm")
	var reply map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(raw), &reply))
	require.Len(t, reply, 5)
}

func TestStatsTakesAPeriod(t *testing.T) {
	t.Parallel()
	srv, fake := statsService(t, statsRows())
	query := "?" + url.Values{"since": {"2026-10-30T12:00:00+03:00"}, "until": {"2026-11-02T00:00:00Z"}}.Encode()
	status, raw := getStats(t, srv, query)
	require.Equal(t, http.StatusOK, status, raw)
	var reply struct {
		Period struct {
			Since string `json:"since"`
			Until string `json:"until"`
		} `json:"period"`
		Totals struct {
			Requests   int64 `json:"requests"`
			ActiveKeys int64 `json:"active_keys"`
		} `json:"totals"`
		ByKey []struct {
			Alias string `json:"alias"`
		} `json:"by_key"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &reply))
	require.Equal(t, "2026-10-30T00:00:00Z", reply.Period.Since, "whole UTC days")
	require.Equal(t, "2026-11-02T00:00:00Z", reply.Period.Until, "a period ending at midnight takes no further day")
	require.Equal(t, int64(99), reply.Totals.Requests)
	require.Equal(t, int64(1), reply.Totals.ActiveKeys)
	require.Equal(t, "old", reply.ByKey[0].Alias)
	require.Equal(t, "2026-11-01", fake.ActivityQueries()[0].EndDate)
}

func TestStatsAnEmptyPeriodIsZerosAndEmptyLists(t *testing.T) {
	t.Parallel()
	srv, _ := statsService(t, nil)
	status, raw := getStats(t, srv, "")
	require.Equal(t, http.StatusOK, status)
	require.JSONEq(t, `{"period": {"since": "2026-12-04T00:00:00Z", "until": "2026-12-12T00:00:00Z"},
		"totals": {"requests": 0, "failed": 0, "spend_usd": 0, "prompt_tokens": 0, "completion_tokens": 0, "active_keys": 0},
		"by_model": [], "by_key": [], "by_day": []}`, raw)
}

// The admin API pages its rows and one day can span pages: the parts add up.
func TestStatsAddsUpPages(t *testing.T) {
	t.Parallel()
	var rows []testsupport.ActivityRow
	model := gateway.CatalogModels()[0]
	for i := range 250 {
		rows = append(rows, testsupport.ActivityRow{Date: "2026-12-10", Model: model, Token: tokenOf("a"), Alias: "alice",
			Requests: 1, SpendUSD: 0.5, PromptTokens: int64(i)})
	}
	srv, fake := statsService(t, rows)
	status, raw := getStats(t, srv, "")
	require.Equal(t, http.StatusOK, status, raw)
	var reply struct {
		Totals struct {
			Requests     int64   `json:"requests"`
			SpendUSD     float64 `json:"spend_usd"`
			PromptTokens int64   `json:"prompt_tokens"`
			ActiveKeys   int64   `json:"active_keys"`
		} `json:"totals"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &reply))
	require.Equal(t, int64(250), reply.Totals.Requests)
	require.InEpsilon(t, 125.0, reply.Totals.SpendUSD, 1e-12)
	require.Equal(t, int64(250*249/2), reply.Totals.PromptTokens)
	require.Equal(t, int64(1), reply.Totals.ActiveKeys)
	require.Greater(t, len(fake.ActivityQueries()), 1)
}

func TestStatsRefuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		query url.Values
		want  string
	}{
		{"since is no time", url.Values{"since": {"yesterday"}}, "since"},
		{"until is a date only", url.Values{"until": {"2026-12-01"}}, "until"},
		{"since after until", url.Values{"since": {"2026-12-10T00:00:00Z"}, "until": {"2026-12-09T00:00:00Z"}}, "before"},
		{"an empty period", url.Values{"since": {"2026-12-10T00:00:00Z"}, "until": {"2026-12-10T00:00:00Z"}}, "before"},
		{"over 90 days", url.Values{"since": {"2026-09-01T00:00:00Z"}}, "90 days"},
		{"an unknown parameter", url.Values{"alias": {"alice"}}, "since and until"},
		{"a parameter twice", url.Values{"since": {"2026-12-10T00:00:00Z", "2026-12-09T00:00:00Z"}}, "since and until"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, fake := statsService(t, statsRows())
			status, raw := getStats(t, srv, "?"+tt.query.Encode())
			require.Equal(t, http.StatusBadRequest, status, raw)
			require.Contains(t, raw, tt.want)
			require.Empty(t, fake.ActivityQueries(), "a refused request asks the gateway nothing")
		})
	}
	srv, _ := statsService(t, statsRows())
	status, raw := getStats(t, srv, "?"+url.Values{"since": {"2026-09-12T15:30:00Z"}}.Encode())
	require.Equal(t, http.StatusOK, status, "exactly 90 days: %s", raw)
}

func TestStatsDemandsTheOperatorBearer(t *testing.T) {
	t.Parallel()
	srv, fake := statsService(t, statsRows())
	for _, bearer := range []string{"", "wrong", masterKey} {
		status, _, raw := call(t, srv, http.MethodGet, "/v1/stats", bearer, "")
		require.Equal(t, http.StatusUnauthorized, status)
		require.Empty(t, raw)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/v1/stats", strings.NewReader("{}"))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+operatorKey)
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode, "no write path")
	require.Empty(t, fake.ActivityQueries())
}

func TestStatsAnswers502WhenTheGatewayFails(t *testing.T) {
	t.Parallel()
	srv, fake := statsService(t, statsRows())
	fake.SetFail("/user/daily/activity", true)
	status, raw := getStats(t, srv, "")
	require.Equal(t, http.StatusBadGateway, status)
	require.NotContains(t, raw, "daily")
}
