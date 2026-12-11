package testsupport

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// ActivityRow is one row of LiteLLM's daily spend table: what one key did with one model on one UTC day.
type ActivityRow struct {
	Date             string // YYYY-MM-DD
	Model            string // the served model name
	Token            string // the key's token hash
	Alias            string // empty when the key has none
	Requests         int64
	Failed           int64
	SpendUSD         float64
	PromptTokens     int64
	CompletionTokens int64
}

// ActivityQuery is one /user/daily/activity request as the stub saw it.
type ActivityQuery struct {
	StartDate, EndDate string
	Page, PageSize     int
}

// ActivityQueries is the daily activity requests so far.
func (g *FakeGateway) ActivityQueries() []ActivityQuery {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.activityQueries)
}

type activityMetrics struct {
	Spend            float64 `json:"spend"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	Successful       int64   `json:"successful_requests"`
	Failed           int64   `json:"failed_requests"`
	Requests         int64   `json:"api_requests"`
}

func (m *activityMetrics) add(r ActivityRow) {
	m.Spend += r.SpendUSD
	m.PromptTokens += r.PromptTokens
	m.CompletionTokens += r.CompletionTokens
	m.Requests += r.Requests
	m.Failed += r.Failed
	m.Successful += r.Requests - r.Failed
}

type activityKey struct {
	Metrics  activityMetrics `json:"metrics"`
	Metadata map[string]any  `json:"metadata"`
}

type activityModel struct {
	Metrics  activityMetrics         `json:"metrics"`
	Metadata map[string]any          `json:"metadata"`
	Keys     map[string]*activityKey `json:"api_key_breakdown"`
}

type activityDay struct {
	Date      string          `json:"date"`
	Metrics   activityMetrics `json:"metrics"`
	Breakdown struct {
		Models      map[string]*activityModel `json:"models"`
		ModelGroups map[string]*activityModel `json:"model_groups"`
		APIKeys     map[string]*activityKey   `json:"api_keys"`
	} `json:"breakdown"`
}

func keyEntry(into map[string]*activityKey, r ActivityRow) *activityKey {
	if into[r.Token] == nil {
		var alias any
		if r.Alias != "" {
			alias = r.Alias
		}
		// What the pinned LiteLLM sends with a key; a reader must take the alias and nothing else.
		into[r.Token] = &activityKey{Metadata: map[string]any{"key_alias": alias, "team_id": nil, "user_id": nil,
			"user_email": "owner@example.com", "key_exists": true}}
	}
	return into[r.Token]
}

func modelEntry(into map[string]*activityModel, name string) *activityModel {
	if into[name] == nil {
		into[name] = &activityModel{Metadata: map[string]any{}, Keys: map[string]*activityKey{}}
	}
	return into[name]
}

// activity pages the rows inside the asked dates and aggregates each page on its own, newest day first, as the pinned
// LiteLLM does: one day can come back on several pages, each carrying a part of its figures.
func (g *FakeGateway) activity(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		page, _ := strconv.Atoi(q.Get("page"))
		size, _ := strconv.Atoi(q.Get("page_size"))
		query := ActivityQuery{StartDate: q.Get("start_date"), EndDate: q.Get("end_date"), Page: page, PageSize: size}
		if query.StartDate == "" || query.EndDate == "" || page < 1 || size < 1 || size > 1000 {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		rows := g.activityRows(query)
		pages := max(1, (len(rows)+size-1)/size)
		rows = rows[min(len(rows), (page-1)*size):min(len(rows), page*size)]
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{"results": activityDays(rows),
			"metadata": map[string]any{"page": page, "total_pages": pages, "has_more": page < pages}}),
			"testsupport: daily activity reply")
	}
}

// activityRows records the query and returns the rows inside its dates, newest day first.
func (g *FakeGateway) activityRows(query ActivityQuery) []ActivityRow {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.activityQueries = append(g.activityQueries, query)
	var rows []ActivityRow
	for _, row := range g.Activity {
		if row.Date >= query.StartDate && row.Date <= query.EndDate {
			rows = append(rows, row)
		}
	}
	slices.SortStableFunc(rows, func(a, b ActivityRow) int { return strings.Compare(b.Date, a.Date) })
	return rows
}

// activityDays aggregates rows already sorted by day.
func activityDays(rows []ActivityRow) []*activityDay {
	days := []*activityDay{}
	for _, row := range rows {
		if len(days) == 0 || days[len(days)-1].Date != row.Date {
			day := &activityDay{Date: row.Date}
			day.Breakdown.Models = map[string]*activityModel{}
			day.Breakdown.ModelGroups = map[string]*activityModel{}
			day.Breakdown.APIKeys = map[string]*activityKey{}
			days = append(days, day)
		}
		day := days[len(days)-1]
		day.Metrics.add(row)
		keyEntry(day.Breakdown.APIKeys, row).Metrics.add(row)
		for _, model := range []*activityModel{modelEntry(day.Breakdown.Models, "hosted_vllm/"+row.Model),
			modelEntry(day.Breakdown.ModelGroups, row.Model)} {
			model.Metrics.add(row)
			keyEntry(model.Keys, row).Metrics.add(row)
		}
	}
	return days
}
