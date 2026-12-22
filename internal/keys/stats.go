package keys

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sealedin/gateway/internal/httpjson"
	"github.com/sealedin/gateway/internal/operator"
	"github.com/sealedin/gateway/internal/usage"
)

const (
	// defaultStatsPeriod is the period of a request that names none; maxStatsPeriod is the longest one answered.
	defaultStatsPeriod = 7 * 24 * time.Hour
	maxStatsPeriod     = 90 * 24 * time.Hour
	utcDay             = 24 * time.Hour
	dateLayout         = "2006-01-02"
	// bonusPrefix marks the alias of a key given away, not bought.
	bonusPrefix = operator.BonusAliasPrefix
	// otherModel stands for every model name outside the catalog: a name a client typed is not echoed.
	otherModel = "other"
	sinceParam = "since"
	untilParam = "until"
)

var (
	errStatsParams = errors.New("the parameters are since and until, each once at most")
	errStatsOrder  = errors.New("since must be before until")
	errStatsPeriod = errors.New("the period is 90 days at most")
)

type statsPeriod struct {
	Since string `json:"since"`
	Until string `json:"until"`
}

type statsTotals struct {
	Requests         int64   `json:"requests"`
	Failed           int64   `json:"failed"`
	SpendUSD         float64 `json:"spend_usd"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	ActiveKeys       int     `json:"active_keys"`
}

type statsModel struct {
	Model            string  `json:"model"`
	Requests         int64   `json:"requests"`
	Failed           int64   `json:"failed"`
	SpendUSD         float64 `json:"spend_usd"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	Keys             int     `json:"keys"`

	tokens map[string]struct{}
}

type statsKey struct {
	Alias        string  `json:"alias"`
	Kind         string  `json:"kind"`
	Requests     int64   `json:"requests"`
	Failed       int64   `json:"failed"`
	SpendUSD     float64 `json:"spend_usd"`
	FirstRequest string  `json:"first_request"`
	LastRequest  string  `json:"last_request"`
	TopModel     string  `json:"top_model"`

	models map[string]int64 // requests by model
}

type statsDay struct {
	Date       string  `json:"date"`
	Requests   int64   `json:"requests"`
	SpendUSD   float64 `json:"spend_usd"`
	ActiveKeys int     `json:"active_keys"`
}

type statsReply struct {
	Period  statsPeriod  `json:"period"`
	Totals  statsTotals  `json:"totals"`
	ByModel []statsModel `json:"by_model"`
	ByKey   []statsKey   `json:"by_key"`
	ByDay   []statsDay   `json:"by_day"`
	// Upstream is absent when the egress did not answer.
	Upstream *statsUpstream `json:"upstream,omitempty"`
}

func (s *Service) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

// statsDays is the whole UTC days a request covers, first and last inclusive: the gateway keeps its sums per UTC day,
// so a period is widened to the days it touches.
func statsDays(query url.Values, now time.Time) (time.Time, time.Time, error) {
	var none time.Time
	for name, values := range query {
		if (name != sinceParam && name != untilParam) || len(values) != 1 {
			return none, none, errStatsParams
		}
	}
	until := now
	if query.Has(untilParam) {
		parsed, err := time.Parse(time.RFC3339, query.Get(untilParam))
		if err != nil {
			return none, none, errors.New("until must be an RFC 3339 time")
		}
		until = parsed
	}
	since := until.Add(-defaultStatsPeriod)
	if query.Has(sinceParam) {
		parsed, err := time.Parse(time.RFC3339, query.Get(sinceParam))
		if err != nil {
			return none, none, errors.New("since must be an RFC 3339 time")
		}
		since = parsed
	}
	if !since.Before(until) {
		return none, none, errStatsOrder
	}
	if until.Sub(since) > maxStatsPeriod {
		return none, none, errStatsPeriod
	}
	return since.UTC().Truncate(utcDay), until.Add(-time.Nanosecond).UTC().Truncate(utcDay), nil
}

// stats answers the aggregated usage of a period. It reads sums the gateway keeps per day, key and model, and returns
// of a key its alias only: no request, no token hash, and no model name from outside the catalog.
func (s *Service) stats(w http.ResponseWriter, r *http.Request) {
	first, last, err := statsDays(r.URL.Query(), s.now())
	if err != nil {
		httpjson.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	days, err := s.Gateway.DailyActivity(r.Context(), first.Format(dateLayout), last.Format(dateLayout))
	if err != nil {
		s.writeGatewayError(w, err)
		return
	}
	reply := s.aggregate(days)
	reply.Upstream = s.upstream(r.Context(), first, last)
	reply.Period = statsPeriod{Since: first.Format(time.RFC3339), Until: last.AddDate(0, 0, 1).Format(time.RFC3339)}
	s.log().Info("keys: stats read", "since", reply.Period.Since, "until", reply.Period.Until,
		"requests", reply.Totals.Requests, "active_keys", reply.Totals.ActiveKeys)
	httpjson.Write(w, http.StatusOK, reply)
}

// aggregator sums days into the reply. Token hashes key its maps and never leave it.
type aggregator struct {
	catalog []string
	totals  statsTotals
	days    []statsDay
	models  map[string]*statsModel
	keys    map[string]*statsKey // by alias
	aliases map[string]string    // by token hash
}

func (s *Service) aggregate(days []usage.DayActivity) statsReply {
	a := &aggregator{catalog: s.Models, days: []statsDay{}, models: map[string]*statsModel{}, keys: map[string]*statsKey{},
		aliases: map[string]string{}}
	for _, day := range days {
		if day.Requests == 0 {
			continue
		}
		a.totals.Requests += day.Requests
		a.totals.Failed += day.Failed
		a.totals.SpendUSD += day.SpendUSD
		a.totals.PromptTokens += day.PromptTokens
		a.totals.CompletionTokens += day.CompletionTokens
		a.days = append(a.days, statsDay{Date: day.Date, Requests: day.Requests, SpendUSD: day.SpendUSD,
			ActiveKeys: a.addKeys(day)})
		for name, model := range day.Models {
			a.addModel(name, model)
		}
	}
	a.totals.ActiveKeys = len(a.aliases)
	return statsReply{Totals: a.totals, ByModel: a.byModel(), ByKey: a.byKey(), ByDay: a.days}
}

// addKeys sums the day's keys by alias and counts those with a request.
func (a *aggregator) addKeys(day usage.DayActivity) int {
	active := 0
	for token, key := range day.Keys {
		if key.Requests == 0 {
			continue
		}
		active++
		a.aliases[token] = key.Alias
		entry := a.keys[key.Alias]
		if entry == nil {
			entry = &statsKey{Alias: key.Alias, Kind: "paid", FirstRequest: day.Date, models: map[string]int64{}}
			if strings.HasPrefix(key.Alias, bonusPrefix) {
				entry.Kind = "bonus"
			}
			a.keys[key.Alias] = entry
		}
		entry.Requests += key.Requests
		entry.Failed += key.Failed
		entry.SpendUSD += key.SpendUSD
		entry.LastRequest = day.Date
	}
	return active
}

// addModel sums one model of a day, under otherModel when the catalog does not name it.
func (a *aggregator) addModel(name string, model *usage.ModelActivity) {
	if !slices.Contains(a.catalog, name) {
		name = otherModel
	}
	entry := a.models[name]
	if entry == nil {
		entry = &statsModel{Model: name, tokens: map[string]struct{}{}}
		a.models[name] = entry
	}
	entry.Requests += model.Requests
	entry.Failed += model.Failed
	entry.SpendUSD += model.SpendUSD
	entry.PromptTokens += model.PromptTokens
	entry.CompletionTokens += model.CompletionTokens
	for token, part := range model.Keys {
		if part.Requests == 0 {
			continue
		}
		entry.tokens[token] = struct{}{}
		if alias, known := a.aliases[token]; known {
			a.keys[alias].models[name] += part.Requests
		}
	}
}

func (a *aggregator) byModel() []statsModel {
	out := make([]statsModel, 0, len(a.models))
	for _, model := range a.models {
		model.Keys = len(model.tokens)
		out = append(out, *model)
	}
	slices.SortFunc(out, func(x, y statsModel) int {
		return cmp.Or(cmp.Compare(y.SpendUSD, x.SpendUSD), cmp.Compare(y.Requests, x.Requests), cmp.Compare(x.Model, y.Model))
	})
	return out
}

func (a *aggregator) byKey() []statsKey {
	out := make([]statsKey, 0, len(a.keys))
	for _, key := range a.keys {
		for name, requests := range key.models {
			if top := key.models[key.TopModel]; requests > top || (requests == top && name < key.TopModel) {
				key.TopModel = name
			}
		}
		out = append(out, *key)
	}
	slices.SortFunc(out, func(x, y statsKey) int {
		return cmp.Or(cmp.Compare(y.SpendUSD, x.SpendUSD), cmp.Compare(y.Requests, x.Requests), cmp.Compare(x.Alias, y.Alias))
	})
	return out
}
