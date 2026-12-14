package usage

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sealedin/gateway/internal/limits"
)

const (
	// activityPageSize is the spend rows one page aggregates: small enough that a page with every breakdown LiteLLM
	// adds stays well under maxReplyBytes.
	activityPageSize = 50
	// maxActivityPages bounds one read: a period that needs more is refused, not half-read.
	maxActivityPages = 2000
	// activityBudget bounds the time of one read, however many pages it takes; a period too long for it fails with
	// an answer instead of a torn reply.
	activityBudget = limits.OperatorReply
)

// Activity is the additive figures of some requests.
type Activity struct {
	Requests         int64
	Failed           int64
	SpendUSD         float64
	PromptTokens     int64
	CompletionTokens int64
}

func (a *Activity) add(m activityMetrics) {
	a.Requests += m.Requests
	a.Failed += m.Failed
	a.SpendUSD += m.Spend
	a.PromptTokens += m.PromptTokens
	a.CompletionTokens += m.CompletionTokens
}

// KeyActivity is one key's figures with its alias, empty when it has none.
type KeyActivity struct {
	Activity

	Alias string
}

// ModelActivity is one served model's figures and their split by key token hash.
type ModelActivity struct {
	Activity

	Keys map[string]*Activity
}

// DayActivity is one UTC day: its figures and their split by served model and by key token hash.
type DayActivity struct {
	Activity

	Date   string // YYYY-MM-DD
	Models map[string]*ModelActivity
	Keys   map[string]*KeyActivity
}

type activityMetrics struct {
	Spend            float64 `json:"spend"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	Failed           int64   `json:"failed_requests"`
	Requests         int64   `json:"api_requests"`
}

// activityKey reads a key's figures and, of what LiteLLM knows about the key, its alias only.
type activityKey struct {
	Metrics  activityMetrics `json:"metrics"`
	Metadata struct {
		KeyAlias string `json:"key_alias"`
	} `json:"metadata"`
}

type activityModelGroup struct {
	Metrics activityMetrics        `json:"metrics"`
	Keys    map[string]activityKey `json:"api_key_breakdown"`
}

type activityResult struct {
	Date      string          `json:"date"`
	Metrics   activityMetrics `json:"metrics"`
	Breakdown struct {
		ModelGroups map[string]activityModelGroup `json:"model_groups"`
		APIKeys     map[string]activityKey        `json:"api_keys"`
	} `json:"breakdown"`
}

type activityPage struct {
	Results  []activityResult `json:"results"`
	Metadata struct {
		TotalPages int `json:"total_pages"`
	} `json:"metadata"`
}

// merge adds one page's part of the day.
func (d *DayActivity) merge(result activityResult) {
	d.add(result.Metrics)
	for token, key := range result.Breakdown.APIKeys {
		if d.Keys[token] == nil {
			d.Keys[token] = &KeyActivity{}
		}
		d.Keys[token].add(key.Metrics)
		d.Keys[token].Alias = key.Metadata.KeyAlias
	}
	for name, group := range result.Breakdown.ModelGroups {
		if d.Models[name] == nil {
			d.Models[name] = &ModelActivity{Keys: map[string]*Activity{}}
		}
		d.Models[name].merge(group)
	}
}

func (m *ModelActivity) merge(group activityModelGroup) {
	m.add(group.Metrics)
	for token, key := range group.Keys {
		if m.Keys[token] == nil {
			m.Keys[token] = &Activity{}
		}
		m.Keys[token].add(key.Metrics)
	}
}

// DailyActivity reads the aggregates LiteLLM keeps per UTC day, key and model for the days start to end inclusive
// (YYYY-MM-DD), through /user/daily/activity, oldest day first. No request row is read: the figures are sums. A day can
// come back on several pages, each with a part of its figures, so the pages are added up.
func (g *Gateway) DailyActivity(ctx context.Context, start, end string) ([]DayActivity, error) {
	const path = "/user/daily/activity"
	ctx, cancel := context.WithTimeout(ctx, activityBudget)
	defer cancel()
	days := map[string]*DayActivity{}
	for page := 1; ; page++ {
		if page > maxActivityPages {
			return nil, fmt.Errorf("usage: %s: more than %d pages", path, maxActivityPages)
		}
		query := url.Values{"start_date": {start}, "end_date": {end}, "page": {strconv.Itoa(page)},
			"page_size": {strconv.Itoa(activityPageSize)}}
		var reply activityPage
		if err := g.get(ctx, path, query, &reply); err != nil {
			return nil, err
		}
		for _, result := range reply.Results {
			if days[result.Date] == nil {
				days[result.Date] = &DayActivity{Date: result.Date, Models: map[string]*ModelActivity{},
					Keys: map[string]*KeyActivity{}}
			}
			days[result.Date].merge(result)
		}
		if page >= reply.Metadata.TotalPages {
			break
		}
	}
	out := make([]DayActivity, 0, len(days))
	for _, day := range days {
		out = append(out, *day)
	}
	slices.SortFunc(out, func(a, b DayActivity) int { return strings.Compare(a.Date, b.Date) })
	return out, nil
}
