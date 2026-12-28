package keys

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/sealedin/gateway/router/callstats"
)

const (
	median      = 0.5
	percentile  = 0.95
	msPerSecond = 1000
)

// statsCalls is the upstream calls of one provider, one catalog id or the whole period. The timings are estimates
// from buckets, in milliseconds: first_token_ms is a stream's time from reaching the egress to its first byte,
// upstream_first_token_ms the answering upstream's own.
type statsCalls struct {
	Name                    string                  `json:"name"`
	Calls                   int64                   `json:"calls"`
	Failed                  int64                   `json:"failed"`
	FailedOver              int64                   `json:"failed_over"`
	SlowStarts              int64                   `json:"slow_starts"`
	Statuses                map[string]int64        `json:"statuses"`
	Reasons                 map[string]int64        `json:"reasons,omitempty"`
	Bodies                  []callstats.FailedReply `json:"bodies,omitempty"` // the upstreams' last answers to failed calls
	FirstTokenMSP50         int64                   `json:"first_token_ms_p50"`
	FirstTokenMSP95         int64                   `json:"first_token_ms_p95"`
	UpstreamFirstTokenMSP50 int64                   `json:"upstream_first_token_ms_p50"`
	TotalMSP50              int64                   `json:"total_ms_p50"`
	TotalMSP95              int64                   `json:"total_ms_p95"`
	OutputTokensPerSecond   float64                 `json:"output_tokens_per_second"`
	AttestWaitMSMean        int64                   `json:"attest_wait_ms_mean"`
}

// statsUpstream is what the egress counted of the period. Since is when it started counting: its sums live in memory
// for a week, so a day before Since, or the day of it, is incomplete.
type statsUpstream struct {
	Since      string       `json:"since"`
	Totals     statsCalls   `json:"totals"`
	ByProvider []statsCalls `json:"by_provider"`
	ByModel    []statsCalls `json:"by_model"`
}

func callsOf(name string, sums *callstats.Sums, bounds []int64) statsCalls {
	out := statsCalls{Name: name, Calls: sums.Calls, Failed: sums.Failed, FailedOver: sums.FailedOver,
		SlowStarts: sums.SlowStarts, Statuses: sums.Statuses, Reasons: sums.Reasons, Bodies: sums.Bodies,
		FirstTokenMSP50: sums.FirstToken.Quantile(bounds, median), FirstTokenMSP95: sums.FirstToken.Quantile(bounds, percentile),
		UpstreamFirstTokenMSP50: sums.UpstreamFirstToken.Quantile(bounds, median),
		TotalMSP50:              sums.Total.Quantile(bounds, median), TotalMSP95: sums.Total.Quantile(bounds, percentile)}
	if sums.OutputMS > 0 {
		out.OutputTokensPerSecond = float64(sums.OutputTokens) * msPerSecond / float64(sums.OutputMS)
	}
	if sums.Calls > 0 {
		out.AttestWaitMSMean = sums.AttestWaitMS / sums.Calls
	}
	return out
}

// upstream sums the egress's entries of the days first to last. It answers nil when no source is wired or the egress
// does not answer: the usage figures still go out.
func (s *Service) upstream(ctx context.Context, first, last time.Time) *statsUpstream {
	if s.Upstream == nil {
		return nil
	}
	snapshot, err := s.Upstream(ctx)
	if err != nil {
		s.log().Warn("keys: upstream stats not read", "err", err)
		return nil
	}
	from, to := first.Format(dateLayout), last.Format(dateLayout)
	var totals callstats.Sums
	providers, models := map[string]*callstats.Sums{}, map[string]*callstats.Sums{}
	for _, entry := range snapshot.Entries {
		if entry.Date < from || entry.Date > to {
			continue
		}
		totals.Add(entry.Sums)
		for name, group := range map[string]map[string]*callstats.Sums{entry.Provider: providers, entry.Model: models} {
			if group[name] == nil {
				group[name] = &callstats.Sums{}
			}
			group[name].Add(entry.Sums)
		}
	}
	list := func(group map[string]*callstats.Sums) []statsCalls {
		out := make([]statsCalls, 0, len(group))
		for name, sums := range group {
			out = append(out, callsOf(name, sums, snapshot.BoundsMS))
		}
		slices.SortFunc(out, func(x, y statsCalls) int { return cmp.Or(cmp.Compare(y.Calls, x.Calls), cmp.Compare(x.Name, y.Name)) })
		return out
	}
	return &statsUpstream{Since: snapshot.Since.Format(time.RFC3339), Totals: callsOf("", &totals, snapshot.BoundsMS),
		ByProvider: list(providers), ByModel: list(models)}
}
