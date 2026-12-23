package keys

import (
	"context"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sealedin/gateway/router/callstats"
	"github.com/sealedin/gateway/router/httpjson"
)

const (
	// PerformanceMinCalls is the fewest calls a figure is published for: below it the figure is null, so one call
	// reads neither as an outage nor as a speed, and a model one buyer uses alone tells little of that buyer.
	PerformanceMinCalls = 20
	// performanceDays is the window of the week figures, in UTC days, the current one included.
	performanceDays = 7
	// performanceTTL is how long one reading of the egress serves every reader: the route takes no key.
	performanceTTL = time.Minute

	rateDigits  = 1e4
	speedDigits = 10
)

// requestFaults are the ends of a call that are the request's own fault: they count neither for nor against an upstream.
func requestFaults() []string {
	return []string{"400", "413", "422", callstats.StatusClientGone}
}

// performanceFigures is what one window says of a model or of one upstream behind it. A figure is null when fewer
// than PerformanceMinCalls calls stand behind it. No count is published.
type performanceFigures struct {
	// SuccessRate is the served calls over all calls but the request's own faults (400, 413, 422) and clients that left.
	SuccessRate *float64 `json:"success_rate"`
	// FirstTokenMS is a stream's time from reaching the egress to the first byte of its reply, attestation and the
	// class members tried before included.
	FirstTokenMSP50 *int64 `json:"first_token_ms_p50"`
	FirstTokenMSP95 *int64 `json:"first_token_ms_p95"`
	// OutputTokensPerSecond is the output tokens of served streams over the time from their first byte to their end.
	OutputTokensPerSecond *float64 `json:"output_tokens_per_second"`
}

type performanceUpstream struct {
	Provider string             `json:"provider"`
	Today    performanceFigures `json:"today"`
	Week     performanceFigures `json:"week"`
}

type performanceModel struct {
	ID        string                `json:"id"`
	Today     performanceFigures    `json:"today"`
	Week      performanceFigures    `json:"week"`
	Upstreams []performanceUpstream `json:"upstreams"`
}

// performanceReply is the public reading of the egress's call sums. Since is when the egress started counting: its
// sums live in memory, so a restart, which every release is, starts them anew.
type performanceReply struct {
	Since    string             `json:"since"`
	Today    string             `json:"today"`     // the current UTC day
	WeekFrom string             `json:"week_from"` // the first UTC day of the week figures
	MinCalls int                `json:"min_calls"` // below it a figure is null
	Models   []performanceModel `json:"models"`    // every catalog id, by id
}

type performanceCache struct {
	mu    sync.Mutex
	at    time.Time
	reply *performanceReply // nil when the last reading failed
}

func figuresOf(sums *callstats.Sums, bounds []int64) performanceFigures {
	var out performanceFigures
	counted := sums.Calls
	for _, status := range requestFaults() {
		counted -= sums.Statuses[status]
	}
	if counted >= PerformanceMinCalls {
		rate := math.Round(float64(sums.Statuses[callstats.StatusOK])/float64(counted)*rateDigits) / rateDigits
		out.SuccessRate = &rate
	}
	if sums.FirstToken.Count() >= PerformanceMinCalls {
		p50, p95 := sums.FirstToken.Quantile(bounds, median), sums.FirstToken.Quantile(bounds, percentile)
		out.FirstTokenMSP50, out.FirstTokenMSP95 = &p50, &p95
		if sums.OutputMS > 0 {
			speed := math.Round(float64(sums.OutputTokens)*msPerSecond/float64(sums.OutputMS)*speedDigits) / speedDigits
			out.OutputTokensPerSecond = &speed
		}
	}
	return out
}

// egressID is the id the egress counts a catalog id under: a class id as it is, a model of one upstream without the
// provider in front.
func egressID(catalogID string) string {
	if _, rest, single := strings.Cut(catalogID, "/"); single {
		return rest
	}
	return catalogID
}

type performanceSums struct{ today, week callstats.Sums }

func (p *performanceSums) add(entry callstats.Entry, today string) {
	p.week.Add(entry.Sums)
	if entry.Date == today {
		p.today.Add(entry.Sums)
	}
}

// sumPerformance adds up the entries of the week by egress id, and under each id by the provider a call ended on.
func sumPerformance(entries []callstats.Entry, weekFrom, today string) (map[string]*performanceSums,
	map[string]map[string]*performanceSums) {
	models, upstreams := map[string]*performanceSums{}, map[string]map[string]*performanceSums{}
	for _, entry := range entries {
		if entry.Date < weekFrom || entry.Date > today {
			continue
		}
		if models[entry.Model] == nil {
			models[entry.Model], upstreams[entry.Model] = &performanceSums{}, map[string]*performanceSums{}
		}
		models[entry.Model].add(entry, today)
		if entry.Provider == "" {
			continue
		}
		if upstreams[entry.Model][entry.Provider] == nil {
			upstreams[entry.Model][entry.Provider] = &performanceSums{}
		}
		upstreams[entry.Model][entry.Provider].add(entry, today)
	}
	return models, upstreams
}

// performanceOf turns a snapshot into the reply: every catalog id, with the upstreams that ended a call for it.
func (s *Service) performanceOf(snapshot callstats.Snapshot, now time.Time) *performanceReply {
	today := now.UTC().Format(dateLayout)
	weekFrom := now.UTC().AddDate(0, 0, 1-performanceDays).Format(dateLayout)
	models, upstreams := sumPerformance(snapshot.Entries, weekFrom, today)
	reply := &performanceReply{Since: snapshot.Since.Format(time.RFC3339), Today: today, WeekFrom: weekFrom,
		MinCalls: PerformanceMinCalls, Models: make([]performanceModel, 0, len(s.Models))}
	for _, id := range slices.Sorted(slices.Values(s.Models)) {
		model := performanceModel{ID: id, Upstreams: []performanceUpstream{}}
		if sums := models[egressID(id)]; sums != nil {
			model.Today, model.Week = figuresOf(&sums.today, snapshot.BoundsMS), figuresOf(&sums.week, snapshot.BoundsMS)
		}
		byProvider := upstreams[egressID(id)]
		for _, provider := range slices.Sorted(maps.Keys(byProvider)) {
			sums := byProvider[provider]
			model.Upstreams = append(model.Upstreams, performanceUpstream{Provider: provider,
				Today: figuresOf(&sums.today, snapshot.BoundsMS), Week: figuresOf(&sums.week, snapshot.BoundsMS)})
		}
		reply.Models = append(reply.Models, model)
	}
	return reply
}

// performance answers the public figures: success rate, time to first token and speed of every catalog id and of
// each upstream behind it, for the current UTC day and the last seven. It takes no key and publishes no count, no
// status and nothing of a request or a key; one reading of the egress serves every reader for performanceTTL.
func (s *Service) performance(w http.ResponseWriter, r *http.Request) {
	reply := s.readPerformance(r.Context())
	if reply == nil {
		httpjson.Error(w, http.StatusServiceUnavailable, "the figures are not available now")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=60")
	httpjson.Write(w, http.StatusOK, reply)
}

func (s *Service) readPerformance(ctx context.Context) *performanceReply {
	if s.Upstream == nil {
		return nil
	}
	cache := &s.perf
	cache.mu.Lock()
	defer cache.mu.Unlock()
	now := s.now()
	if !cache.at.IsZero() && now.Sub(cache.at) < performanceTTL {
		return cache.reply
	}
	// The reading serves every waiter, so the first caller's hang-up must not abort it.
	snapshot, err := s.Upstream(context.WithoutCancel(ctx))
	cache.at = now
	if err != nil {
		s.log().Warn("keys: upstream stats not read", "err", err)
		cache.reply = nil
		return nil
	}
	cache.reply = s.performanceOf(snapshot, now)
	return cache.reply
}
