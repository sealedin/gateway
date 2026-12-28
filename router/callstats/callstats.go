// Package callstats sums the egress's upstream calls per UTC day, catalog id and provider: counts and timings, nothing
// of a request, a served reply or a key. Of a failed call it keeps the start of what the upstream answered, for the
// operator to tell why. The egress records; the identity reads the sums for the operator's stats.
package callstats

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"sync"
	"time"
)

const (
	// StatusOK is the end of a served call.
	StatusOK = "200"
	// StatusClientGone is the end of a call whose client left: like StatusOK, no failure of an upstream.
	StatusClientGone = "client_gone"
	// Route is where the egress serves its sums on the compose network.
	Route = "/stats"

	dateLayout = "2006-01-02"
	// keptDays is how many UTC days the sums cover: a week to report and the day it is read on.
	keptDays     = 8
	maxReplySize = 4 << 20
	// keptBodies is how many answers of failed calls a Sums holds: the last distinct ones.
	keptBodies = 3
)

// boundsMS are the upper bounds of the timing buckets, in milliseconds; one more bucket takes the rest.
func boundsMS() []int64 {
	return []int64{100, 250, 500, 1000, 2000, 3000, 5000, 10_000, 20_000, 30_000, 60_000, 120_000, 300_000}
}

// Call is one finished upstream call as the egress saw it.
type Call struct {
	Model, Provider  string
	Status           string // StatusOK, or what ended the call
	Reason           string // a failure's fixed word, when its source names one
	Body             string // the start of what the upstream answered a failed call with, already bounded
	RetryAfter       string // that answer's Retry-After header
	Stream           bool
	Skipped          int // members of the class tried before the one the call ended on
	SlowStarts       int // those of them left for not starting in time
	Start            time.Time
	Sent             time.Time // zero if the request never left
	FirstByte        time.Time // zero if no reply started
	End              time.Time
	AttestWait       time.Duration
	CompletionTokens *int
}

// Timing is a histogram over the buckets of a Snapshot and the sum of what it counted.
type Timing struct {
	Counts []int64 `json:"counts"`
	SumMS  int64   `json:"sum_ms"`
}

func (t *Timing) observe(d time.Duration) {
	bounds := boundsMS()
	if t.Counts == nil {
		t.Counts = make([]int64, len(bounds)+1)
	}
	ms := d.Milliseconds()
	bucket := len(bounds)
	for i, bound := range bounds {
		if ms <= bound {
			bucket = i
			break
		}
	}
	t.Counts[bucket]++
	t.SumMS += ms
}

func (t *Timing) add(other Timing) {
	// A timing that counted nothing has no buckets: it must not fix the length of the sum.
	if len(t.Counts) < len(other.Counts) {
		t.Counts = append(t.Counts, make([]int64, len(other.Counts)-len(t.Counts))...)
	}
	for i, n := range other.Counts {
		t.Counts[i] += n
	}
	t.SumMS += other.SumMS
}

// Count is how many calls the timing holds.
func (t *Timing) Count() int64 {
	var total int64
	for _, n := range t.Counts {
		total += n
	}
	return total
}

// Quantile estimates the q-quantile in milliseconds, linear inside its bucket; the open last bucket answers its
// lower bound. Zero when nothing was counted.
func (t *Timing) Quantile(bounds []int64, q float64) int64 {
	total := t.Count()
	if total == 0 {
		return 0
	}
	rank := q * float64(total)
	var seen, lower int64
	for i, n := range t.Counts {
		if i >= len(bounds) {
			break
		}
		if n > 0 && float64(seen+n) >= rank {
			return lower + int64(math.Round((rank-float64(seen))/float64(n)*float64(bounds[i]-lower)))
		}
		seen += n
		lower = bounds[i]
	}
	return lower
}

// FailedReply is what an upstream answered a failed call with. It may quote the request: it is for the operator alone.
type FailedReply struct {
	At         time.Time `json:"at"` // when the last call with this answer ended, to the second
	Status     string    `json:"status"`
	Body       string    `json:"body"`
	RetryAfter string    `json:"retry_after,omitempty"`
}

// Sums is what a set of calls adds up to.
type Sums struct {
	Calls      int64            `json:"calls"`
	Failed     int64            `json:"failed"`           // every end but StatusOK and StatusClientGone
	Statuses   map[string]int64 `json:"statuses"`         // calls by how they ended
	Reasons    map[string]int64 `json:"reasons"`          // failed calls by the word their source gave them, where it gave one
	Bodies     []FailedReply    `json:"bodies,omitempty"` // the last keptBodies distinct answers of failed calls, oldest first
	FailedOver int64            `json:"failed_over"`      // calls that went past the first member of their class
	SlowStarts int64            `json:"slow_starts"`      // members left for not starting a stream in time
	// FirstToken is a stream's time from its arrival at the egress to the first byte of its reply, attestation and
	// members tried before included; UpstreamFirstToken is the answering member's own, from the request leaving.
	FirstToken         Timing `json:"first_token"`
	UpstreamFirstToken Timing `json:"upstream_first_token"`
	Total              Timing `json:"total"` // served calls, arrival to end
	// OutputTokens over OutputMS is the speed of generation: the tokens of served streams and the time from their
	// first byte to their end.
	OutputTokens int64 `json:"output_tokens"`
	OutputMS     int64 `json:"output_ms"`
	AttestWaitMS int64 `json:"attest_wait_ms"`
}

func (s *Sums) record(c Call) {
	s.Calls++
	if s.Statuses == nil {
		s.Statuses = map[string]int64{}
	}
	s.Statuses[c.Status]++
	if c.Status != StatusOK && c.Status != StatusClientGone {
		s.Failed++
		if c.Reason != "" {
			if s.Reasons == nil {
				s.Reasons = map[string]int64{}
			}
			s.Reasons[c.Reason]++
		}
		if c.Body != "" || c.RetryAfter != "" {
			s.keep(FailedReply{At: c.End.UTC().Truncate(time.Second), Status: c.Status, Body: c.Body, RetryAfter: c.RetryAfter})
		}
	}
	if c.Skipped > 0 {
		s.FailedOver++
	}
	s.SlowStarts += int64(c.SlowStarts)
	s.AttestWaitMS += c.AttestWait.Milliseconds()
	started := c.Stream && !c.FirstByte.IsZero()
	if started {
		s.FirstToken.observe(c.FirstByte.Sub(c.Start))
		if !c.Sent.IsZero() {
			s.UpstreamFirstToken.observe(c.FirstByte.Sub(c.Sent))
		}
	}
	if c.Status != StatusOK {
		return
	}
	s.Total.observe(c.End.Sub(c.Start))
	if started && c.CompletionTokens != nil {
		s.OutputTokens += int64(*c.CompletionTokens)
		s.OutputMS += c.End.Sub(c.FirstByte).Milliseconds()
	}
}

// keep adds reply to the answers held: one with the same status and body is kept once, at its later time, and past
// keptBodies the oldest leaves.
func (s *Sums) keep(reply FailedReply) {
	same := slices.IndexFunc(s.Bodies, func(have FailedReply) bool { return have.Status == reply.Status && have.Body == reply.Body })
	switch {
	case same < 0:
		s.Bodies = append(s.Bodies, reply)
	case reply.At.After(s.Bodies[same].At):
		s.Bodies[same] = reply
	default:
		return
	}
	slices.SortStableFunc(s.Bodies, func(x, y FailedReply) int { return x.At.Compare(y.At) })
	if len(s.Bodies) > keptBodies {
		s.Bodies = slices.Clone(s.Bodies[len(s.Bodies)-keptBodies:])
	}
}

// Add adds other to s.
func (s *Sums) Add(other Sums) {
	s.Calls += other.Calls
	s.Failed += other.Failed
	if s.Statuses == nil {
		s.Statuses = map[string]int64{}
	}
	for status, n := range other.Statuses {
		s.Statuses[status] += n
	}
	for reason, n := range other.Reasons {
		if s.Reasons == nil {
			s.Reasons = map[string]int64{}
		}
		s.Reasons[reason] += n
	}
	for _, reply := range other.Bodies {
		s.keep(reply)
	}
	s.FailedOver += other.FailedOver
	s.SlowStarts += other.SlowStarts
	s.FirstToken.add(other.FirstToken)
	s.UpstreamFirstToken.add(other.UpstreamFirstToken)
	s.Total.add(other.Total)
	s.OutputTokens += other.OutputTokens
	s.OutputMS += other.OutputMS
	s.AttestWaitMS += other.AttestWaitMS
}

// Entry is the sums of one UTC day, catalog id and provider.
type Entry struct {
	Sums

	Date     string `json:"date"` // YYYY-MM-DD
	Model    string `json:"model"`
	Provider string `json:"provider"` // of the member a call ended on; empty when it reached none
}

// Snapshot is everything a Recorder holds. Since is when it started counting: the sums live in memory, so a restart
// of the egress starts them anew.
type Snapshot struct {
	Since    time.Time `json:"since"`
	BoundsMS []int64   `json:"bounds_ms"`
	Entries  []Entry   `json:"entries"`
}

type entryKey struct{ date, model, provider string }

// Recorder sums calls in memory for the last keptDays UTC days.
type Recorder struct {
	mu      sync.Mutex
	since   time.Time
	entries map[entryKey]*Sums
}

// NewRecorder starts counting at now.
func NewRecorder(now time.Time) *Recorder {
	return &Recorder{since: now.UTC(), entries: map[entryKey]*Sums{}}
}

// Record adds a call to the day it ended on and drops the days no longer kept.
func (r *Recorder) Record(c Call) {
	end := c.End.UTC()
	key := entryKey{date: end.Format(dateLayout), model: c.Model, provider: c.Provider}
	oldest := end.AddDate(0, 0, 1-keptDays).Format(dateLayout)
	r.mu.Lock()
	defer r.mu.Unlock()
	sums := r.entries[key]
	if sums == nil {
		for old := range r.entries {
			if old.date < oldest {
				delete(r.entries, old)
			}
		}
		sums = &Sums{}
		r.entries[key] = sums
	}
	sums.record(c)
}

// Snapshot copies the sums out.
func (r *Recorder) Snapshot() Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := Snapshot{Since: r.since, BoundsMS: boundsMS(), Entries: make([]Entry, 0, len(r.entries))}
	for key, sums := range r.entries {
		entry := Entry{Date: key.date, Model: key.model, Provider: key.provider}
		entry.Add(*sums)
		out.Entries = append(out.Entries, entry)
	}
	return out
}

// Handler answers the snapshot as JSON.
func (r *Recorder) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.Snapshot())
	}
}

// Fetch reads a Recorder's snapshot from the egress at baseURL.
func Fetch(ctx context.Context, client *http.Client, baseURL string) (Snapshot, error) {
	var out Snapshot
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+Route, nil)
	if err != nil {
		return out, fmt.Errorf("callstats: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return out, fmt.Errorf("callstats: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("callstats: HTTP %d", resp.StatusCode)
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, maxReplySize)).Decode(&out); err != nil {
		return out, fmt.Errorf("callstats: %w", err)
	}
	return out, nil
}
