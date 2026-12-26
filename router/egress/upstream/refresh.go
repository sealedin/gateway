package upstream

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// refreshBackoff is how long a failed refresh of an upstream's attestation holds the next one off.
const refreshBackoff = 10 * time.Second

// States keeps one attestation state per id, a chute or a model, made on first use.
type States[T any] struct {
	mu  sync.Mutex
	all map[string]*T
}

// Get returns the state of id.
func (s *States[T]) Get(id string) *T {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.all[id]
	if !ok {
		if s.all == nil {
			s.all = map[string]*T{}
		}
		state = new(T)
		s.all[id] = state
	}
	return state
}

// Refresh guards the refresh of one state, whose lock the caller holds.
type Refresh struct {
	failed time.Time
	err    error
}

// Run refreshes what within budget. The refresh serves every waiter on the state, so the first caller's cancellation
// does not abort it. A refresh that failed is not repeated for a moment: the calls meanwhile fail closed with its
// reason.
func (r *Refresh) Run(ctx context.Context, now func() time.Time, budget time.Duration, what string,
	refresh func(context.Context) error) error {
	if now().Sub(r.failed) < refreshBackoff {
		return WithReason(fmt.Errorf("%w: %s: last refresh failed: %w", ErrNoAttestedInstance, what, r.err), Reason(r.err))
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
	defer cancel()
	if err := refresh(ctx); err != nil {
		r.failed, r.err = now(), err
		return err
	}
	return nil
}
