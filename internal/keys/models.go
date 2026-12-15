package keys

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/sealedin/gateway/internal/httpjson"
	"github.com/sealedin/gateway/internal/limits"
)

const (
	// routeSyncBudget bounds a pass the operator asked for, so a long pass answers as partial and is called again.
	routeSyncBudget = limits.OperatorReply
	// startSyncBudget bounds one pass at start, which nobody waits for.
	startSyncBudget = 2 * time.Minute
)

// ErrSyncRunning says a pass over the keys is under way; a second one is refused, not queued.
var ErrSyncRunning = errors.New("keys: a model sync is running")

// ModelSync is the outcome of one pass over the keys, as counts: it names no key.
type ModelSync struct {
	Keys    int  `json:"keys"`    // keys the gateway holds
	Updated int  `json:"updated"` // keys whose scope was changed
	Failed  int  `json:"failed"`  // keys the gateway refused to change
	Skipped int  `json:"skipped"` // keys left alone: their scope is not one this service gave
	Partial bool `json:"partial"` // the budget ran out before every key was reached
}

// SyncModels scopes every key of ours to the measured catalog. A key carries the catalog of the release that issued
// it, so a model added since is refused to it until this runs. Every issuer of ours (the operator, sales, the bonus
// service through the operator's route) scopes a key to that one catalog, so one scope fits them all. A key is ours
// when its model list is not empty and names only ids sold now or retired: any other key was scoped by someone else
// and is left alone, and counted as skipped: a count that grows after a release means a model was removed without
// being added to the retired ids. Only the scope is written; one key's failure does not stop the rest, and a repeat changes
// nothing, so a pass that failed or ran out of time is simply run again. The time of a pass is the caller's: when ctx
// ends, the pass stops and says it was partial. One pass runs at a time: a second is refused with ErrSyncRunning.
func (s *Service) SyncModels(ctx context.Context) (ModelSync, error) {
	result, err := s.pass(ctx)
	if err != nil && !errors.Is(err, ErrSyncRunning) && ctx.Err() != nil {
		return ModelSync{Partial: true}, nil //nolint:nilerr // out of time while the keys were being read: partial, not failed
	}
	return result, err
}

// pass is one pass; an error means the keys could not be read, or another pass holds them.
func (s *Service) pass(ctx context.Context) (ModelSync, error) {
	if !s.syncMu.TryLock() {
		return ModelSync{}, ErrSyncRunning
	}
	defer s.syncMu.Unlock()
	all, err := s.Gateway.Keys(ctx)
	if err != nil {
		return ModelSync{}, err
	}
	result := ModelSync{Keys: len(all)}
	catalog := slices.Sorted(slices.Values(s.Models))
	var refused error // the first refusal: a path and a status, never a key
	for _, key := range all {
		if !s.ours(key.Models) {
			result.Skipped++
			continue
		}
		if slices.Equal(slices.Sorted(slices.Values(key.Models)), catalog) {
			continue
		}
		if ctx.Err() != nil {
			result.Partial = true
			break
		}
		switch err = s.Gateway.SetModels(ctx, key.Token, s.Models); {
		case err == nil:
			result.Updated++
		case ctx.Err() != nil:
			result.Partial = true
		default:
			result.Failed++
			if refused == nil {
				refused = err
			}
		}
		if result.Partial {
			break
		}
	}
	attrs := []any{"keys", result.Keys, "updated", result.Updated, "failed", result.Failed, "skipped", result.Skipped,
		"partial", result.Partial}
	if refused != nil {
		s.log().Warn("keys: models synced, some keys refused", append(attrs, "first_refusal", refused)...)
		return result, nil
	}
	s.log().Info("keys: models synced", attrs...)
	return result, nil
}

// ours reports a scope this service gave: not empty, and nothing in it but ids sold now or retired.
func (s *Service) ours(models []string) bool {
	if len(models) == 0 {
		return false
	}
	for _, m := range models {
		if !slices.Contains(s.Models, m) && !slices.Contains(s.Retired, m) {
			return false
		}
	}
	return true
}

// SyncModelsAtStart runs one pass once the gateway answers, so a release with a new catalog needs no call by hand. It
// tries again, wait apart, while the keys cannot be read or the operator's own pass holds them, and for no longer than
// deadline in all; the first pass of its own that read them ends it, whatever it left undone. What is left is logged
// with its cause: the operator's route remains.
func (s *Service) SyncModelsAtStart(ctx context.Context, deadline, wait time.Duration) {
	within, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	for attempt := 1; ; attempt++ {
		result, err := s.passWithin(within, startSyncBudget)
		if err == nil {
			if result.Failed > 0 || result.Partial {
				s.log().Warn("keys: models not fully synced at start, call POST /v1/keys/models", "keys", result.Keys,
					"updated", result.Updated, "failed", result.Failed, "skipped", result.Skipped, "partial", result.Partial)
			}
			return
		}
		select {
		case <-within.Done():
			if ctx.Err() == nil {
				s.log().Warn("keys: models not synced at start, call POST /v1/keys/models", "attempts", attempt, "err", err)
			}
			return
		case <-time.After(wait):
			s.log().Info("keys: models not synced yet", "attempt", attempt, "err", err)
		}
	}
}

// passWithin runs one pass in the given time.
func (s *Service) passWithin(ctx context.Context, budget time.Duration) (ModelSync, error) {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return s.pass(ctx)
}

func (s *Service) syncModels(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), routeSyncBudget)
	defer cancel()
	result, err := s.SyncModels(ctx)
	switch {
	case errors.Is(err, ErrSyncRunning):
		httpjson.Error(w, http.StatusConflict, "a pass is running")
	case err != nil:
		s.writeGatewayError(w, err)
	default:
		httpjson.Write(w, http.StatusOK, result)
	}
}
