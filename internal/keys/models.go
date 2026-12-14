package keys

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/sealedin/gateway/internal/httpjson"
)

const (
	// routeSyncBudget bounds a pass the operator asked for: below the listener's 10 s write timeout, so a long pass
	// answers as partial and is called again, not torn.
	routeSyncBudget = 7 * time.Second
	// startSyncBudget bounds a pass at start, which nobody waits for.
	startSyncBudget = 2 * time.Minute
)

// ModelSync is the outcome of one pass over the keys, as counts: it names no key.
type ModelSync struct {
	Keys    int  `json:"keys"`    // keys the gateway holds
	Updated int  `json:"updated"` // keys whose scope was changed
	Failed  int  `json:"failed"`  // keys the gateway refused to change
	Partial bool `json:"partial"` // the budget ran out before every key was reached
}

// done reports a pass that left nothing to do again.
func (m ModelSync) done() bool {
	return m.Failed == 0 && !m.Partial
}

// SyncModels scopes every key to the measured catalog. A key carries the catalog of the release that issued it, so a
// model added since is refused to it until this runs. Every issuer of ours (the operator, sales, the bonus service
// through the operator's route) scopes a key to that one catalog, so one scope fits them all. A key with no model list
// is not one this service issued and is left alone. Only the scope is written; one key's failure does not stop the
// rest, and a repeat changes nothing, so a pass that failed or ran out of time is simply run again. The time of a pass
// is the caller's: when ctx ends, the pass stops and says it was partial.
func (s *Service) SyncModels(ctx context.Context) (ModelSync, error) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	all, err := s.Gateway.Keys(ctx)
	if err != nil {
		return ModelSync{}, err
	}
	result := ModelSync{Keys: len(all)}
	catalog := slices.Sorted(slices.Values(s.Models))
	for _, key := range all {
		if len(key.Models) == 0 || slices.Equal(slices.Sorted(slices.Values(key.Models)), catalog) {
			continue
		}
		err = s.Gateway.SetModels(ctx, key.Token, s.Models)
		switch {
		case ctx.Err() != nil:
			result.Partial = true
		case err != nil:
			result.Failed++
		default:
			result.Updated++
		}
		if result.Partial {
			break
		}
	}
	s.log().Info("keys: models synced", "keys", result.Keys, "updated", result.Updated, "failed", result.Failed,
		"partial", result.Partial)
	return result, nil
}

// SyncModelsAtStart runs the pass once the gateway answers, so a release with a new catalog needs no call by hand. It
// tries a bounded number of times, wait apart, and gives up with a warning: the operator's route remains.
func (s *Service) SyncModelsAtStart(ctx context.Context, attempts int, wait time.Duration) {
	for range attempts {
		if s.syncWithin(ctx, startSyncBudget) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
	s.log().Warn("keys: models not synced at start, call POST /v1/keys/models", "attempts", attempts)
}

// syncWithin runs one pass in the given time and reports whether it left nothing to do again.
func (s *Service) syncWithin(ctx context.Context, budget time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	result, err := s.SyncModels(ctx)
	return err == nil && result.done()
}

func (s *Service) syncModels(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), routeSyncBudget)
	defer cancel()
	result, err := s.SyncModels(ctx)
	if err != nil {
		s.writeGatewayError(w, err)
		return
	}
	httpjson.Write(w, http.StatusOK, result)
}
