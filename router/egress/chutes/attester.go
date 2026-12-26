package chutes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/sealedin/gateway/router/egress/upstream"
)

const (
	verifyWorkers    = 8                // each verification is a DCAP check plus an NRAS round trip
	nonceSafety      = 5 * time.Second  // nonces this close to expiry are discarded
	nonceTTLFallback = 55 * time.Second // when the API omits nonce_expires_in (documented as 60)
	refreshBackoff   = 10 * time.Second
	// rejectTTL is how long a rejected instance is left alone: its rejection may be a passing fault of a verifier's
	// collateral, and asking for its evidence on every refresh is what the API rate-limits.
	rejectTTL = 30 * time.Minute
	// An evidence read that failed is not repeated before evidenceBackoff, or the API's Retry-After up to the maximum.
	evidenceBackoff    = time.Minute
	evidenceBackoffMax = 10 * time.Minute
	checkNoEvidence    = "no_evidence"
)

// Target is one request's destination: a verified instance and a single-use invocation nonce.
type Target struct {
	ChuteID    string
	InstanceID string
	Pubkey     string
	Nonce      string
}

// InstanceVerifier is the per-instance check; *Verifier in production, a stub in attester tests.
type InstanceVerifier interface {
	Verify(ctx context.Context, ev Evidence, nonceHex, pubkeyB64 string) (*Verified, error)
}

// Attester keeps per chute the nonce pool and the verdict on each listed instance's E2EE key. A key is attested once:
// the evidence binds it to the measured enclave, which alone holds its private half, and a restarted instance comes
// back with a new key. So a verified key stays verified for as long as the instance lists it and this process lives.
type Attester struct {
	api      string
	apiKey   string
	get      getter
	verifier InstanceVerifier
	now      func() time.Time
	log      *slog.Logger

	mu     sync.Mutex
	chutes map[string]*chuteState
}

type getter func(ctx context.Context, url, apiKey string) ([]byte, error)

type chuteState struct {
	mu            sync.Mutex
	verified      map[string]*Verified
	rejected      map[string]rejection
	evidenceRetry time.Time // no evidence read before this
	evidenceErr   error     // why
	pool          []poolInstance
	poolEnd       time.Time
	lastFailed    time.Time
	lastErr       error
	lastCheck     string // the check the last rejected instance failed
}

// rejection is an instance that did not pass with the key it listed at the time.
type rejection struct {
	pubkey string
	at     time.Time
}

type poolInstance struct {
	id     string
	pubkey string
	nonces []string
}

type e2eInstances struct {
	Instances []struct {
		InstanceID string   `json:"instance_id"`
		Pubkey     string   `json:"e2e_pubkey"`
		Nonces     []string `json:"nonces"`
	} `json:"instances"`
	NonceExpiresIn int `json:"nonce_expires_in"`
}

// NewAttester returns an attester for the Chutes API at api.
func NewAttester(api, apiKey string, client *http.Client, verifier InstanceVerifier, log *slog.Logger) *Attester {
	get := func(ctx context.Context, url, apiKey string) ([]byte, error) { return get(ctx, client, url, apiKey) }
	return &Attester{api: api, apiKey: apiKey, get: get, verifier: verifier, now: time.Now, log: log,
		chutes: map[string]*chuteState{}}
}

// Take returns a verified instance of chuteID with a single-use nonce; it fails closed.
func (a *Attester) Take(ctx context.Context, chuteID string) (Target, error) {
	state := a.state(chuteID)
	state.mu.Lock()
	defer state.mu.Unlock()
	if target, ok := a.take(state, chuteID); ok {
		return target, nil
	}
	if a.now().Sub(state.lastFailed) < refreshBackoff {
		return Target{}, fmt.Errorf("%w: chute %s: last refresh failed: %w", upstream.ErrNoAttestedInstance, chuteID, state.lastErr)
	}
	// The refresh serves every waiter on this chute, so the first caller's cancellation must not abort it.
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), evidenceBudget)
	defer cancel()
	if err := a.refresh(refreshCtx, state, chuteID); err != nil {
		state.lastFailed, state.lastErr = a.now(), err
		return Target{}, err
	}
	if target, ok := a.take(state, chuteID); ok {
		return target, nil
	}
	return Target{}, upstream.WithReason(fmt.Errorf("%w: chute %s", upstream.ErrNoAttestedInstance, chuteID), a.emptyReason(state))
}

// emptyReason names why a fresh pool gave no target: no instance listed, none that passed (with the check the last
// one failed), or none with a nonce left.
func (a *Attester) emptyReason(state *chuteState) string {
	if len(state.pool) == 0 {
		return "none_listed"
	}
	for _, inst := range state.pool {
		if current(state.verified[inst.id], inst.pubkey) {
			return "no_nonces"
		}
	}
	return "none_verified_" + state.lastCheck
}

func (a *Attester) state(chuteID string) *chuteState {
	a.mu.Lock()
	defer a.mu.Unlock()
	state, ok := a.chutes[chuteID]
	if !ok {
		state = &chuteState{verified: map[string]*Verified{}, rejected: map[string]rejection{}}
		a.chutes[chuteID] = state
	}
	return state
}

func (a *Attester) take(state *chuteState, chuteID string) (Target, bool) {
	if a.now().After(state.poolEnd) {
		return Target{}, false
	}
	for i := range state.pool {
		inst := &state.pool[i]
		if len(inst.nonces) == 0 || !current(state.verified[inst.id], inst.pubkey) {
			continue
		}
		nonce := inst.nonces[0]
		inst.nonces = inst.nonces[1:]
		return Target{ChuteID: chuteID, InstanceID: inst.id, Pubkey: inst.pubkey, Nonce: nonce}, true
	}
	return Target{}, false
}

// current says v is the verdict on the key the instance lists now.
func current(v *Verified, pubkey string) bool {
	return v != nil && v.Pubkey == pubkey
}

func (a *Attester) refresh(ctx context.Context, state *chuteState, chuteID string) error {
	body, err := a.get(ctx, instancesURL(a.api, chuteID), a.apiKey)
	if err != nil {
		return upstream.WithReason(fmt.Errorf("chutes: instances for %s: %w", chuteID, err), fetchReason("instances", err))
	}
	var listed e2eInstances
	if err = json.Unmarshal(body, &listed); err != nil {
		return fmt.Errorf("chutes: instances for %s: %w", chuteID, err)
	}
	ttl := nonceTTLFallback
	if listed.NonceExpiresIn > 0 {
		ttl = time.Duration(listed.NonceExpiresIn) * time.Second
	}
	now := a.now()
	pool := make([]poolInstance, 0, len(listed.Instances))
	stale := map[string]string{}
	servable := false
	present := make(map[string]bool, len(listed.Instances))
	for _, inst := range listed.Instances {
		present[inst.InstanceID] = true
		if inst.Pubkey == "" || len(inst.Nonces) == 0 {
			continue
		}
		pool = append(pool, poolInstance{id: inst.InstanceID, pubkey: inst.Pubkey, nonces: inst.Nonces})
		refused, known := state.rejected[inst.InstanceID]
		switch {
		case current(state.verified[inst.InstanceID], inst.Pubkey):
			servable = true
		case !known || refused.pubkey != inst.Pubkey || now.Sub(refused.at) >= rejectTTL:
			stale[inst.InstanceID] = inst.Pubkey
		}
	}
	forget(state, present)
	if len(stale) > 0 {
		if err = a.attest(ctx, state, chuteID, stale); err != nil {
			if !servable {
				return err
			}
			a.log.Warn("chutes: evidence unread, serving the instances already verified", "chute", chuteID, "err", err)
		}
	}
	state.pool, state.poolEnd = pool, now.Add(ttl-nonceSafety)
	return nil
}

// forget drops the verdicts on instances the chute no longer lists, so the memory follows the fleet.
func forget(state *chuteState, present map[string]bool) {
	for id := range state.verified {
		if !present[id] {
			delete(state.verified, id)
		}
	}
	for id := range state.rejected {
		if !present[id] {
			delete(state.rejected, id)
		}
	}
}

// attest reads the chute's evidence once for the stale instances and records a verdict on each. It fails only when the
// evidence could not be read, and then leaves the API alone for a while.
func (a *Attester) attest(ctx context.Context, state *chuteState, chuteID string, stale map[string]string) error {
	if a.now().Before(state.evidenceRetry) {
		return upstream.WithReason(fmt.Errorf("%w: chute %s: evidence read not retried yet: %w",
			upstream.ErrNoAttestedInstance, chuteID, state.evidenceErr), upstream.Reason(state.evidenceErr))
	}
	err := a.readEvidence(ctx, state, chuteID, stale)
	if err != nil {
		wait := evidenceBackoff
		if refused, ok := errors.AsType[*statusError](err); ok {
			wait = min(max(wait, refused.retryAfter), evidenceBackoffMax)
		}
		state.evidenceRetry, state.evidenceErr = a.now().Add(wait), err
		a.log.Warn("chutes: evidence read failed", "chute", chuteID, "retry_in", wait, "err", err)
	}
	return err
}

func (a *Attester) readEvidence(ctx context.Context, state *chuteState, chuteID string, stale map[string]string) error {
	nonce, err := NewNonce()
	if err != nil {
		return err
	}
	body, err := a.get(ctx, evidenceURL(a.api, chuteID, nonce), a.apiKey)
	if err != nil {
		return upstream.WithReason(fmt.Errorf("chutes: evidence for %s: %w", chuteID, err), fetchReason("evidence", err))
	}
	var evidence struct {
		Evidence []Evidence `json:"evidence"`
	}
	if err = json.Unmarshal(body, &evidence); err != nil {
		return fmt.Errorf("chutes: evidence for %s: %w", chuteID, err)
	}
	a.verifyStale(ctx, state, chuteID, nonce, evidence.Evidence, stale)
	return nil
}

// verifyStale records a verdict on every stale instance: verified, or rejected with the check that refused it.
func (a *Attester) verifyStale(ctx context.Context, state *chuteState, chuteID, nonce string, evidence []Evidence,
	stale map[string]string) {
	var work []Evidence
	shown := map[string]bool{}
	for _, ev := range evidence {
		if _, wanted := stale[ev.InstanceID]; wanted && !shown[ev.InstanceID] {
			shown[ev.InstanceID] = true
			work = append(work, ev)
		}
	}
	now := a.now()
	for id, pubkey := range stale {
		delete(state.verified, id)
		if !shown[id] {
			state.rejected[id], state.lastCheck = rejection{pubkey: pubkey, at: now}, checkNoEvidence
			a.log.Warn("chutes: instance rejected", "chute", chuteID, "instance", id, "check", checkNoEvidence)
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, verifyWorkers)
	for _, ev := range work {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			verified, verifyErr := a.verifier.Verify(ctx, ev, nonce, stale[ev.InstanceID])
			if verifyErr != nil {
				check := "unknown"
				if refused, named := errors.AsType[*CheckError](verifyErr); named {
					check = refused.Check
				}
				mu.Lock()
				state.rejected[ev.InstanceID], state.lastCheck = rejection{pubkey: stale[ev.InstanceID], at: now}, check
				mu.Unlock()
				a.log.Warn("chutes: instance rejected", "chute", chuteID, "instance", ev.InstanceID, "check", check, "err", verifyErr)
				return
			}
			mu.Lock()
			state.verified[verified.InstanceID] = verified
			delete(state.rejected, verified.InstanceID)
			mu.Unlock()
			a.log.Info("chutes: instance attested", "chute", chuteID, "instance", ev.InstanceID)
		}()
	}
	wg.Wait()
}
