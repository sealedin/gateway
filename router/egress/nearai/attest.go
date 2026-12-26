package nearai

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	sdk "github.com/nearai/inference-sdk/go"

	"github.com/sealedin/gateway/router/egress/upstream"
	"github.com/sealedin/gateway/router/teeverify/nvidia"
	"github.com/sealedin/gateway/router/teeverify/tdx"
)

const (
	nonceSize = 32
	// runtimeEvent is the dstack event type whose digest is recomputed from its payload; no other payload is authenticated.
	runtimeEvent   = 0x08000001
	runtimeRTMR    = 3
	refreshBackoff = 10 * time.Second
	attestReason   = "attest" // the stats' word for a model whose attestation did not pass
	evidenceBudget = 2 * time.Minute
	// recheckAfter is how old a verdict must be for a failed request to have the model attested again, so a run of
	// failing requests costs one attestation a minute at most.
	recheckAfter = time.Minute
)

// QuoteVerifier is the DCAP step; tdx.Verifier in production, a stub in tests.
type QuoteVerifier interface {
	Verify(ctx context.Context, raw []byte) (*tdx.Report, error)
}

// GPUVerifier judges one enclave's GPU evidence against the nonce it was requested with.
type GPUVerifier interface {
	AttestAll(ctx context.Context, policy nvidia.Policy, evidence []nvidia.Evidence, nonce [nonceSize]byte,
		now time.Time) (*nvidia.Verdict, error)
}

// reports is the part of the SDK's evidence client the attester uses.
type reports interface {
	FetchModelAttestations(ctx context.Context, model string, o sdk.FetchOptions) (sdk.FetchedModelAttestations, error)
}

// Attester keeps per model the key every report of that model vouched for. A model is attested once: the key is
// released by the pinned key service to the pinned application only, so the verdict on it holds while this process
// lives. A request that fails has the model attested again (Suspect), which is how a rotated key is noticed.
type Attester struct {
	api    reports
	tdx    QuoteVerifier
	gpu    GPUVerifier
	policy Policy
	now    func() time.Time
	log    *slog.Logger

	mu     sync.Mutex
	models map[string]*modelState
}

type modelState struct {
	mu         sync.Mutex
	key        sdk.E2EEModelKey
	verifiedAt time.Time
	lastFailed time.Time
	lastErr    error
}

// NewAttester returns an attester that reads reports through api and holds them to policy.
func NewAttester(api reports, quotes QuoteVerifier, gpu GPUVerifier, policy Policy, log *slog.Logger) *Attester {
	return &Attester{api: api, tdx: quotes, gpu: gpu, policy: policy, now: time.Now, log: log, models: map[string]*modelState{}}
}

// Key returns the model key to encrypt a request to; it fails closed.
func (a *Attester) Key(ctx context.Context, model string) (sdk.E2EEModelKey, error) {
	state := a.state(model)
	state.mu.Lock()
	defer state.mu.Unlock()
	now := a.now()
	if state.key.PublicKey != "" {
		return state.key, nil
	}
	if now.Sub(state.lastFailed) < refreshBackoff {
		return sdk.E2EEModelKey{}, upstream.WithReason(
			fmt.Errorf("%w: %s: last check failed: %w", upstream.ErrNoAttestedInstance, model, state.lastErr),
			upstream.TransportReason(attestReason, state.lastErr))
	}
	// The check serves every waiter on this model, so the first caller's cancellation must not abort it.
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), evidenceBudget)
	defer cancel()
	key, err := a.verify(checkCtx, model)
	if err != nil {
		state.key, state.lastFailed, state.lastErr = sdk.E2EEModelKey{}, a.now(), err
		a.log.Warn("nearai: model rejected", "model", model, "err", err)
		return sdk.E2EEModelKey{}, upstream.WithReason(
			fmt.Errorf("%w: %s: %w", upstream.ErrNoAttestedInstance, model, err), upstream.TransportReason(attestReason, err))
	}
	state.key, state.verifiedAt = key, a.now()
	a.log.Info("nearai: model attested", "model", model)
	return key, nil
}

// Suspect forgets the model's key after a request encrypted to it failed, so the next request attests the model
// again. A verdict younger than recheckAfter is kept, and so is one a running check is about to replace.
func (a *Attester) Suspect(model string) {
	state := a.state(model)
	if !state.mu.TryLock() {
		return
	}
	defer state.mu.Unlock()
	if state.key.PublicKey != "" && a.now().Sub(state.verifiedAt) >= recheckAfter {
		state.key = sdk.E2EEModelKey{}
		a.log.Info("nearai: model to be attested again after a failed request", "model", model)
	}
}

func (a *Attester) state(model string) *modelState {
	a.mu.Lock()
	defer a.mu.Unlock()
	state, ok := a.models[model]
	if !ok {
		state = &modelState{}
		a.models[model] = state
	}
	return state
}

// verify requires every report of the model to pass and to vouch for one key: the gateway may send a request encrypted
// to that key to any enclave holding it, so one refused enclave refuses the model.
func (a *Attester) verify(ctx context.Context, model string) (sdk.E2EEModelKey, error) {
	fetched, err := a.api.FetchModelAttestations(ctx, model, sdk.FetchOptions{SigningAlgo: sdk.Ed25519})
	if err != nil {
		return sdk.E2EEModelKey{}, fmt.Errorf("nearai: reports: %w", err)
	}
	if len(fetched.Attestations) == 0 {
		return sdk.E2EEModelKey{}, errors.New("nearai: no model report")
	}
	var key string
	for i, report := range fetched.Attestations {
		// quoted says the report's hardware evidence was an Intel quote, which only our quote step accepts; an AMD
		// SEV-SNP report is verified by the SDK and never reaches it.
		quoted := false
		options := sdk.VerificationOptions{
			Policy: sdk.AttestationPolicy{AcceptedTCBStatuses: []string{tcbUpToDate}, RequireGPUEvidence: true},
			QuoteVerifier: func(ctx context.Context, encoded string) (sdk.QuoteVerificationResult, error) {
				quoted = true
				return a.quote(ctx, encoded)
			},
			GPUVerifier: a.gpus,
		}
		verified, verifyErr := sdk.VerifyModelAttestation(ctx, report, fetched.ClientBinding, options)
		if verifyErr != nil {
			return sdk.E2EEModelKey{}, fmt.Errorf("nearai: report %d: %w", i, verifyErr)
		}
		verifyErr = a.policy.checkDeployment(quoted, report, verified.Deployment.RuntimeMeasurements)
		if verifyErr != nil {
			return sdk.E2EEModelKey{}, fmt.Errorf("nearai: report %d: %w", i, verifyErr)
		}
		if verified.SigningPublicKey == "" || (key != "" && verified.SigningPublicKey != key) {
			return sdk.E2EEModelKey{}, fmt.Errorf("nearai: report %d: reports do not vouch for one model key", i)
		}
		if verified.ModelName != "" && verified.ModelName != model {
			return sdk.E2EEModelKey{}, fmt.Errorf("nearai: report %d: it is for another model", i)
		}
		key = verified.SigningPublicKey
	}
	return sdk.E2EEModelKey{SigningAlgo: sdk.Ed25519, PublicKey: key}, nil
}

const tcbUpToDate = "UpToDate"

// quote is the SDK's quote step done by our verifier: Intel's chain from the pinned root, TCB up to date, no debug TD,
// and the guest on the policy. The SDK then binds the nonce, the key and the event log to what is returned here.
func (a *Attester) quote(ctx context.Context, encoded string) (sdk.QuoteVerificationResult, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(encoded, "0x"))
	if err != nil {
		return sdk.QuoteVerificationResult{}, fmt.Errorf("nearai: quote hex: %w", err)
	}
	report, err := a.tdx.Verify(ctx, raw)
	if err != nil {
		return sdk.QuoteVerificationResult{}, err
	}
	if err = a.policy.checkQuote(report); err != nil {
		return sdk.QuoteVerificationResult{}, err
	}
	return sdk.QuoteVerificationResult{TCBStatus: tcbUpToDate, ReportData: report.ReportData[:],
		MRConfigID: report.MRConfigID[:], RTMR3: report.RTMR[runtimeRTMR][:]}, nil
}

// gpus is the SDK's GPU step done by our verifier; the SDK has already matched the payload's nonce to the request's.
func (a *Attester) gpus(ctx context.Context, payload string) error {
	var evidence struct {
		Nonce string            `json:"nonce"`
		GPUs  []nvidia.Evidence `json:"evidence_list"`
	}
	if err := json.Unmarshal([]byte(payload), &evidence); err != nil {
		return fmt.Errorf("nearai: gpu payload: %w", err)
	}
	raw, err := hex.DecodeString(evidence.Nonce)
	if err != nil || len(raw) != nonceSize {
		return errors.New("nearai: gpu payload nonce is not 32 hex bytes")
	}
	_, err = a.gpu.AttestAll(ctx, a.policy.GPU, evidence.GPUs, [nonceSize]byte(raw), a.now())
	return err
}

// checkEvents reads the application and the key service from the event log the SDK has replayed against RTMR3.
func (p Policy) checkEvents(log json.RawMessage) error {
	var text string
	if json.Unmarshal(log, &text) == nil {
		log = []byte(text)
	}
	var events []struct {
		IMR     int    `json:"imr"`
		Type    uint32 `json:"event_type"`
		Event   string `json:"event"`
		Payload string `json:"event_payload"`
	}
	if err := json.Unmarshal(log, &events); err != nil {
		return fmt.Errorf("nearai: event log: %w", err)
	}
	seen := map[string]string{}
	for _, e := range events {
		if e.IMR != runtimeRTMR || e.Type != runtimeEvent {
			continue
		}
		if _, dup := seen[e.Event]; dup && (e.Event == eventAppID || e.Event == eventKeyProvider) {
			return fmt.Errorf("nearai: event %s repeats", e.Event)
		}
		seen[e.Event] = e.Payload
	}
	if !slices.Contains(p.AppIDs, seen[eventAppID]) {
		return fmt.Errorf("nearai: app id %q is not pinned", seen[eventAppID])
	}
	provider, err := hex.DecodeString(seen[eventKeyProvider])
	if err != nil {
		return fmt.Errorf("nearai: key provider: %w", err)
	}
	var kms struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	}
	if json.Unmarshal(provider, &kms) != nil || kms.Name != "kms" || !slices.Contains(p.KeyProviders, kms.ID) {
		return fmt.Errorf("nearai: key provider %q is not pinned", kms.ID)
	}
	return nil
}

const (
	eventAppID       = "app-id"
	eventKeyProvider = "key-provider"
)
