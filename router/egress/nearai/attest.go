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
	runtimeEvent = 0x08000001
	runtimeRTMR  = 3
	attestReason = "attest" // the stats' word for a model whose attestation did not pass
	// keyMode asks NEAR AI for the key of each process serving a model instead of the key the model's enclaves share,
	// and marks a request as encrypted to one.
	keyMode        = "ephemeral"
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

// Attester keeps per model the keys its reports vouched for, one of each process serving it. A model is attested once:
// a quote binds the key to its process, so the verdict on it holds while that process lives. A request that fails has
// the model attested again (Suspect), which is how a process that left or came is noticed.
type Attester struct {
	api    reports
	tdx    QuoteVerifier
	gpu    GPUVerifier
	policy Policy
	now    func() time.Time
	log    *slog.Logger
	models upstream.States[modelState]
}

type modelState struct {
	mu         sync.Mutex
	refresh    upstream.Refresh
	keys       []sdk.E2EEModelKey
	next       int // of keys, the one the next request is encrypted to
	verifiedAt time.Time
	suspect    bool // a request to the key failed: the next one attests the model again
}

// NewAttester returns an attester that reads reports through api and holds them to policy.
func NewAttester(api reports, quotes QuoteVerifier, gpu GPUVerifier, policy Policy, log *slog.Logger) *Attester {
	return &Attester{api: api, tdx: quotes, gpu: gpu, policy: policy, now: time.Now, log: log}
}

// Key returns the key to encrypt a request to, each verified process of the model in turn; it fails closed.
func (a *Attester) Key(ctx context.Context, model string) (sdk.E2EEModelKey, error) {
	state := a.models.Get(model)
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.keys) > 0 && !state.suspect {
		return state.turn(), nil
	}
	state.suspect = false
	err := state.refresh.Run(ctx, a.now, evidenceBudget, model, func(ctx context.Context) error {
		keys, err := a.verify(ctx, model)
		if err != nil {
			a.log.Warn("nearai: model rejected", "model", model, "err", err)
			// Reports that could not be read say nothing against the keys in use; reports that fail take them away.
			if !errors.Is(err, errReports) {
				state.keys = nil
			}
			return upstream.WithReason(
				fmt.Errorf("%w: %s: %w", upstream.ErrNoAttestedInstance, model, err), upstream.TransportReason(attestReason, err))
		}
		state.keys, state.verifiedAt = keys, a.now()
		a.log.Info("nearai: model attested", "model", model)
		return nil
	})
	if len(state.keys) > 0 {
		return state.turn(), nil
	}
	return sdk.E2EEModelKey{}, err
}

// turn is the key of the next process in line.
func (s *modelState) turn() sdk.E2EEModelKey {
	s.next %= len(s.keys)
	key := s.keys[s.next]
	s.next++
	return key
}

// Suspect has the next request attest the model again, after a request encrypted to one of its keys failed. A verdict younger
// than recheckAfter is left alone, and so is one a running check is about to replace.
func (a *Attester) Suspect(model string) {
	state := a.models.Get(model)
	if !state.mu.TryLock() {
		return
	}
	defer state.mu.Unlock()
	if len(state.keys) > 0 && a.now().Sub(state.verifiedAt) >= recheckAfter {
		state.suspect, state.verifiedAt = true, a.now()
		a.log.Info("nearai: model to be attested again after a failed request", "model", model)
	}
}

// verify returns the key of every process serving the model. Every report has to pass, so one refused enclave refuses
// the model: each quote binds its key to the model's name, and the SDK refuses a report that is for another model.
func (a *Attester) verify(ctx context.Context, model string) ([]sdk.E2EEModelKey, error) {
	fetched, err := a.api.FetchModelAttestations(ctx, model, sdk.FetchOptions{SigningAlgo: sdk.Ed25519, KeyMode: keyMode})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errReports, err)
	}
	if len(fetched.Attestations) == 0 {
		return nil, errors.New("nearai: no model report")
	}
	var keys []sdk.E2EEModelKey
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
			return nil, fmt.Errorf("nearai: report %d: %w", i, verifyErr)
		}
		verifyErr = a.policy.checkDeployment(quoted, report, verified.Deployment.RuntimeMeasurements)
		if verifyErr != nil {
			return nil, fmt.Errorf("nearai: report %d: %w", i, verifyErr)
		}
		if verified.SigningPublicKey == "" || verified.ModelName != model {
			return nil, fmt.Errorf("nearai: report %d: it vouches for no key of this model", i)
		}
		key := sdk.E2EEModelKey{SigningAlgo: sdk.Ed25519, PublicKey: verified.SigningPublicKey}
		if !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

var errReports = errors.New("nearai: reports unread")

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
