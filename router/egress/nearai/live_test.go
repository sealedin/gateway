//go:build live

package nearai

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	sdk "github.com/nearai/inference-sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/router/teeverify/nvidia"
	"github.com/sealedin/gateway/router/teeverify/tdx"
)

// TestLiveDiscover prints what the live enclaves of NEARAI_MODELS measure, with DCAP checked and no policy applied:
// the input for the nearai section of egress/policy.yaml. Run: go test -tags live -run Discover ./router/egress/nearai
func TestLiveDiscover(t *testing.T) {
	client := &http.Client{Timeout: time.Minute}
	api, err := sdk.NewAttestationClient(sdk.ClientOptions{BaseURL: "https://cloud-api.near.ai/v1", HTTPClient: client})
	require.NoError(t, err)
	verifier := tdx.Verifier{Getter: tdx.HTTPGetter(client), Now: time.Now}
	for _, model := range strings.Split(os.Getenv("NEARAI_MODELS"), ",") {
		fetched, err := api.FetchModelAttestations(t.Context(), model, sdk.FetchOptions{SigningAlgo: sdk.Ed25519})
		require.NoError(t, err, model)
		for i, a := range fetched.Attestations {
			if a.DstackAttestation != "" { // AMD SEV-SNP: the SDK verifies the report, and we print what it measured
				verified, err := sdk.VerifyModelAttestation(t.Context(), a, fetched.ClientBinding, sdk.VerificationOptions{
					Policy: sdk.AttestationPolicy{AcceptedTCBStatuses: []string{tcbUpToDate}, RequireGPUEvidence: true}})
				require.NoError(t, err, model)
				m := verified.Deployment.RuntimeMeasurements
				fmt.Printf("%s[%d]\n  - launch_measurement: %s\n    compose_hash: %s\n  os_image_hash: %q gpu: %s\n",
					model, i, m.SNPLaunchMeasurement, m.ComposeHash, m.OSImageHash, verified.GPUEvidence)
				continue
			}
			raw, err := hex.DecodeString(strings.TrimPrefix(a.IntelQuote, "0x"))
			require.NoError(t, err)
			report, err := verifier.Verify(t.Context(), raw)
			if err != nil {
				fmt.Printf("%s[%d] DCAP FAILED: %v\n", model, i, err)
				report, err = tdx.Parse(raw)
				require.NoError(t, err)
			}
			fmt.Printf("%s[%d]\n  - mrtd: %x\n    rtmr0: %x\n    rtmr1: %x\n    rtmr2: %x\n  td_attributes: %x xfam: %x\n  events: %v\n",
				model, i, report.MRTD, report.RTMR[0], report.RTMR[1], report.RTMR[2], report.TDAttributes, report.XFAM,
				Policy{}.checkEvents(a.EventLog))
		}
	}
}

// TestLivePolicy holds the live enclaves of NEARAI_MODELS to the measured policy, GPUs included.
func TestLivePolicy(t *testing.T) {
	f, err := os.Open("../../../egress/nearai-policy.yaml")
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	policy, err := LoadPolicy(f)
	require.NoError(t, err)
	client := &http.Client{Timeout: time.Minute}
	api, err := sdk.NewAttestationClient(sdk.ClientOptions{BaseURL: policy.API + "/v1", HTTPClient: client})
	require.NoError(t, err)
	attester := NewAttester(api, tdx.Verifier{Getter: tdx.HTTPGetter(client), Now: time.Now},
		nvidia.NewNRAS(nvidia.DefaultAttestURL, nvidia.DefaultJWKSURL, client), policy, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	for _, model := range strings.Split(os.Getenv("NEARAI_MODELS"), ",") {
		key, err := attester.Key(t.Context(), model)
		require.NoError(t, err, model)
		fmt.Println(model, "key", key.PublicKey)
	}
}

// TestLiveInvoke sends one request to each of NEARAI_MODELS with NEAR_AI_API_KEY, first in the clear and then encrypted
// to an attested process key as the egress does, and prints how each ended, a refusal with its headers and body: the
// check of a model before it enters the catalog, and of one the egress is refused on.
// Run: go test -tags live -run LiveInvoke -v ./router/egress/nearai
func TestLiveInvoke(t *testing.T) {
	apiKey := os.Getenv("NEAR_AI_API_KEY")
	require.NotEmpty(t, apiKey, "set NEAR_AI_API_KEY")
	f, err := os.Open("../../../egress/nearai-policy.yaml")
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	policy, err := LoadPolicy(f)
	require.NoError(t, err)
	client := &http.Client{Timeout: 2 * time.Minute}
	api, err := sdk.NewAttestationClient(sdk.ClientOptions{BaseURL: policy.API + "/v1", HTTPClient: client})
	require.NoError(t, err)
	attester := NewAttester(api, tdx.Verifier{Getter: tdx.HTTPGetter(client), Now: time.Now},
		nvidia.NewNRAS(nvidia.DefaultAttestURL, nvidia.DefaultJWKSURL, client), policy, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	for _, model := range strings.Split(os.Getenv("NEARAI_MODELS"), ",") {
		body := fmt.Appendf(nil, `{"model":%q,"messages":[{"role":"user","content":"Say hi."}],"max_tokens":64}`, model)
		for _, sealed := range []bool{false, true} {
			req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodPost, policy.API+chatPath, bytes.NewReader(body))
			require.NoError(t, reqErr)
			req.Header.Set("Authorization", "Bearer "+apiKey)
			req.Header.Set("Content-Type", "application/json")
			var prepared *sdk.PreparedE2EEChatRequest
			if sealed {
				key, keyErr := attester.Key(t.Context(), model)
				require.NoError(t, keyErr, model)
				prepared, keyErr = sdk.PrepareE2EEV4Request(req, key, chatPath, keyMode)
				require.NoError(t, keyErr, model)
				req = prepared.Request
			}
			resp, doErr := client.Do(req)
			require.NoError(t, doErr, model)
			wire, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			require.NoError(t, readErr, model)
			fmt.Printf("%s sealed=%t: HTTP %d\n", model, sealed, resp.StatusCode)
			if resp.StatusCode != http.StatusOK {
				for name, values := range resp.Header {
					fmt.Printf("  %s: %s\n", name, strings.Join(values, ", "))
				}
				fmt.Printf("  body: %s\n", wire)
				continue
			}
			if sealed {
				wire, readErr = prepared.DecryptJSON(wire)
				require.NoError(t, readErr, model)
			}
			fmt.Printf("  reply: %s\n", wire)
		}
	}
}
