//go:build live

package nearai

import (
	"encoding/hex"
	"fmt"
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
