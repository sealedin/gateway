package nearai

import (
	"strings"
	"testing"

	sdk "github.com/nearai/inference-sdk/go"
	"github.com/stretchr/testify/require"
)

// envelope is a report in the dstack envelope: what an AMD SEV-SNP enclave sends.
func envelope() sdk.Attestation { return sdk.Attestation{DstackAttestation: "00"} }

func snpPolicy() Policy {
	return Policy{SNPGuests: []SNPGuest{{LaunchMeasurement: strings.Repeat("ab", 48), ComposeHash: strings.Repeat("cd", 32)}}}
}

// A report with no Intel quote stands on the SEV-SNP launch measurement and the compose the SDK verified: both pinned
// together, and nothing passes on an empty value or on a policy that pins no such guest.
func TestSNPReportIsHeldToAPinnedGuest(t *testing.T) {
	t.Parallel()
	pinned := sdk.RuntimeMeasurements{SNPLaunchMeasurement: strings.Repeat("AB", 48), ComposeHash: strings.Repeat("cd", 32)}
	require.NoError(t, snpPolicy().checkDeployment(false, envelope(), pinned), "hex case does not matter")

	other := pinned
	other.ComposeHash = strings.Repeat("ee", 32)
	require.ErrorContains(t, snpPolicy().checkDeployment(false, envelope(), other), "not pinned")
	other = pinned
	other.SNPLaunchMeasurement = strings.Repeat("ee", 48)
	require.ErrorContains(t, snpPolicy().checkDeployment(false, envelope(), other), "not pinned")
	require.ErrorContains(t, snpPolicy().checkDeployment(false, envelope(), sdk.RuntimeMeasurements{}), "not pinned")
	require.ErrorContains(t, Policy{}.checkDeployment(false, envelope(), pinned), "not pinned")
}

// An Intel quote inside the new envelope is refused: the SDK replays its event log out of our sight, so the
// application and the key service could not be held to the policy.
func TestTDXEnvelopeIsRefused(t *testing.T) {
	t.Parallel()
	err := snpPolicy().checkDeployment(true, envelope(), sdk.RuntimeMeasurements{})
	require.ErrorContains(t, err, "envelope")
}

func TestPolicyRejectsABadSNPGuest(t *testing.T) {
	t.Parallel()
	for _, guest := range []SNPGuest{
		{LaunchMeasurement: "ab", ComposeHash: strings.Repeat("cd", 32)},
		{LaunchMeasurement: strings.Repeat("ab", 48), ComposeHash: ""},
	} {
		require.Error(t, Policy{SNPGuests: []SNPGuest{guest}}.validateSNP())
	}
	require.NoError(t, snpPolicy().validateSNP())
	require.NoError(t, Policy{}.validateSNP(), "a policy may pin no SEV-SNP guest")
}
