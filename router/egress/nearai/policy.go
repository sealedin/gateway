// Package nearai forwards requests to NEAR AI Cloud model enclaves: every model report is verified against the measured
// policy, then the request is encrypted to the attested model key, so the NEAR AI gateway relays only ciphertext.
package nearai

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	sdk "github.com/nearai/inference-sdk/go"
	"gopkg.in/yaml.v3"

	"github.com/sealedin/gateway/router/teeverify/nvidia"
	"github.com/sealedin/gateway/router/teeverify/tdx"
)

const (
	appIDSize       = 20
	attrSize        = 8
	snpMeasureSize  = 48
	composeHashSize = 32
)

// Policy is the measured NEAR AI policy: the host, how long a verified key is used, and what a model enclave must be.
type Policy struct {
	API              string        `yaml:"api"`
	ReattestInterval time.Duration `yaml:"reattest_interval"`
	// AppIDs are the dstack applications whose key service releases the model keys: the enclave is one NEAR AI runs.
	AppIDs []string `yaml:"app_ids"`
	// KeyProviders are the key services an enclave may take its keys from.
	KeyProviders []string `yaml:"key_providers"`
	// Guests pin the guest image and the machine shape: firmware, its configuration, kernel and command line.
	Guests []Guest `yaml:"guests"`
	// SNPGuests are the AMD SEV-SNP model enclaves accepted: no event log names their application or key service, so
	// each is pinned whole, by its launch measurement and the compose it runs.
	SNPGuests    []SNPGuest    `yaml:"snp_guests"`
	TDAttributes string        `yaml:"td_attributes"`
	XFAM         string        `yaml:"xfam"`
	GPU          nvidia.Policy `yaml:"gpu"`
}

// Guest is one accepted tuple of MRTD and RTMR0-2, hex-encoded. RTMR3 is replayed from the event log instead.
type Guest struct {
	MRTD  string `yaml:"mrtd"`
	RTMR0 string `yaml:"rtmr0"`
	RTMR1 string `yaml:"rtmr1"`
	RTMR2 string `yaml:"rtmr2"`
}

// SNPGuest is one accepted AMD SEV-SNP enclave: the launch measurement of its report and the hash of its compose, hex.
type SNPGuest struct {
	LaunchMeasurement string `yaml:"launch_measurement"`
	ComposeHash       string `yaml:"compose_hash"`
}

// LoadPolicy decodes and validates a policy; one that fails here must not start the egress.
func LoadPolicy(r io.Reader) (Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("nearai: policy: %w", err)
	}
	return p, p.Validate()
}

// Validate rejects a policy that could not pin anything.
func (p Policy) Validate() error {
	u, err := url.Parse(p.API)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.String() != "https://"+u.Host {
		return fmt.Errorf("nearai: policy api %q must be a bare https origin", p.API)
	}
	if p.ReattestInterval <= 0 {
		return errors.New("nearai: policy reattest_interval must be positive")
	}
	if len(p.AppIDs) == 0 || len(p.KeyProviders) == 0 || len(p.Guests) == 0 {
		return errors.New("nearai: policy must pin at least one app id, one key provider and one guest")
	}
	sized := map[string]int{p.TDAttributes: attrSize, p.XFAM: attrSize}
	for _, id := range p.AppIDs {
		sized[id] = appIDSize
	}
	for _, g := range p.Guests {
		for _, m := range []string{g.MRTD, g.RTMR0, g.RTMR1, g.RTMR2} {
			sized[m] = tdx.MeasurementSize
		}
	}
	for value, size := range sized {
		if b, decodeErr := hex.DecodeString(value); decodeErr != nil || len(b) != size {
			return fmt.Errorf("nearai: policy value %q is not %d hex bytes", value, size)
		}
	}
	if slices.Contains(p.KeyProviders, "") {
		return errors.New("nearai: policy key provider is empty")
	}
	if err = p.validateSNP(); err != nil {
		return err
	}
	return p.GPU.Validate()
}

func (p Policy) validateSNP() error {
	for _, g := range p.SNPGuests {
		for value, size := range map[string]int{g.LaunchMeasurement: snpMeasureSize, g.ComposeHash: composeHashSize} {
			if b, err := hex.DecodeString(value); err != nil || len(b) != size {
				return fmt.Errorf("nearai: policy snp value %q is not %d hex bytes", value, size)
			}
		}
	}
	return nil
}

var errTDXEnvelope = errors.New("nearai: an Intel quote in a dstack envelope is not supported: its event log is not ours to check")

// checkDeployment holds what the SDK verified of a report to the policy. A bare Intel quote went through our quote
// step, and its event log names the application and the key service. A report in the dstack envelope is accepted
// only as AMD SEV-SNP, by a pinned launch measurement and compose.
func (p Policy) checkDeployment(quoted bool, report sdk.Attestation, measured sdk.RuntimeMeasurements) error {
	if report.DstackAttestation == "" {
		return p.checkEvents(report.EventLog)
	}
	if quoted {
		return errTDXEnvelope
	}
	got := SNPGuest{LaunchMeasurement: strings.ToLower(measured.SNPLaunchMeasurement),
		ComposeHash: strings.ToLower(measured.ComposeHash)}
	if got.LaunchMeasurement != "" && got.ComposeHash != "" && slices.Contains(p.SNPGuests, got) {
		return nil
	}
	return fmt.Errorf("nearai: snp guest measurement %q compose %q is not pinned", got.LaunchMeasurement, got.ComposeHash)
}

// checkQuote holds a verified quote to the pinned guests and attributes.
func (p Policy) checkQuote(r *tdx.Report) error {
	if hex.EncodeToString(r.TDAttributes[:]) != p.TDAttributes || hex.EncodeToString(r.XFAM[:]) != p.XFAM {
		return fmt.Errorf("%w: td_attributes %x xfam %x", tdx.ErrUnpinnedMeasurement, r.TDAttributes, r.XFAM)
	}
	got := Guest{MRTD: hex.EncodeToString(r.MRTD[:]), RTMR0: hex.EncodeToString(r.RTMR[0][:]),
		RTMR1: hex.EncodeToString(r.RTMR[1][:]), RTMR2: hex.EncodeToString(r.RTMR[2][:])}
	if slices.Contains(p.Guests, got) {
		return nil
	}
	return fmt.Errorf("%w: guest mrtd %s rtmr0 %s rtmr1 %s rtmr2 %s", tdx.ErrUnpinnedMeasurement, got.MRTD, got.RTMR0,
		got.RTMR1, got.RTMR2)
}
