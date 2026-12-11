// Package nearai forwards requests to NEAR AI Cloud model enclaves: every model report is verified against the measured
// policy, then the request is encrypted to the attested model key, so the NEAR AI gateway relays only ciphertext.
package nearai

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sealedin/gateway/internal/teeverify/nvidia"
	"github.com/sealedin/gateway/internal/teeverify/tdx"
)

const (
	appIDSize = 20
	attrSize  = 8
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
	Guests       []Guest       `yaml:"guests"`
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
	for _, id := range p.KeyProviders {
		if id == "" {
			return errors.New("nearai: policy key provider is empty")
		}
	}
	return p.GPU.Validate()
}

// checkQuote holds a verified quote to the pinned guests and attributes.
func (p Policy) checkQuote(r *tdx.Report) error {
	if hex.EncodeToString(r.TDAttributes[:]) != p.TDAttributes || hex.EncodeToString(r.XFAM[:]) != p.XFAM {
		return fmt.Errorf("%w: td_attributes %x xfam %x", tdx.ErrUnpinnedMeasurement, r.TDAttributes, r.XFAM)
	}
	got := Guest{MRTD: hex.EncodeToString(r.MRTD[:]), RTMR0: hex.EncodeToString(r.RTMR[0][:]),
		RTMR1: hex.EncodeToString(r.RTMR[1][:]), RTMR2: hex.EncodeToString(r.RTMR[2][:])}
	for _, g := range p.Guests {
		if g == got {
			return nil
		}
	}
	return fmt.Errorf("%w: guest mrtd %s rtmr0 %s rtmr1 %s rtmr2 %s", tdx.ErrUnpinnedMeasurement, got.MRTD, got.RTMR0,
		got.RTMR1, got.RTMR2)
}
