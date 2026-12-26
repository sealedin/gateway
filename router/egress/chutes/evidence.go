package chutes

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sealedin/gateway/router/teeverify/nvidia"
	"github.com/sealedin/gateway/router/teeverify/tdx"
)

const checkSignature = "signature"

// Policy is the measured upstream policy the verifier enforces.
type Policy struct {
	TDX tdx.Policy    `yaml:"tdx"`
	GPU nvidia.Policy `yaml:"gpu"`
}

// Validate rejects a policy whose allowlists could never pin anything.
func (p Policy) Validate() error {
	if err := p.TDX.Validate(); err != nil {
		return err
	}
	return p.GPU.Validate()
}

// Evidence is one instance's entry of GET /chutes/{id}/evidence.
type Evidence struct {
	InstanceID   string            `json:"instance_id"`
	Quote        string            `json:"quote"`
	GPUEvidence  []nvidia.Evidence `json:"gpu_evidence"`
	Certificate  string            `json:"certificate"`
	Signature    string            `json:"signature"`
	AttestedBody string            `json:"attested_body"`
	// From guest image 1.6.0: the workload the quote binds and the evidence strings exactly as it binds them.
	Workload            *Workload `json:"workload"`
	GPUEvidenceRaw      string    `json:"gpu_evidence_raw"`
	NVSwitchEvidenceRaw string    `json:"nvswitch_evidence_raw"`
}

// Workload is what a quote of guest image 1.6.0 or later says about the pod it was issued to.
type Workload struct {
	ImageDigest string `json:"image_digest"`
	ChuteID     string `json:"chute_id"`
	ConfigID    string `json:"config_id"`
}

// Listed is what the instance list says of the instance an evidence entry is verified for.
type Listed struct {
	ChuteID  string
	Pubkey   string
	ConfigID string // the launch config; empty when the list names none
}

// Verified is an instance whose evidence passed every check at VerifiedAt, with the E2EE key that evidence is bound to.
type Verified struct {
	InstanceID string
	Pubkey     string
	VerifiedAt time.Time
}

// ErrBinding is returned when the evidence is genuine but not bound to the nonce and key it was requested for.
var ErrBinding = errors.New("chutes: evidence not bound to this nonce and instance key")

// CheckError names the verification step that refused an instance; the rejection log carries the name.
type CheckError struct {
	Check string
	Err   error
}

func (e *CheckError) Error() string { return e.Err.Error() }

// Unwrap keeps errors.Is working on the underlying failure.
func (e *CheckError) Unwrap() error { return e.Err }

func failed(check string, err error) error { return &CheckError{Check: check, Err: err} }

// QuoteVerifier is the DCAP step; tdx.Verifier in production, a stub in the orchestration test.
type QuoteVerifier interface {
	Verify(ctx context.Context, raw []byte) (*tdx.Report, error)
}

// GPUVerifier is the GPU step; nil means the built-in local SPDM check plus NRAS.
type GPUVerifier interface {
	Verify(ctx context.Context, evidence []nvidia.Evidence, nonce [nonceByteLen]byte) (*nvidia.Verdict, error)
}

// Verifier runs the per-instance checks; the Chutes API is only a relay for the evidence it verifies.
type Verifier struct {
	TDX    QuoteVerifier
	NRAS   *nvidia.NRAS
	GPU    GPUVerifier
	Policy Policy
	Now    func() time.Time // nil means time.Now
}

func (v *Verifier) now() time.Time {
	if v.Now == nil {
		return time.Now()
	}
	return v.Now()
}

// Verify checks the proxy signature over attested_body (our nonce), DCAP plus policy, the TLS key binding and the
// binding of our nonce and the listed E2EE key in REPORT_DATA, with the workload where the image binds one, then
// every GPU locally and through NRAS.
func (v *Verifier) Verify(ctx context.Context, ev Evidence, nonceHex string, listed Listed) (*Verified, error) {
	cert, err := v.checkSignature(ev, nonceHex)
	if err != nil {
		return nil, err
	}
	quote, err := base64.StdEncoding.DecodeString(ev.Quote)
	if err != nil {
		return nil, failed("quote_format", fmt.Errorf("chutes: quote base64: %w", err))
	}
	report, err := v.TDX.Verify(ctx, quote)
	if err != nil {
		return nil, failed("dcap", err)
	}
	if err = v.Policy.TDX.Check(report); err != nil {
		return nil, failed("tdx_policy", err)
	}
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(spki[:], report.ReportData[nonceByteLen:]) != 1 {
		return nil, failed("tls_key_binding", fmt.Errorf("%w: REPORT_DATA[32:64] is not the hash of the signing certificate's key", ErrBinding))
	}
	// n binds our nonce to the listed key. It is the GPU evidence's nonce on every image, and the whole of
	// REPORT_DATA[0:32] on an image that binds no workload.
	n := sha256.Sum256([]byte(nonceHex + listed.Pubkey))
	image, _ := v.Policy.TDX.Image(report)
	want, err := bound(n, image.Workload, ev, listed)
	if err != nil {
		return nil, failed("workload", err)
	}
	if subtle.ConstantTimeCompare(want[:], report.ReportData[:nonceByteLen]) != 1 {
		return nil, failed("e2e_key_binding", fmt.Errorf("%w: REPORT_DATA[0:32] does not bind this nonce and E2EE key", ErrBinding))
	}
	if _, err = v.checkGPUs(ctx, ev, n); err != nil {
		return nil, failed("gpu", err)
	}
	return &Verified{InstanceID: ev.InstanceID, Pubkey: listed.Pubkey, VerifiedAt: v.now()}, nil
}

// bound is what REPORT_DATA[0:32] must be. An image before 1.6.0 binds n alone and must come without a workload. A
// later one binds SHA256(n || image digest || SHA256(chute id) || SHA256(config id) || SHA256(gpu_evidence_raw) ||
// SHA256(nvswitch_evidence_raw)) over raw bytes, and its workload must be the chute asked for, started with the launch
// config the instance list names. Which layout applies comes from the image the quote's measurements matched, which
// the hardware signed, never from what the evidence entry carries.
func bound(n [sha256.Size]byte, bindsWorkload bool, ev Evidence, listed Listed) ([sha256.Size]byte, error) {
	if !bindsWorkload {
		if ev.Workload != nil {
			return n, fmt.Errorf("%w: a workload on a guest image that binds none", ErrBinding)
		}
		return n, nil
	}
	w := ev.Workload
	switch {
	case w == nil:
		return n, fmt.Errorf("%w: no workload on a guest image that binds one", ErrBinding)
	case w.ChuteID != listed.ChuteID:
		return n, fmt.Errorf("%w: the quote is for another chute", ErrBinding)
	case listed.ConfigID == "" || w.ConfigID != listed.ConfigID:
		return n, fmt.Errorf("%w: the quote is for another launch config than the one listed for the instance", ErrBinding)
	}
	digest, err := hex.DecodeString(strings.TrimPrefix(w.ImageDigest, "sha256:"))
	if err != nil || len(digest) != sha256.Size {
		return n, fmt.Errorf("%w: the workload's image digest is not a sha256 digest", ErrBinding)
	}
	// The GPUs verified are the unsigned gpu_evidence, so it must be the string the quote binds.
	var gpus []nvidia.Evidence
	if err = json.Unmarshal([]byte(ev.GPUEvidenceRaw), &gpus); err != nil || !slices.Equal(gpus, ev.GPUEvidence) {
		return n, fmt.Errorf("%w: gpu evidence differs from the string the quote binds", ErrBinding)
	}
	sum := sha256.New()
	sum.Write(n[:])
	sum.Write(digest)
	for _, part := range []string{w.ChuteID, w.ConfigID, ev.GPUEvidenceRaw, ev.NVSwitchEvidenceRaw} {
		hashed := sha256.Sum256([]byte(part))
		sum.Write(hashed[:])
	}
	return [sha256.Size]byte(sum.Sum(nil)), nil
}

// checkSignature verifies the proxy's RSA PKCS1v15 signature over attested_body, which must carry our nonce and evidence.
func (v *Verifier) checkSignature(ev Evidence, nonceHex string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(ev.Certificate)
	if err != nil {
		return nil, failed(checkSignature, fmt.Errorf("chutes: certificate base64: %w", err))
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, failed(checkSignature, fmt.Errorf("chutes: certificate: %w", err))
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, failed(checkSignature, fmt.Errorf("chutes: certificate key is %T, want RSA", cert.PublicKey))
	}
	body, err := base64.StdEncoding.DecodeString(ev.AttestedBody)
	if err != nil {
		return nil, failed(checkSignature, fmt.Errorf("chutes: attested_body base64: %w", err))
	}
	sig, err := base64.StdEncoding.DecodeString(ev.Signature)
	if err != nil {
		return nil, failed(checkSignature, fmt.Errorf("chutes: signature base64: %w", err))
	}
	digest := sha256.Sum256(body)
	if err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return nil, failed(checkSignature, errors.New("chutes: attested_body signature does not verify under the evidence certificate"))
	}
	var attested struct {
		Nonce    string `json:"nonce"`
		Evidence struct {
			TDXQuote *string `json:"tdx_quote"`
			Quote    *string `json:"quote"` // what newer instances call tdx_quote; pointers tell absent from empty
			NVTrust  *string `json:"nvtrust_evidence"`
			GPUs     *string `json:"gpu_evidence"` // what newer instances call nvtrust_evidence
		} `json:"evidence"`
	}
	if err = json.Unmarshal(body, &attested); err != nil {
		return nil, failed(checkSignature, fmt.Errorf("chutes: attested_body: %w", err))
	}
	if subtle.ConstantTimeCompare([]byte(attested.Nonce), []byte(nonceHex)) != 1 {
		return nil, failed("nonce", fmt.Errorf("%w: attested_body nonce differs from ours", ErrBinding))
	}
	if !signedQuoteMatches(ev.Quote, attested.Evidence.TDXQuote, attested.Evidence.Quote) {
		return nil, failed("signed_quote", fmt.Errorf("%w: quote differs from the signed attested_body", ErrBinding))
	}
	// The unsigned gpu_evidence sibling is what gets verified; it must be the copy the proxy signed.
	if !signedGPUsMatch(ev.GPUEvidence, attested.Evidence.NVTrust, attested.Evidence.GPUs) {
		return nil, failed("signed_gpu_evidence", fmt.Errorf("%w: gpu evidence differs from the signed attested_body", ErrBinding))
	}
	return cert, nil
}

// signedQuoteMatches requires at least one signed copy of the quote and every signed copy to be the one verified.
func signedQuoteMatches(quote string, signed ...*string) bool {
	found := false
	for _, s := range signed {
		if s == nil {
			continue
		}
		if *s != quote {
			return false
		}
		found = true
	}
	return found
}

// signedGPUsMatch requires at least one signed copy of the GPU evidence and every signed copy to be the one verified.
func signedGPUsMatch(gpus []nvidia.Evidence, signed ...*string) bool {
	found := false
	for _, s := range signed {
		if s == nil {
			continue
		}
		var copied []nvidia.Evidence
		if err := json.Unmarshal([]byte(*s), &copied); err != nil || !slices.Equal(copied, gpus) {
			return false
		}
		found = true
	}
	return found
}

func (v *Verifier) checkGPUs(ctx context.Context, ev Evidence, nonce [nonceByteLen]byte) (*nvidia.Verdict, error) {
	if len(ev.GPUEvidence) == 0 {
		return nil, errors.New("chutes: instance reports no GPU evidence")
	}
	if v.GPU != nil {
		return v.GPU.Verify(ctx, ev.GPUEvidence, nonce)
	}
	return v.NRAS.AttestAll(ctx, v.Policy.GPU, ev.GPUEvidence, nonce, v.now())
}

// NewNonce returns a fresh 32-byte hex nonce.
func NewNonce() (string, error) {
	var b [nonceByteLen]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("chutes: nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
