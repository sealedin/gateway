package chutes_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/sealedin/gateway/router/egress/chutes"
	"github.com/sealedin/gateway/router/egress/upstream"
	"github.com/sealedin/gateway/router/teeverify/nvidia"
	"github.com/sealedin/gateway/router/teeverify/tdx"
	"github.com/sealedin/gateway/router/teeverify/tdx/tdxtest"
)

func fixtureDir() string { return filepath.Join("..", "..", "teeverify", "testdata", "chutes") }

func captureTime() time.Time { return time.Date(2026, time.October, 27, 13, 20, 0, 0, time.UTC) }

func readFixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{fixtureDir()}, parts...)...))
	require.NoError(t, err)
	return raw
}

type fixture struct {
	Nonce     string          `json:"nonce"`
	ChuteID   string          `json:"chute_id"`
	E2EPubkey string          `json:"e2e_pubkey"`
	Evidence  chutes.Evidence `json:"evidence"`
}

func loadFixture(t *testing.T, name string) fixture {
	t.Helper()
	var f fixture
	require.NoError(t, json.Unmarshal(readFixture(t, name+".json"), &f))
	return f
}

type meta struct {
	Samples map[string]struct {
		ReportData string `json:"report_data_0_32"`
		IssuedAt   int64  `json:"nras_iat"`
	} `json:"samples"`
	Collateral map[string]string `json:"collateral"`
}

func loadMeta(t *testing.T) meta {
	t.Helper()
	var m meta
	require.NoError(t, json.Unmarshal(readFixture(t, "meta.json"), &m))
	return m
}

// sampleNonce is the GPU nonce of a recorded sample: its quote's REPORT_DATA[0:32].
func sampleNonce(t *testing.T, name string) [32]byte {
	t.Helper()
	var nonce [32]byte
	n, err := hex.DecodeString(loadMeta(t).Samples[name].ReportData)
	require.NoError(t, err)
	copy(nonce[:], n)
	return nonce
}

func measuredPolicy(t *testing.T) chutes.Policy {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "egress", "policy.yaml"))
	require.NoError(t, err)
	var p chutes.Policy
	require.NoError(t, yaml.Unmarshal(raw, &p))
	return p
}

// nrasStub answers every attestation with the recorded verdict for name.
func nrasStub(t *testing.T, name string, status *atomic.Int32) *nvidia.NRAS {
	t.Helper()
	verdict := readFixture(t, "nras", name+".json")
	jwks := readFixture(t, "jwks.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jwks" {
			_, _ = w.Write(jwks)
			return
		}
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write(verdict)
	}))
	t.Cleanup(srv.Close)
	n := nvidia.NewNRAS(srv.URL+"/attest", srv.URL+"/jwks", srv.Client())
	issuedAt := loadMeta(t).Samples[name].IssuedAt
	n.Now = func() time.Time { return time.Unix(issuedAt, 0).Add(time.Minute) }
	return n
}

func fixtureVerifier(t *testing.T, name string, status *atomic.Int32) *chutes.Verifier {
	t.Helper()
	files := map[string]string{}
	for u, f := range loadMeta(t).Collateral {
		files[u] = filepath.Join(fixtureDir(), "collateral", f)
	}
	return &chutes.Verifier{
		TDX:    tdx.Verifier{Getter: tdxtest.CollateralFiles(files), Now: captureTime},
		NRAS:   nrasStub(t, name, status),
		Policy: measuredPolicy(t),
		Now:    captureTime,
	}
}

// The recorded evidence lacks the E2EE keys, so reaching exactly the key-binding error proves every earlier check.
func TestVerifyFixturesPassUpToKeyBinding(t *testing.T) {
	for _, name := range []string{"blackwell", "hopper"} {
		t.Run(name, func(t *testing.T) {
			var ok atomic.Int32
			ok.Store(http.StatusOK)
			f := loadFixture(t, name)
			_, err := fixtureVerifier(t, name, &ok).Verify(context.Background(), f.Evidence, f.Nonce, chutes.Listed{Pubkey: "unknown-key"})
			require.ErrorIs(t, err, chutes.ErrBinding)
			require.ErrorContains(t, err, "REPORT_DATA[0:32]")
		})
	}
}

func resign(t *testing.T, ev chutes.Evidence) chutes.Evidence {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "impostor"},
		NotBefore: captureTime().Add(-time.Hour), NotAfter: captureTime().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	body, err := base64.StdEncoding.DecodeString(ev.AttestedBody)
	require.NoError(t, err)
	digest := sha256.Sum256(body)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	ev.Certificate = base64.StdEncoding.EncodeToString(der)
	ev.Signature = base64.StdEncoding.EncodeToString(sig)
	return ev
}

// The GPU step runs after the E2EE key binding the fixtures cannot satisfy, so it is exercised on its own.
func TestCheckGPUsFixtures(t *testing.T) {
	for _, name := range []string{"blackwell", "hopper"} {
		t.Run(name, func(t *testing.T) {
			var ok atomic.Int32
			ok.Store(http.StatusOK)
			verdict, err := fixtureVerifier(t, name, &ok).CheckGPUs(context.Background(), loadFixture(t, name).Evidence,
				sampleNonce(t, name))
			require.NoError(t, err)
			require.True(t, verdict.Overall)
		})
	}
}

func flipB64(t *testing.T, s string, offset int) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	require.NoError(t, err)
	b[offset] ^= 0x01
	return base64.StdEncoding.EncodeToString(b)
}

func TestVerifyRejects(t *testing.T) {
	f := loadFixture(t, "blackwell")
	good := f.Evidence
	otherQuote := loadFixture(t, "hopper").Evidence.Quote
	// Mutations are prepared here, on the test goroutine, so no subtest asserts through the parent's t.
	flippedSig, editedBody, tamperedQuote := flipB64(t, good.Signature, 10), flipB64(t, good.AttestedBody, 30), flipB64(t, good.Quote, 48+520)
	impostor := resign(t, good)
	tests := []struct {
		name    string
		mutate  func(ev *chutes.Evidence)
		nonce   string
		policy  func(p *chutes.Policy)
		wantErr string
		check   string
	}{
		{"nonce mismatch", func(*chutes.Evidence) {}, strings.Repeat("00", 32), nil, "attested_body nonce", "nonce"},
		{"signature flipped", func(ev *chutes.Evidence) { ev.Signature = flippedSig }, f.Nonce, nil, "signature", "signature"},
		{"attested body edited", func(ev *chutes.Evidence) { ev.AttestedBody = editedBody }, f.Nonce, nil, "signature", "signature"},
		{"quote swapped", func(ev *chutes.Evidence) { ev.Quote = otherQuote }, f.Nonce, nil, "quote differs", "signed_quote"},
		{"quote tampered", func(ev *chutes.Evidence) { ev.Quote = tamperedQuote }, f.Nonce, nil, "quote differs", "signed_quote"},
		{"impostor certificate", func(ev *chutes.Evidence) { *ev = impostor }, f.Nonce, nil, "REPORT_DATA[32:64]", "tls_key_binding"},
		{"unpinned mrtd", func(*chutes.Evidence) {}, f.Nonce,
			func(p *chutes.Policy) { p.TDX.MRTD = []string{strings.Repeat("00", 48)} }, "mrtd", "tdx_policy"},
		{"unpinned rtmr0", func(*chutes.Evidence) {}, f.Nonce,
			func(p *chutes.Policy) { p.TDX.RTMR0 = []string{strings.Repeat("00", 48)} }, "rtmr0", "tdx_policy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var status atomic.Int32
			status.Store(http.StatusOK)
			v := fixtureVerifier(t, "blackwell", &status)
			if tt.policy != nil {
				tt.policy(&v.Policy)
			}
			ev := good
			tt.mutate(&ev)
			_, err := v.Verify(context.Background(), ev, tt.nonce, chutes.Listed{Pubkey: "unknown-key"})
			require.ErrorContains(t, err, tt.wantErr)
			var failed *chutes.CheckError
			require.ErrorAs(t, err, &failed)
			require.Equal(t, tt.check, failed.Check)
		})
	}
}

// The value received never reaches the rejection entry: the check name says enough.
func TestRejectionNamesNoReceivedNonce(t *testing.T) {
	f := loadFixture(t, "blackwell")
	var ok atomic.Int32
	ok.Store(http.StatusOK)
	_, err := fixtureVerifier(t, "blackwell", &ok).Verify(context.Background(), f.Evidence, strings.Repeat("00", 32),
		chutes.Listed{Pubkey: "unknown-key"})
	require.ErrorContains(t, err, "attested_body nonce")
	require.NotContains(t, err.Error(), f.Nonce)
}

// Each later step names itself too, and the attester's entry says which step refused the instance.
func TestRejectedInstanceEntryNamesTheCheck(t *testing.T) {
	var logs strings.Builder
	api := &fakeAPI{instances: `{"instances":[{"instance_id":"a","e2e_pubkey":"pk","nonces":["n1"]}],"nonce_expires_in":60}`,
		evidence: `{"evidence":[{"instance_id":"a"}]}`}
	att := chutes.NewAttester("https://api.test", "cpk_test", http.DefaultClient, rejectingVerifier{},
		slog.New(slog.NewTextHandler(&logs, nil)))
	chutes.SetGetter(att, api.get)
	_, err := att.Take(context.Background(), "chute-1")
	require.ErrorIs(t, err, upstream.ErrNoAttestedInstance)
	require.Contains(t, logs.String(), "check=dcap")
	require.Contains(t, logs.String(), "instance=a")
}

type rejectingVerifier struct{}

func (rejectingVerifier) Verify(context.Context, chutes.Evidence, string, chutes.Listed) (*chutes.Verified, error) {
	return nil, &chutes.CheckError{Check: "dcap", Err: errors.New("collateral expired")}
}

func TestVerifyNamesTheLaterChecks(t *testing.T) {
	f := loadFixture(t, "blackwell")
	report, err := tdx.Parse(mustDecode(t, f.Evidence.Quote))
	require.NoError(t, err)
	check := func(t *testing.T, v *chutes.Verifier, pubkey, want string) {
		t.Helper()
		_, verifyErr := v.Verify(context.Background(), f.Evidence, f.Nonce, chutes.Listed{Pubkey: pubkey})
		var failed *chutes.CheckError
		require.ErrorAs(t, verifyErr, &failed)
		require.Equal(t, want, failed.Check)
	}
	v := &chutes.Verifier{TDX: failingQuote{}, Policy: measuredPolicy(t), Now: captureTime}
	t.Run("dcap", func(t *testing.T) { check(t, v, "k", "dcap") })
	v = &chutes.Verifier{TDX: stubQuote{report}, Policy: measuredPolicy(t), Now: captureTime}
	t.Run("e2e key binding", func(t *testing.T) { check(t, v, "not-the-bound-key", "e2e_key_binding") })
	want := sha256.Sum256([]byte(f.Nonce + "bound-key"))
	copy(report.ReportData[:32], want[:])
	v = &chutes.Verifier{TDX: stubQuote{report}, GPU: failingGPU{}, Policy: measuredPolicy(t), Now: captureTime}
	t.Run("gpu", func(t *testing.T) { check(t, v, "bound-key", "gpu") })
}

type failingGPU struct{}

func (failingGPU) Verify(context.Context, []nvidia.Evidence, [32]byte) (*nvidia.Verdict, error) {
	return nil, errors.New("verdict failed")
}

func TestVerifyNamesAMalformedQuote(t *testing.T) {
	f := loadFixture(t, "blackwell")
	ev := f.Evidence
	ev.Quote = "not base64!"
	ev = signedBody(t, ev, map[string]string{"quote": ev.Quote})
	var ok atomic.Int32
	ok.Store(http.StatusOK)
	_, err := fixtureVerifier(t, "blackwell", &ok).Verify(context.Background(), ev, f.Nonce, chutes.Listed{Pubkey: "k"})
	var failedCheck *chutes.CheckError
	require.ErrorAs(t, err, &failedCheck)
	require.Equal(t, "quote_format", failedCheck.Check)
}

type failingQuote struct{}

func (failingQuote) Verify(context.Context, []byte) (*tdx.Report, error) {
	return nil, errors.New("collateral expired")
}

func TestCheckGPUsRejects(t *testing.T) {
	f := loadFixture(t, "blackwell")
	nonce := sampleNonce(t, "blackwell")
	tamperedGPU := flipB64(t, f.Evidence.GPUEvidence[0].Evidence, 100)
	tests := []struct {
		name    string
		mutate  func(ev *chutes.Evidence)
		policy  func(p *chutes.Policy)
		nras    int32
		wantErr string
	}{
		{"gpu evidence tampered", func(ev *chutes.Evidence) { ev.GPUEvidence[0].Evidence = tamperedGPU }, nil,
			http.StatusOK, "gpu 0"},
		{"gpu arch not allowed", func(*chutes.Evidence) {},
			func(p *chutes.Policy) { p.GPU.Archs = []string{"HOPPER"} }, http.StatusOK, "arch"},
		{"gpu mode not allowed", func(*chutes.Evidence) {},
			func(p *chutes.Policy) { p.GPU.Modes = []nvidia.Mode{nvidia.ModePPCIE} }, http.StatusOK, "mode"},
		{"no gpu evidence", func(ev *chutes.Evidence) { ev.GPUEvidence = nil }, nil, http.StatusOK, "no GPU"},
		{"nras unavailable", func(*chutes.Evidence) {}, nil, http.StatusBadGateway, "NRAS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var status atomic.Int32
			status.Store(tt.nras)
			v := fixtureVerifier(t, "blackwell", &status)
			if tt.policy != nil {
				tt.policy(&v.Policy)
			}
			ev := f.Evidence
			ev.GPUEvidence = append([]nvidia.Evidence(nil), f.Evidence.GPUEvidence...)
			tt.mutate(&ev)
			_, checkErr := v.CheckGPUs(context.Background(), ev, nonce)
			require.ErrorContains(t, checkErr, tt.wantErr)
		})
	}
}

func TestCatalogResolve(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		assert.Equal(t, "/v1/models", r.URL.Path)
		_, _ = io.WriteString(w, `{"data":[{"id":"org/model-TEE","chute_id":"c1","confidential_compute":true},`+
			`{"id":"org/model","chute_id":"c2","confidential_compute":false},{"id":"org/noid","confidential_compute":true}]}`)
	}))
	defer srv.Close()
	c := chutes.NewCatalog(srv.URL, srv.Client())
	clock := time.Now()
	chutes.SetCatalogClock(c, func() time.Time { return clock })
	ctx := context.Background()

	id, err := c.Resolve(ctx, "org/model-TEE")
	require.NoError(t, err)
	require.Equal(t, "c1", id)
	_, err = c.Resolve(ctx, "org/model")
	require.ErrorIs(t, err, upstream.ErrNotConfidential)
	_, err = c.Resolve(ctx, "org/noid")
	require.ErrorIs(t, err, upstream.ErrUnknownModel)
	_, err = c.Resolve(ctx, "org/missing")
	require.ErrorIs(t, err, upstream.ErrUnknownModel)
	require.Equal(t, int32(1), hits.Load(), "an unknown model does not refetch a fresh catalog")
	clock = clock.Add(time.Minute)
	_, err = c.Resolve(ctx, "org/missing")
	require.ErrorIs(t, err, upstream.ErrUnknownModel)
	require.Equal(t, int32(2), hits.Load(), "an unknown model refetches once the catalog is old enough")
	id, err = c.Resolve(ctx, "org/model-TEE")
	require.NoError(t, err)
	require.Equal(t, "c1", id)
	require.Equal(t, int32(2), hits.Load())
}

// A model the list dropped, or serves outside a TEE, is unlisted; a list that cannot be read says nothing.
func TestProviderUnlisted(t *testing.T) {
	down := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, `{"data":[{"id":"org/model-TEE","chute_id":"c1","confidential_compute":true},`+
			`{"id":"org/model","chute_id":"c2","confidential_compute":false}]}`)
	}))
	defer srv.Close()
	listed := chutes.NewProvider(srv.URL, "cpk_test", srv.Client(), chutes.NewCatalog(srv.URL, srv.Client()), nil)
	ctx := context.Background()
	require.False(t, listed.Unlisted(ctx, "org/model-TEE"))
	require.True(t, listed.Unlisted(ctx, "org/model"))
	require.True(t, listed.Unlisted(ctx, "org/renamed-TEE"))
	down = true
	unread := chutes.NewProvider(srv.URL, "cpk_test", srv.Client(), chutes.NewCatalog(srv.URL, srv.Client()), nil)
	require.False(t, unread.Unlisted(ctx, "org/renamed-TEE"))
}

type stubVerifier struct {
	accept map[string]bool
	fault  error // the verifier's own failure, whatever the instance
	calls  atomic.Int32
	now    func() time.Time
	mu     sync.Mutex
	listed map[string]chutes.Listed // what each instance was last verified against
}

func (s *stubVerifier) Verify(_ context.Context, ev chutes.Evidence, _ string, listed chutes.Listed) (*chutes.Verified, error) {
	pubkey := listed.Pubkey
	if s.listed != nil {
		s.mu.Lock()
		s.listed[ev.InstanceID] = listed
		s.mu.Unlock()
	}
	s.calls.Add(1)
	if s.fault != nil {
		return nil, s.fault
	}
	if !s.accept[ev.InstanceID] {
		return nil, errors.New("stub: rejected")
	}
	return &chutes.Verified{InstanceID: ev.InstanceID, Pubkey: pubkey, VerifiedAt: s.now()}, nil
}

type fakeAPI struct {
	instances   string
	evidence    string
	evidenceErr error
	failInst    bool
	calls       []string
}

func (f *fakeAPI) get(_ context.Context, url, key string) ([]byte, error) {
	f.calls = append(f.calls, url)
	if key != "cpk_test" {
		return nil, errors.New("fake: bad key")
	}
	switch {
	case strings.Contains(url, "/e2e/instances/"):
		if f.failInst {
			return nil, errors.New("fake: instances down")
		}
		return []byte(f.instances), nil
	case strings.Contains(url, "/evidence?nonce="):
		return []byte(f.evidence), f.evidenceErr
	}
	return nil, fmt.Errorf("fake: unexpected %s", url)
}

func newAttester(t *testing.T, api *fakeAPI, verifier chutes.InstanceVerifier, now func() time.Time) *chutes.Attester {
	t.Helper()
	att := chutes.NewAttester("https://api.test", "cpk_test", http.DefaultClient, verifier, slog.New(slog.DiscardHandler))
	chutes.SetGetter(att, api.get)
	chutes.SetClock(att, now)
	return att
}

func TestAttesterTake(t *testing.T) {
	api := &fakeAPI{
		instances: `{"instances":[{"instance_id":"a","e2e_pubkey":"pkA","config_id":"cfgA","nonces":["n1","n2"]},` +
			`{"instance_id":"b","e2e_pubkey":"pkB","nonces":["n3"]}],"nonce_expires_in":60}`,
		evidence: `{"evidence":[{"instance_id":"a","quote":"q"},{"instance_id":"b","quote":"q"},{"instance_id":"zombie"}]}`,
	}
	clock := captureTime()
	now := func() time.Time { return clock }
	verifier := &stubVerifier{accept: map[string]bool{"a": true}, now: now, listed: map[string]chutes.Listed{}}
	att := newAttester(t, api, verifier, now)
	ctx := context.Background()

	first, err := att.Take(ctx, "chute-1")
	require.NoError(t, err)
	require.Equal(t, map[string]chutes.Listed{"a": {ChuteID: "chute-1", Pubkey: "pkA", ConfigID: "cfgA"},
		"b": {ChuteID: "chute-1", Pubkey: "pkB"}}, verifier.listed, "verified against what the instance list says")
	require.Equal(t, chutes.Target{ChuteID: "chute-1", InstanceID: "a", Pubkey: "pkA", Nonce: "n1"}, first)
	require.Equal(t, int32(2), verifier.calls.Load(), "both listed instances verified once; the unlisted one never")
	require.Len(t, api.calls, 2)

	second, err := att.Take(ctx, "chute-1")
	require.NoError(t, err)
	require.Equal(t, "n2", second.Nonce, "second nonce from the pool, no API call")
	require.Len(t, api.calls, 2)

	// Pool exhausted: only the instances are read again. a is remembered as verified and b as rejected.
	_, err = att.Take(ctx, "chute-1")
	require.NoError(t, err)
	require.Len(t, api.calls, 3)
	require.Equal(t, int32(2), verifier.calls.Load())

	// A rejection is forgotten after half an hour, and only the rejected instance is verified again.
	clock = clock.Add(31 * time.Minute)
	_, err = att.Take(ctx, "chute-1")
	require.NoError(t, err)
	require.Len(t, api.calls, 5)
	require.Equal(t, int32(3), verifier.calls.Load())

	// A rotated E2EE key on a verified instance is a key never seen: that instance is attested again.
	api.instances = `{"instances":[{"instance_id":"a","e2e_pubkey":"pkA2","nonces":["n9"]}],"nonce_expires_in":60}`
	clock = clock.Add(time.Minute)
	rotated, err := att.Take(ctx, "chute-1")
	require.NoError(t, err)
	require.Equal(t, "pkA2", rotated.Pubkey)
	require.Equal(t, int32(4), verifier.calls.Load())
	require.Len(t, api.calls, 7)

	// A key verified once stays verified: a day later the same key costs no evidence read.
	clock = clock.Add(24 * time.Hour)
	_, err = att.Take(ctx, "chute-1")
	require.NoError(t, err)
	require.Equal(t, int32(4), verifier.calls.Load())
	require.Len(t, api.calls, 8)

	// Fail closed: a rejected fleet yields no target, and an unreachable API is an error, never a stale target.
	api.instances = `{"instances":[{"instance_id":"a","e2e_pubkey":"pkA3","nonces":["n9"]}],"nonce_expires_in":60}`
	verifier.accept = map[string]bool{}
	clock = clock.Add(time.Minute)
	_, err = att.Take(ctx, "chute-1")
	require.ErrorIs(t, err, upstream.ErrNoAttestedInstance)
	require.Equal(t, "none_verified_unknown", upstream.Reason(err), "the stats name the check the fleet failed")
	listed := api.instances
	api.instances = `{"instances":[],"nonce_expires_in":60}`
	_, err = att.Take(ctx, "chute-1")
	require.Equal(t, "none_listed", upstream.Reason(err))
	api.instances = listed
	api.failInst = true
	clock = clock.Add(time.Minute)
	_, err = att.Take(ctx, "chute-1")
	require.ErrorContains(t, err, "instances down")
	require.Equal(t, "instances", upstream.Reason(err))
	calls := len(api.calls)
	_, err = att.Take(ctx, "chute-1")
	require.Equal(t, "instances", upstream.Reason(err), "the calls refused meanwhile carry the reason of the refresh")
	require.ErrorContains(t, err, "last refresh failed", "a failed refresh is not retried for a moment")
	require.Len(t, api.calls, calls)
}

// An evidence read the API refuses must not take down the instances already verified, and is not repeated at once.
func TestAttesterServesVerifiedWhenEvidenceIsRefused(t *testing.T) {
	api := &fakeAPI{instances: `{"instances":[{"instance_id":"a","e2e_pubkey":"pkA","nonces":["n1"]}],"nonce_expires_in":60}`,
		evidence: `{"evidence":[{"instance_id":"a"},{"instance_id":"c"}]}`}
	clock := captureTime()
	now := func() time.Time { return clock }
	verifier := &stubVerifier{accept: map[string]bool{"a": true, "c": true}, now: now}
	att := newAttester(t, api, verifier, now)
	ctx := context.Background()
	_, err := att.Take(ctx, "chute-1")
	require.NoError(t, err)

	api.instances = `{"instances":[{"instance_id":"c","e2e_pubkey":"pkC","nonces":["n7"]},` +
		`{"instance_id":"a","e2e_pubkey":"pkA","nonces":["n2"]}],"nonce_expires_in":60}`
	api.evidenceErr = chutes.StatusError(http.StatusTooManyRequests, 5*time.Minute)
	clock = clock.Add(time.Minute)
	served, err := att.Take(ctx, "chute-1")
	require.NoError(t, err)
	require.Equal(t, "a", served.InstanceID, "the new instance is unverified, the old one still serves")
	require.Len(t, api.calls, 4)

	// The API said when to come back: until then only the instances are read.
	clock = clock.Add(4 * time.Minute)
	_, err = att.Take(ctx, "chute-1")
	require.NoError(t, err)
	require.Len(t, api.calls, 5)

	api.evidenceErr = nil
	clock = clock.Add(2 * time.Minute)
	served, err = att.Take(ctx, "chute-1")
	require.NoError(t, err)
	require.Equal(t, "c", served.InstanceID)
	require.Equal(t, int32(2), verifier.calls.Load())
}

// With nothing verified a refused evidence read fails closed under its own reason, also while it is not retried.
func TestAttesterEvidenceRefusedWithNothingVerified(t *testing.T) {
	api := &fakeAPI{instances: `{"instances":[{"instance_id":"a","e2e_pubkey":"pkA","nonces":["n1"]}],"nonce_expires_in":60}`,
		evidence:    `{"evidence":[{"instance_id":"a"}]}`,
		evidenceErr: chutes.StatusError(http.StatusTooManyRequests, 0)}
	clock := captureTime()
	now := func() time.Time { return clock }
	att := newAttester(t, api, &stubVerifier{accept: map[string]bool{"a": true}, now: now}, now)
	ctx := context.Background()
	_, err := att.Take(ctx, "chute-1")
	require.Equal(t, "evidence_http_429", upstream.Reason(err))
	require.Len(t, api.calls, 2)

	clock = clock.Add(30 * time.Second)
	_, err = att.Take(ctx, "chute-1")
	require.ErrorIs(t, err, upstream.ErrNoAttestedInstance)
	require.Equal(t, "evidence_http_429", upstream.Reason(err))
	require.Len(t, api.calls, 3, "the instances are read, the evidence is left alone for a minute")

	api.evidenceErr = nil
	clock = clock.Add(time.Minute)
	_, err = att.Take(ctx, "chute-1")
	require.NoError(t, err)
}

// A verifier that could not reach its own sources has judged nothing: the instance is tried again at the next refresh.
func TestAttesterDoesNotRememberAVerifierFault(t *testing.T) {
	api := &fakeAPI{instances: `{"instances":[{"instance_id":"a","e2e_pubkey":"pkA","nonces":["n1"]}],"nonce_expires_in":60}`,
		evidence: `{"evidence":[{"instance_id":"a"}]}`}
	clock := captureTime()
	now := func() time.Time { return clock }
	verifier := &stubVerifier{accept: map[string]bool{"a": true}, now: now,
		fault: &chutes.CheckError{Check: "gpu", Err: &net.DNSError{Err: "no such host", IsTimeout: true}}}
	att := newAttester(t, api, verifier, now)
	_, err := att.Take(context.Background(), "chute-1")
	require.Equal(t, "none_verified_gpu", upstream.Reason(err))
	verifier.fault = nil
	_, err = att.Take(context.Background(), "chute-1")
	require.NoError(t, err)
}

// A listed instance the evidence leaves out is remembered as rejected like one that failed a check.
func TestAttesterRemembersAnInstanceWithoutEvidence(t *testing.T) {
	api := &fakeAPI{instances: `{"instances":[{"instance_id":"a","e2e_pubkey":"pkA","nonces":["n1"]}],"nonce_expires_in":60}`,
		evidence: `{"evidence":[]}`}
	clock := captureTime()
	now := func() time.Time { return clock }
	att := newAttester(t, api, &stubVerifier{now: now}, now)
	_, err := att.Take(context.Background(), "chute-1")
	require.ErrorIs(t, err, upstream.ErrNoAttestedInstance)
	require.Equal(t, "none_verified_no_evidence", upstream.Reason(err))
	clock = clock.Add(time.Minute)
	_, err = att.Take(context.Background(), "chute-1")
	require.Equal(t, "none_verified_no_evidence", upstream.Reason(err))
	require.Len(t, api.calls, 3)
}

func signedBody(t *testing.T, ev chutes.Evidence, quoteFields map[string]string) chutes.Evidence {
	t.Helper()
	return resignedBody(t, ev, []string{"tdx_quote", "quote"}, quoteFields)
}

// resignedBody replaces the named fields of the signed evidence by set and signs the body anew.
func resignedBody(t *testing.T, ev chutes.Evidence, drop []string, set map[string]string) chutes.Evidence {
	t.Helper()
	var body map[string]any
	require.NoError(t, json.Unmarshal(mustDecode(t, ev.AttestedBody), &body))
	evidence, ok := body["evidence"].(map[string]any)
	require.True(t, ok)
	for _, name := range drop {
		delete(evidence, name)
	}
	for name, value := range set {
		evidence[name] = value
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	ev.AttestedBody = base64.StdEncoding.EncodeToString(raw)
	return resign(t, ev)
}

// The signed quote may sit under either name; a resigned body passes that check and stops at the impostor certificate.
func TestVerifySignedQuoteField(t *testing.T) {
	f := loadFixture(t, "blackwell")
	quote, other := f.Evidence.Quote, loadFixture(t, "hopper").Evidence.Quote
	const passed, differs = "REPORT_DATA[32:64]", "quote differs"
	tests := []struct {
		name    string
		fields  map[string]string
		wantErr string
	}{
		{"only tdx_quote", map[string]string{"tdx_quote": quote}, passed},
		{"only quote", map[string]string{"quote": quote}, passed},
		{"both equal", map[string]string{"tdx_quote": quote, "quote": quote}, passed},
		{"both differ, quote is the other", map[string]string{"tdx_quote": quote, "quote": other}, differs},
		{"both differ, tdx_quote is the other", map[string]string{"tdx_quote": other, "quote": quote}, differs},
		{"only quote, not the verified one", map[string]string{"quote": other}, differs},
		{"neither", map[string]string{}, differs},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ok atomic.Int32
			ok.Store(http.StatusOK)
			_, err := fixtureVerifier(t, "blackwell", &ok).Verify(context.Background(), signedBody(t, f.Evidence, tt.fields),
				f.Nonce, chutes.Listed{Pubkey: "unknown-key"})
			require.ErrorIs(t, err, chutes.ErrBinding)
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

// The signed attested_body carries the GPU evidence too; the unsigned sibling the verifier reads must be that copy.
func TestVerifyRejectsUnsignedGPUEvidence(t *testing.T) {
	f := loadFixture(t, "blackwell")
	var ok atomic.Int32
	ok.Store(http.StatusOK)
	ev := f.Evidence
	ev.GPUEvidence = append([]nvidia.Evidence(nil), f.Evidence.GPUEvidence...)
	ev.GPUEvidence[0].Arch = "HOPPER"
	_, err := fixtureVerifier(t, "blackwell", &ok).Verify(context.Background(), ev, f.Nonce, chutes.Listed{Pubkey: "unknown-key"})
	require.ErrorIs(t, err, chutes.ErrBinding)
	require.ErrorContains(t, err, "gpu evidence differs")
	var failedCheck *chutes.CheckError
	require.ErrorAs(t, err, &failedCheck)
	require.Equal(t, "signed_gpu_evidence", failedCheck.Check)
}

// The signed GPU evidence may sit under either name too: newer instances sign gpu_evidence, older nvtrust_evidence.
func TestVerifySignedGPUEvidenceField(t *testing.T) {
	f := loadFixture(t, "blackwell")
	signed, err := json.Marshal(f.Evidence.GPUEvidence)
	require.NoError(t, err)
	tampered := append([]nvidia.Evidence(nil), f.Evidence.GPUEvidence...)
	tampered[0].Arch = "HOPPER"
	otherRaw, err := json.Marshal(tampered)
	require.NoError(t, err)
	gpus, other := string(signed), string(otherRaw)
	const passed, differs = "REPORT_DATA[32:64]", "gpu evidence differs"
	tests := []struct {
		name    string
		fields  map[string]string
		wantErr string
	}{
		{"only nvtrust_evidence", map[string]string{"nvtrust_evidence": gpus}, passed},
		{"only gpu_evidence", map[string]string{"gpu_evidence": gpus}, passed},
		{"both equal", map[string]string{"nvtrust_evidence": gpus, "gpu_evidence": gpus}, passed},
		{"both differ, gpu_evidence is the other", map[string]string{"nvtrust_evidence": gpus, "gpu_evidence": other}, differs},
		{"both differ, nvtrust_evidence is the other", map[string]string{"nvtrust_evidence": other, "gpu_evidence": gpus}, differs},
		{"only gpu_evidence, not the verified one", map[string]string{"gpu_evidence": other}, differs},
		{"not a list", map[string]string{"gpu_evidence": "{"}, differs},
		{"neither", map[string]string{}, differs},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ok atomic.Int32
			ok.Store(http.StatusOK)
			ev := resignedBody(t, f.Evidence, []string{"nvtrust_evidence", "gpu_evidence"}, tt.fields)
			_, verifyErr := fixtureVerifier(t, "blackwell", &ok).Verify(context.Background(), ev, f.Nonce, chutes.Listed{Pubkey: "unknown-key"})
			require.ErrorIs(t, verifyErr, chutes.ErrBinding)
			require.ErrorContains(t, verifyErr, tt.wantErr)
		})
	}
}

type stubQuote struct{ report *tdx.Report }

func (s stubQuote) Verify(context.Context, []byte) (*tdx.Report, error) { return s.report, nil }

type stubGPU struct {
	calls atomic.Int32
	nonce [32]byte
}

func (s *stubGPU) Verify(_ context.Context, _ []nvidia.Evidence, nonce [32]byte) (*nvidia.Verdict, error) {
	s.calls.Add(1)
	s.nonce = nonce
	return &nvidia.Verdict{Overall: true, ExpiresAt: captureTime().Add(time.Hour)}, nil
}

// The accepting path runs the real signature check over a stubbed report that binds the nonce to a test key.
func TestVerifyAcceptsBoundInstance(t *testing.T) {
	f := loadFixture(t, "blackwell")
	report, err := tdx.Parse(mustDecode(t, f.Evidence.Quote))
	require.NoError(t, err)
	pubkey := "test-e2e-key"
	want := sha256.Sum256([]byte(f.Nonce + pubkey))
	copy(report.ReportData[:32], want[:])
	gpu := &stubGPU{}
	v := &chutes.Verifier{TDX: stubQuote{report}, GPU: gpu, Policy: measuredPolicy(t), Now: captureTime}

	verified, err := v.Verify(context.Background(), f.Evidence, f.Nonce, chutes.Listed{Pubkey: pubkey})
	require.NoError(t, err)
	require.Equal(t, f.Evidence.InstanceID, verified.InstanceID)
	require.Equal(t, pubkey, verified.Pubkey)
	require.Equal(t, captureTime(), verified.VerifiedAt)
	require.Equal(t, int32(1), gpu.calls.Load())
	require.Equal(t, want, gpu.nonce, "the GPU nonce is REPORT_DATA[0:32]")

	// The same report with the real (unknown) key hash is refused, as is a policy that does not pin this TD.
	_, err = v.Verify(context.Background(), f.Evidence, f.Nonce, chutes.Listed{Pubkey: "other-key"})
	require.ErrorIs(t, err, chutes.ErrBinding)
	v.Policy.TDX.MRTD = []string{strings.Repeat("00", 48)}
	_, err = v.Verify(context.Background(), f.Evidence, f.Nonce, chutes.Listed{Pubkey: pubkey})
	require.ErrorIs(t, err, tdx.ErrUnpinnedMeasurement)
}

func mustDecode(t *testing.T, b64 string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)
	return b
}

// A real instance on the renamed field, its signature and E2EE key binding as recorded; DCAP and GPUs are stubbed.
func TestVerifyRecordedQuoteFieldSample(t *testing.T) {
	f := loadFixture(t, "quote-field")
	report, err := tdx.Parse(mustDecode(t, f.Evidence.Quote))
	require.NoError(t, err)
	gpu := &stubGPU{}
	v := &chutes.Verifier{TDX: stubQuote{report}, GPU: gpu, Policy: measuredPolicy(t), Now: captureTime}

	verified, err := v.Verify(context.Background(), f.Evidence, f.Nonce, chutes.Listed{Pubkey: f.E2EPubkey})
	require.NoError(t, err)
	require.Equal(t, f.Evidence.InstanceID, verified.InstanceID)
	require.Equal(t, f.E2EPubkey, verified.Pubkey)
	require.Equal(t, int32(1), gpu.calls.Load())
}

// A real instance on guest image 1.6.1: its quote binds the workload and the evidence strings next to the nonce and key.
func TestVerifyBindsTheWorkload(t *testing.T) {
	f := loadFixture(t, "workload")
	recorded, err := tdx.Parse(mustDecode(t, f.Evidence.Quote))
	require.NoError(t, err)
	listed := chutes.Listed{ChuteID: f.ChuteID, Pubkey: "test-e2e-key", ConfigID: f.Evidence.Workload.ConfigID}

	// The recorded vector: the GPU evidence's requester nonce is SHA256(nonce || e2e_pubkey) of the key served then.
	var n [32]byte
	copy(n[:], mustDecode(t, f.Evidence.GPUEvidence[0].Evidence)[4:36])
	got, err := chutes.Bound(n, true, f.Evidence, listed)
	require.NoError(t, err)
	require.Equal(t, recorded.ReportData[:32], got[:], "the layout reproduces the recorded REPORT_DATA[0:32]")

	// The accepting path, with the report bound to a test key in the same layout.
	n = sha256.Sum256([]byte(f.Nonce + listed.Pubkey))
	verify := func(ev chutes.Evidence, listed chutes.Listed, policy chutes.Policy) (*stubGPU, error) {
		report := *recorded
		want, _ := chutes.Bound(n, true, f.Evidence, chutes.Listed{ChuteID: f.ChuteID, ConfigID: f.Evidence.Workload.ConfigID})
		copy(report.ReportData[:32], want[:])
		gpu := &stubGPU{}
		v := &chutes.Verifier{TDX: stubQuote{&report}, GPU: gpu, Policy: policy, Now: captureTime}
		_, verifyErr := v.Verify(context.Background(), ev, f.Nonce, listed)
		return gpu, verifyErr
	}
	gpu, err := verify(f.Evidence, listed, measuredPolicy(t))
	require.NoError(t, err)
	require.Equal(t, n, gpu.nonce, "the GPU nonce stays SHA256(nonce || e2e_pubkey)")

	with := func(change func(*chutes.Evidence)) chutes.Evidence {
		ev := f.Evidence
		change(&ev)
		return ev
	}
	unflagged := measuredPolicy(t)
	for i := range unflagged.TDX.Images {
		unflagged.TDX.Images[i].Workload = false
	}
	tests := []struct {
		name    string
		ev      chutes.Evidence
		listed  chutes.Listed
		policy  chutes.Policy
		wantErr string
	}{
		{"another key", f.Evidence, chutes.Listed{ChuteID: f.ChuteID, Pubkey: "other-key", ConfigID: listed.ConfigID},
			measuredPolicy(t), "REPORT_DATA[0:32]"},
		{"another chute", f.Evidence, chutes.Listed{ChuteID: "other", Pubkey: listed.Pubkey, ConfigID: listed.ConfigID},
			measuredPolicy(t), "another chute"},
		{"another launch config", f.Evidence, chutes.Listed{ChuteID: f.ChuteID, Pubkey: listed.Pubkey, ConfigID: "other"},
			measuredPolicy(t), "another launch config"},
		{"no launch config listed", f.Evidence, chutes.Listed{ChuteID: f.ChuteID, Pubkey: listed.Pubkey},
			measuredPolicy(t), "another launch config"},
		{"no workload", with(func(ev *chutes.Evidence) { ev.Workload = nil }), listed, measuredPolicy(t), "no workload"},
		{"another image digest", with(func(ev *chutes.Evidence) {
			ev.Workload = &chutes.Workload{ImageDigest: "sha256:" + strings.Repeat("00", 32), ChuteID: f.ChuteID, ConfigID: listed.ConfigID}
		}), listed, measuredPolicy(t), "REPORT_DATA[0:32]"},
		{"gpu evidence not the bound string", with(func(ev *chutes.Evidence) { ev.GPUEvidenceRaw = "[]" }), listed,
			measuredPolicy(t), "gpu evidence differs"},
		{"other nvswitch evidence", with(func(ev *chutes.Evidence) { ev.NVSwitchEvidenceRaw = "[1]" }), listed,
			measuredPolicy(t), "REPORT_DATA[0:32]"},
		{"workload on an image that binds none", f.Evidence, listed, unflagged, "binds none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, verifyErr := verify(tt.ev, tt.listed, tt.policy)
			require.ErrorIs(t, verifyErr, chutes.ErrBinding)
			require.ErrorContains(t, verifyErr, tt.wantErr)
		})
	}
}

// A failed refresh keeps serving known models within the grace period; unknown models and a cold cache still fail.
func TestCatalogServesStaleOnRefreshFailure(t *testing.T) {
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, `{"data":[{"id":"org/m-TEE","chute_id":"c1","confidential_compute":true}]}`)
	}))
	defer srv.Close()
	c := chutes.NewCatalog(srv.URL, srv.Client())
	clock := time.Now()
	chutes.SetCatalogClock(c, func() time.Time { return clock })
	ctx := context.Background()
	down.Store(true)
	_, err := c.Resolve(ctx, "org/m-TEE")
	require.ErrorContains(t, err, "502", "cold cache fails closed")
	down.Store(false)
	_, err = c.Resolve(ctx, "org/m-TEE")
	require.NoError(t, err)
	down.Store(true)
	clock = clock.Add(10 * time.Minute)
	id, err := c.Resolve(ctx, "org/m-TEE")
	require.NoError(t, err, "known model within grace")
	require.Equal(t, "c1", id)
	_, err = c.Resolve(ctx, "org/other")
	require.ErrorContains(t, err, "502", "unknown model gets the refresh error")
	clock = clock.Add(2 * time.Hour)
	_, err = c.Resolve(ctx, "org/m-TEE")
	require.ErrorContains(t, err, "502", "past the grace period the stale catalog is no longer served")
}
