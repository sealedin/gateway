package nearai_test

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/nearai/inference-sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/router/egress/nearai"
	"github.com/sealedin/gateway/router/egress/upstream"
	"github.com/sealedin/gateway/router/teeverify/nvidia"
	"github.com/sealedin/gateway/router/teeverify/tdx"
)

const (
	model   = "org/model"
	appID   = "2c0a0c96cb6dbd659bf1446e2f3fce58172ff91b"
	kmsID   = "3059"
	compose = `{"name":"app"}`
)

func measuredPolicy(t *testing.T) nearai.Policy {
	t.Helper()
	f, err := os.Open("../../../egress/nearai-policy.yaml")
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	p, err := nearai.LoadPolicy(f)
	require.NoError(t, err)
	return p
}

func TestMeasuredPolicyLoads(t *testing.T) {
	p := measuredPolicy(t)
	require.Equal(t, "https://cloud-api.near.ai", p.API)
	require.Equal(t, []string{appID}, p.AppIDs)
	require.Len(t, p.Guests, 3)
	require.Len(t, p.SNPGuests, 1)
}

func TestPolicyRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(p *nearai.Policy)
	}{
		{"http api", func(p *nearai.Policy) { p.API = "http://cloud-api.near.ai" }},
		{"api with path", func(p *nearai.Policy) { p.API += "/v1" }},
		{"no app id", func(p *nearai.Policy) { p.AppIDs = nil }},
		{"short app id", func(p *nearai.Policy) { p.AppIDs = []string{"2c0a"} }},
		{"no key provider", func(p *nearai.Policy) { p.KeyProviders = nil }},
		{"empty key provider", func(p *nearai.Policy) { p.KeyProviders = []string{""} }},
		{"no guest", func(p *nearai.Policy) { p.Guests = nil }},
		{"short measurement", func(p *nearai.Policy) { p.Guests[0].RTMR1 = "00" }},
		{"no gpu arch", func(p *nearai.Policy) { p.GPU.Archs = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := measuredPolicy(t)
			tt.mutate(&p)
			require.Error(t, p.Validate())
		})
	}
	_, err := nearai.LoadPolicy(strings.NewReader("extra: 1\n"))
	require.ErrorContains(t, err, "extra")
}

// enclave is a synthetic model enclave: what its quote, event log and reports say, each of which a test can bend.
type enclave struct {
	pub      ed25519.PublicKey
	guest    nearai.Guest
	appID    string
	kms      string
	gpuErr   error
	quoteErr error
	noGPU    bool
	served   string // the model the report says it is for
}

func newEnclave(t *testing.T, p nearai.Policy) *enclave {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	return &enclave{pub: pub, guest: p.Guests[0], appID: appID, kms: p.KeyProviders[0]}
}

type event struct {
	IMR     int    `json:"imr"`
	Type    uint32 `json:"event_type"`
	Event   string `json:"event"`
	Payload string `json:"event_payload"`
	Digest  string `json:"digest"`
}

func (e *enclave) events() ([]event, []byte) {
	kms := []byte(`{"name":"kms","id":"` + e.kms + `"}`)
	events := []event{
		{IMR: 0, Type: 1, Event: "boot", Digest: strings.Repeat("00", 48)},
		{IMR: 3, Type: 0x08000001, Event: "app-id", Payload: e.appID},
		{IMR: 3, Type: 0x08000001, Event: "key-provider", Payload: hex.EncodeToString(kms)},
	}
	var rtmr3 [48]byte
	for i, ev := range events {
		if ev.IMR != 3 {
			continue
		}
		payload, _ := hex.DecodeString(ev.Payload)
		data := binary.LittleEndian.AppendUint32(nil, ev.Type)
		data = append(append(data, ":"+ev.Event+":"...), payload...)
		digest := sha512.Sum384(data)
		events[i].Digest = hex.EncodeToString(digest[:])
		rtmr3 = sha512.Sum384(slices.Concat(rtmr3[:], digest[:]))
	}
	return events, rtmr3[:]
}

// stubWorld serves the enclaves' reports and stands in for the DCAP and GPU verifiers; a quote is its enclave's index.
type stubWorld struct {
	enclaves []*enclave
	fetches  int
	fetchErr error
	nonce    string
	model    string // the model the reports were last asked for
	options  sdk.FetchOptions
}

func (w *stubWorld) FetchModelAttestations(_ context.Context, asked string, o sdk.FetchOptions) (sdk.FetchedModelAttestations, error) {
	w.fetches++
	w.model, w.options = asked, o
	if w.fetchErr != nil {
		return sdk.FetchedModelAttestations{}, w.fetchErr
	}
	w.nonce = strings.Repeat("ab", 32)
	out := sdk.FetchedModelAttestations{ClientBinding: sdk.ClientBinding{Nonce: w.nonce, ModelName: asked, KeyMode: o.KeyMode,
		SigningAlgo: o.SigningAlgo}}
	for i, e := range w.enclaves {
		events, _ := e.events()
		log, err := json.Marshal(events)
		if err != nil {
			return sdk.FetchedModelAttestations{}, err
		}
		a := sdk.Attestation{Nonce: w.nonce, IntelQuote: hex.EncodeToString([]byte{byte(i)}), EventLog: log, AppCompose: compose,
			Signer:           sdk.SigningIdentity{SigningAlgo: sdk.Ed25519, SigningAddress: hex.EncodeToString(e.pub)},
			SigningPublicKey: hex.EncodeToString(e.pub), ModelName: cmp.Or(e.served, asked), KeyMode: o.KeyMode}
		if !e.noGPU {
			payload := `{"nonce":"` + w.nonce + `","evidence_list":[{"arch":"HOPPER","certificate":"","evidence":""}]}`
			a.NvidiaPayload = &payload
		}
		out.Attestations = append(out.Attestations, a)
	}
	return out, nil
}

func (w *stubWorld) Verify(_ context.Context, raw []byte) (*tdx.Report, error) {
	e := w.enclaves[raw[0]]
	if e.quoteErr != nil {
		return nil, e.quoteErr
	}
	r := &tdx.Report{}
	set := func(dst []byte, src string) { b, _ := hex.DecodeString(src); copy(dst, b) }
	set(r.MRTD[:], e.guest.MRTD)
	set(r.RTMR[0][:], e.guest.RTMR0)
	set(r.RTMR[1][:], e.guest.RTMR1)
	set(r.RTMR[2][:], e.guest.RTMR2)
	set(r.TDAttributes[:], "0000001000000000")
	set(r.XFAM[:], "e702060000000000")
	_, rtmr3 := e.events()
	copy(r.RTMR[3][:], rtmr3)
	composeHash := sha256.Sum256([]byte(compose))
	r.MRConfigID[0] = 1
	copy(r.MRConfigID[1:], composeHash[:])
	// The quote binds a process key with the model it serves, as the SDK computes it for the "ephemeral" key mode.
	bound := append([]byte("nearai-ephemeral-ed25519-model-key-v1\x00"), e.pub...)
	bound = append(binary.BigEndian.AppendUint32(bound, uint32(len(w.model))), w.model...)
	binding := sha256.Sum256(append(bound, 0))
	copy(r.ReportData[:32], binding[:])
	set(r.ReportData[32:], w.nonce)
	return r, nil
}

func (w *stubWorld) AttestAll(_ context.Context, _ nvidia.Policy, evidence []nvidia.Evidence, _ [32]byte,
	_ time.Time) (*nvidia.Verdict, error) {
	for _, e := range w.enclaves {
		if e.gpuErr != nil {
			return nil, e.gpuErr
		}
	}
	if len(evidence) != 1 {
		return nil, errors.New("want one GPU")
	}
	return &nvidia.Verdict{Overall: true}, nil
}

func attester(t *testing.T, w *stubWorld) *nearai.Attester {
	t.Helper()
	return nearai.NewAttester(w, w, w, measuredPolicy(t), slog.New(slog.DiscardHandler))
}

func TestAttesterAcceptsAndCaches(t *testing.T) {
	p := measuredPolicy(t)
	first, second := newEnclave(t, p), newEnclave(t, p)
	second.guest = p.Guests[1]
	w := &stubWorld{enclaves: []*enclave{first, second}}
	a := attester(t, w)
	// Each process of a model holds a key of its own: every verified one is used, in turn.
	for _, e := range []*enclave{first, second, first} {
		key, err := a.Key(t.Context(), model)
		require.NoError(t, err)
		require.Equal(t, sdk.E2EEModelKey{SigningAlgo: sdk.Ed25519, PublicKey: hex.EncodeToString(e.pub)}, key)
	}
	require.Equal(t, "ephemeral", w.options.KeyMode, "the reports asked for are those of the process keys")
	clock := time.Now()
	nearai.SetClock(a, func() time.Time { return clock })
	clock = clock.Add(24 * time.Hour)
	_, err := a.Key(t.Context(), model)
	require.NoError(t, err)
	require.Equal(t, 1, w.fetches, "a model verified once is not attested again, however long ago that was")
}

// A failed request has the model attested again, which is how a rotated key is noticed, but not more than once a minute.
func TestAFailedRequestAttestsTheModelAgain(t *testing.T) {
	w := &stubWorld{enclaves: []*enclave{newEnclave(t, measuredPolicy(t))}}
	a := attester(t, w)
	clock := time.Now()
	nearai.SetClock(a, func() time.Time { return clock })
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		rw.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	p := nearai.NewProvider(server.URL, "account-key", server.Client(), a)
	invoke := func() {
		_, err := p.Invoke(t.Context(), model, "/v1/chat/completions", false, []byte(`{"model":"org/model"}`), &upstream.Call{})
		require.Error(t, err)
	}
	invoke()
	invoke()
	require.Equal(t, 1, w.fetches, "the verdict is a moment old: the refusal is not about the key")
	clock = clock.Add(2 * time.Minute)
	invoke()
	require.Equal(t, 1, w.fetches)
	invoke()
	require.Equal(t, 2, w.fetches, "the request after a refused one attests the model again")

	// Reports that cannot be read do not take the verified key away: the request still leaves.
	w.fetchErr = errors.New("down")
	clock = clock.Add(2 * time.Minute)
	invoke()
	before := hits.Load()
	invoke()
	require.Equal(t, 3, w.fetches)
	require.Equal(t, before+1, hits.Load(), "sent to the key verified before")
}

func TestAttesterRefuses(t *testing.T) {
	tests := []struct {
		name string
		bend func(w *stubWorld, e *enclave)
		want string
	}{
		{"no report", func(w *stubWorld, _ *enclave) { w.enclaves = nil }, "no model report"},
		{"reports unavailable", func(w *stubWorld, _ *enclave) { w.fetchErr = errors.New("down") }, "down"},
		{"quote fails", func(_ *stubWorld, e *enclave) { e.quoteErr = errors.New("dcap") }, "report 0"},
		{"unpinned guest", func(_ *stubWorld, e *enclave) { e.guest.RTMR2 = strings.Repeat("11", 48) }, "report 0"},
		{"other app", func(_ *stubWorld, e *enclave) { e.appID = strings.Repeat("11", 20) }, "app id"},
		{"other key service", func(_ *stubWorld, e *enclave) { e.kms = "beef" }, "key provider"},
		{"no gpu evidence", func(_ *stubWorld, e *enclave) { e.noGPU = true }, "report 0"},
		{"gpu refused", func(_ *stubWorld, e *enclave) { e.gpuErr = errors.New("nras") }, "report 0"},
		{"another model's enclave", func(_ *stubWorld, e *enclave) { e.served = "org/other" }, "report 0"},
		{"second enclave refused", func(w *stubWorld, e *enclave) {
			other := *e
			other.appID = strings.Repeat("11", 20)
			w.enclaves = append(w.enclaves, &other)
		}, "report 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnclave(t, measuredPolicy(t))
			w := &stubWorld{enclaves: []*enclave{e}}
			tt.bend(w, e)
			_, err := attester(t, w).Key(t.Context(), model)
			require.ErrorIs(t, err, upstream.ErrNoAttestedInstance)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestAttesterBacksOffAfterAFailure(t *testing.T) {
	w := &stubWorld{fetchErr: errors.New("down")}
	a := attester(t, w)
	_, err := a.Key(t.Context(), model)
	require.Error(t, err)
	_, err = a.Key(t.Context(), model)
	require.ErrorContains(t, err, "last refresh failed")
	require.Equal(t, 1, w.fetches)
}

func provider(t *testing.T, handler http.HandlerFunc) *nearai.Provider {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	w := &stubWorld{enclaves: []*enclave{newEnclave(t, measuredPolicy(t))}}
	return nearai.NewProvider(server.URL, "account-key", server.Client(), attester(t, w))
}

func TestInvokeSendsOnlyCiphertext(t *testing.T) {
	var got struct {
		path, auth, version, modelKey, keyMode string
		body                                   map[string]json.RawMessage
	}
	p := provider(t, func(w http.ResponseWriter, r *http.Request) {
		got.path, got.auth = r.URL.Path, r.Header.Get("Authorization")
		got.version, got.modelKey = r.Header.Get("X-Encryption-Version"), r.Header.Get("X-Model-Pub-Key")
		got.keyMode = r.Header.Get("X-Key-Mode")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &got.body)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":"the prompt was: secret"}`)
	})
	var call upstream.Call
	_, err := p.Invoke(t.Context(), model, "/v1/chat/completions", true,
		[]byte(`{"model":"org/model","stream":true,"messages":[{"role":"user","content":"secret"}]}`), &call)
	refusal, ok := errors.AsType[*upstream.Error](err)
	require.True(t, ok)
	require.Equal(t, http.StatusServiceUnavailable, refusal.Status)
	require.NotContains(t, refusal.Detail, "secret")
	require.Equal(t, "/v1/chat/completions", got.path)
	require.Equal(t, "Bearer account-key", got.auth)
	require.Equal(t, "4", got.version)
	require.NotEmpty(t, got.modelKey)
	require.Equal(t, "ephemeral", got.keyMode, "the key is a process's, and the request says so")
	require.JSONEq(t, `"org/model"`, string(got.body["model"]))
	require.JSONEq(t, `true`, string(got.body["stream"]))
	require.Len(t, got.body, 3)
	require.NotContains(t, string(got.body["encrypted_request"]), "secret")
	require.False(t, call.Sent.IsZero())
}

func TestInvokeRefusesAPlaintextReply(t *testing.T) {
	p := provider(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"id":"x","choices":[{"message":{"content":"forged"}}]}`)
	})
	var call upstream.Call
	_, err := p.Invoke(t.Context(), model, "/v1/chat/completions", false, []byte(`{"model":"org/model","messages":[]}`), &call)
	require.ErrorContains(t, err, "decrypt")
}

// The relay is not trusted: a stream event that never ends is cut off, not held in memory.
func TestInvokeCutsAnEndlessStreamEvent(t *testing.T) {
	p := provider(t, func(w http.ResponseWriter, _ *http.Request) {
		chunk := []byte("data: " + strings.Repeat("a", 1<<20) + "\n")
		for range 6 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	var call upstream.Call
	reply, err := p.Invoke(t.Context(), model, "/v1/chat/completions", true, []byte(`{"model":"org/model","stream":true}`), &call)
	require.NoError(t, err)
	defer func() { _ = reply.Body.Close() }()
	_, err = io.ReadAll(reply.Body)
	require.ErrorContains(t, err, "exceeds the limit")
}

func TestInvokeServesChatCompletionsOnly(t *testing.T) {
	p := provider(t, func(http.ResponseWriter, *http.Request) { t.Error("the request left") })
	var call upstream.Call
	_, err := p.Invoke(t.Context(), model, "/v1/embeddings", false, []byte(`{"model":"org/model"}`), &call)
	require.ErrorContains(t, err, "only chat completions")
}

func TestInvokeFailsClosedWithoutAVerifiedKey(t *testing.T) {
	w := &stubWorld{}
	p := nearai.NewProvider("https://unused.invalid", "k", http.DefaultClient, attester(t, w))
	var call upstream.Call
	_, err := p.Invoke(t.Context(), model, "/v1/chat/completions", false, []byte(`{"model":"org/model"}`), &call)
	require.ErrorIs(t, err, upstream.ErrNoAttestedInstance)
}
