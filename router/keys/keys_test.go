package keys_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/router/gateway"
	"github.com/sealedin/gateway/router/keys"
	"github.com/sealedin/gateway/router/testsupport"
	"github.com/sealedin/gateway/router/usage"
)

const (
	masterKey   = "sk-master"
	operatorKey = "op-secret"
)

func newService(t *testing.T, fake *testsupport.FakeGateway) (*httptest.Server, *testsupport.FakeGateway) {
	t.Helper()
	if fake == nil {
		fake = &testsupport.FakeGateway{MasterKey: masterKey}
	}
	svc := &keys.Service{Gateway: fake.Client(t), Operator: operatorKey, Models: gateway.CatalogModels(),
		Retired: gateway.RetiredModels()}
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, fake
}

func call(t *testing.T, srv *httptest.Server, method, path, bearer, body string) (int, map[string]any, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+path, strings.NewReader(body))
	require.NoError(t, err)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, resp.Body.Close()) }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var decoded map[string]any
	if len(raw) > 0 {
		require.NoError(t, json.Unmarshal(raw, &decoded), "body: %s", raw)
	}
	return resp.StatusCode, decoded, string(raw)
}

func TestIssueScopesToMeasuredCatalog(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	status, body, _ := call(t, srv, http.MethodPost, "/v1/keys", operatorKey, `{"alias":"alice","max_budget_usd":20,"rpm_limit":30}`)
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, "alice", body["alias"])
	require.NotEmpty(t, body["key"])
	require.InEpsilon(t, 20.0, body["max_budget_usd"], 1e-12)
	require.InEpsilon(t, 30.0, body["rpm_limit"], 1e-12)
	want := gateway.CatalogModels()
	got, ok := body["models"].([]any)
	require.True(t, ok)
	require.Len(t, got, len(want))
	for i, m := range want {
		require.Equal(t, m, got[i])
	}
	calls := fake.Generated()
	require.Len(t, calls, 1)
	require.Equal(t, want, calls[0].Models, "the gateway must receive exactly the measured catalog")
	require.Equal(t, 30, calls[0].RPMLimit)
	require.Nil(t, calls[0].BudgetDuration, "prepaid credits never reset")
}

func TestIssueDefaultsRPM(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	status, _, _ := call(t, srv, http.MethodPost, "/v1/keys", operatorKey, `{"alias":"bob","max_budget_usd":5}`)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, 60, fake.Generated()[0].RPMLimit)
}

func TestIssueRejectsBadRequests(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
	}{
		{"malformed json", `{`},
		{"empty alias", `{"alias":"","max_budget_usd":1}`},
		{"uppercase alias", `{"alias":"Alice","max_budget_usd":1}`},
		{"alias too long", `{"alias":"` + strings.Repeat("a", 65) + `","max_budget_usd":1}`},
		{"alias with slash", `{"alias":"a/b","max_budget_usd":1}`},
		{"missing budget", `{"alias":"alice"}`},
		{"zero budget", `{"alias":"alice","max_budget_usd":0}`},
		{"negative budget", `{"alias":"alice","max_budget_usd":-1}`},
		{"zero rpm", `{"alias":"alice","max_budget_usd":1,"rpm_limit":0}`},
		{"budget over the ceiling", fmt.Sprintf(`{"alias":"alice","max_budget_usd":%d}`, keys.MaxBudgetUSD+1)},
		{"rpm over the ceiling", fmt.Sprintf(`{"alias":"alice","max_budget_usd":1,"rpm_limit":%d}`, keys.MaxRPMLimit+1)},
		{"fractional rpm", `{"alias":"alice","max_budget_usd":1,"rpm_limit":1.5}`},
		{"models not caller-chosen", `{"alias":"alice","max_budget_usd":1,"models":["*"]}`},
		{"metadata refused", `{"alias":"alice","max_budget_usd":1,"metadata":{"x":1}}`},
		{"trailing data", `{"alias":"alice","max_budget_usd":1}{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, fake := newService(t, nil)
			status, body, _ := call(t, srv, http.MethodPost, "/v1/keys", operatorKey, tc.body)
			require.Equal(t, http.StatusBadRequest, status, body)
			require.Contains(t, body, "error")
			require.Empty(t, fake.Generated(), "nothing reaches the gateway")
		})
	}
}

func TestIssueAcceptsTheCeilings(t *testing.T) {
	t.Parallel()
	srv, _ := newService(t, nil)
	body := fmt.Sprintf(`{"alias":"alice","max_budget_usd":%d,"rpm_limit":%d}`, keys.MaxBudgetUSD, keys.MaxRPMLimit)
	status, reply, _ := call(t, srv, http.MethodPost, "/v1/keys", operatorKey, body)
	require.Equal(t, http.StatusOK, status, reply)
}

func TestOversizedBodyIs413(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	body := `{"alias":"` + strings.Repeat("a", 5000) + `","max_budget_usd":1}`
	status, _, _ := call(t, srv, http.MethodPost, "/v1/keys", operatorKey, body)
	require.Equal(t, http.StatusRequestEntityTooLarge, status)
	require.Empty(t, fake.Generated())
}

func TestBearerAuthFailsClosed(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	t.Cleanup(func() { require.Empty(t, fake.Generated(), "no rejected bearer may reach the gateway") })
	cases := []struct {
		name   string
		bearer string
	}{
		{"no header", ""},
		{"wrong token", "op-secre"},
		{"longer token", operatorKey + "x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, route := range []struct{ method, path string }{{http.MethodPost, "/v1/keys"}, {http.MethodGet, "/v1/keys/alice"}} {
				status, _, raw := call(t, srv, route.method, route.path, tc.bearer, `{"alias":"alice","max_budget_usd":1}`)
				require.Equal(t, http.StatusUnauthorized, status)
				require.Empty(t, raw, "no detail on a failed bearer")
			}
		})
	}
}

// An unset operator key must not let an empty bearer through: two empty strings compare equal.
func TestEmptyOperatorKeyRefusesAll(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	svc := &keys.Service{Gateway: fake.Client(t), Operator: "", Models: gateway.CatalogModels()}
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	for _, bearer := range []string{"", "x"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/v1/keys", strings.NewReader(`{}`))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := srv.Client().Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}
}

func TestLookupReportsSpend(t *testing.T) {
	t.Parallel()
	srv, _ := newService(t, &testsupport.FakeGateway{MasterKey: masterKey, SpendUSD: 0.25})
	status, _, _ := call(t, srv, http.MethodPost, "/v1/keys", operatorKey, `{"alias":"alice","max_budget_usd":20}`)
	require.Equal(t, http.StatusOK, status)

	status, body, _ := call(t, srv, http.MethodGet, "/v1/keys/alice", operatorKey, "")
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, map[string]any{"alias": "alice", "spend_usd": 0.25, "max_budget_usd": 20.0}, body)

	status, body, _ = call(t, srv, http.MethodGet, "/v1/keys/nobody", operatorKey, "")
	require.Equal(t, http.StatusNotFound, status, body)
	status, _, _ = call(t, srv, http.MethodGet, "/v1/keys/Not-Valid", operatorKey, "")
	require.Equal(t, http.StatusBadRequest, status)
}

// A gateway failure is a 502 without its detail; the wrong master key is the operator's problem, not the client's.
func TestGatewayFailureIsBadGateway(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: "sk-other"}
	gw := fake.Client(t)
	gw.MasterKey = masterKey
	svc := &keys.Service{Gateway: gw, Operator: operatorKey, Models: gateway.CatalogModels()}
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	status, body, _ := call(t, srv, http.MethodPost, "/v1/keys", operatorKey, `{"alias":"alice","max_budget_usd":1}`)
	require.Equal(t, http.StatusBadGateway, status)
	require.Equal(t, map[string]any{"error": "gateway unavailable"}, body)
}

// issueKey issues a key under alias and returns its token, the handle a top-up names it by.
func issueKey(t *testing.T, srv *httptest.Server, alias string, budget float64) string {
	t.Helper()
	status, body, raw := call(t, srv, http.MethodPost, "/v1/keys", operatorKey,
		fmt.Sprintf(`{"alias":%q,"max_budget_usd":%v}`, alias, budget))
	require.Equal(t, http.StatusOK, status, raw)
	key, _ := body["key"].(string)
	require.NotEmpty(t, key)
	return usage.TokenHash(key)
}

// A credit named by the payment adds to the budget once, however often the operator's service repeats it.
func TestACreditRaisesTheBudgetOncePerName(t *testing.T) {
	t.Parallel()
	srv, _ := newService(t, nil)
	token := issueKey(t, srv, "alice", 20)
	path := "/v1/keys/token/" + token + "/credits"

	status, body, _ := call(t, srv, http.MethodPost, path, operatorKey, `{"credit":"coin-one","amount_usd":5.5}`)
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, map[string]any{"alias": "alice", "max_budget_usd": 25.5, "added": true}, body)

	status, body, _ = call(t, srv, http.MethodPost, path, operatorKey, `{"credit":"coin-one","amount_usd":5.5}`)
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, map[string]any{"alias": "alice", "max_budget_usd": 25.5, "added": false}, body)

	status, body, _ = call(t, srv, http.MethodPost, path, operatorKey, `{"credit":"coin-two","amount_usd":0.1}`)
	require.Equal(t, http.StatusOK, status, body)
	require.InDelta(t, 25.6, body["max_budget_usd"], 1e-9)

	status, body, _ = call(t, srv, http.MethodGet, "/v1/keys/alice", operatorKey, "")
	require.Equal(t, http.StatusOK, status, body)
	require.InDelta(t, 25.6, body["max_budget_usd"], 1e-9)
}

// The token route says only that a key can be credited; a blocked key, like a marker of the sales service, cannot.
func TestOnlyAUsableKeyIsKnownAndCredited(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	token := issueKey(t, srv, "alice", 20)

	status, body, _ := call(t, srv, http.MethodGet, "/v1/keys/token/"+token, operatorKey, "")
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, map[string]any{"alias": "alice"}, body)

	nobody := strings.Repeat("0", 64)
	status, _, _ = call(t, srv, http.MethodGet, "/v1/keys/token/"+nobody, operatorKey, "")
	require.Equal(t, http.StatusNotFound, status)
	status, _, _ = call(t, srv, http.MethodPost, "/v1/keys/token/"+nobody+"/credits", operatorKey, `{"credit":"c","amount_usd":5}`)
	require.Equal(t, http.StatusNotFound, status)
	status, _, _ = call(t, srv, http.MethodGet, "/v1/keys/token/sk-raw-key", operatorKey, "")
	require.Equal(t, http.StatusBadRequest, status)

	fake.Block(token)
	status, _, _ = call(t, srv, http.MethodGet, "/v1/keys/token/"+token, operatorKey, "")
	require.Equal(t, http.StatusNotFound, status)
	status, _, _ = call(t, srv, http.MethodPost, "/v1/keys/token/"+token+"/credits", operatorKey, `{"credit":"c","amount_usd":5}`)
	require.Equal(t, http.StatusNotFound, status)
}

func TestACreditRejectsBadRequests(t *testing.T) {
	t.Parallel()
	srv, _ := newService(t, nil)
	token := issueKey(t, srv, "alice", 9_999)
	path := "/v1/keys/token/" + token + "/credits"
	for name, body := range map[string]string{
		"no name":            `{"amount_usd":5}`,
		"a name of no alias": `{"credit":"Coin One","amount_usd":5}`,
		"no amount":          `{"credit":"c"}`,
		"nothing":            `{"credit":"c","amount_usd":0}`,
		"a debit":            `{"credit":"c","amount_usd":-5}`,
		"past the ceiling":   `{"credit":"c","amount_usd":2}`,
		"an unknown field":   `{"credit":"c","amount_usd":1,"models":["x"]}`,
	} {
		status, _, raw := call(t, srv, http.MethodPost, path, operatorKey, body)
		require.Equal(t, http.StatusBadRequest, status, "%s: %s", name, raw)
	}
	status, _, _ := call(t, srv, http.MethodPost, path, "wrong", `{"credit":"c","amount_usd":1}`)
	require.Equal(t, http.StatusUnauthorized, status)
	status, body, _ := call(t, srv, http.MethodGet, "/v1/keys/alice", operatorKey, "")
	require.Equal(t, http.StatusOK, status)
	require.InDelta(t, 9_999.0, body["max_budget_usd"], 1e-9)
}

// The balance of a key is read by its token hash with no bearer: whoever holds the key's page sees what is left, and
// the reply names no alias, which for a key bought on-chain would name the payment.
func TestBalanceIsReadByTokenWithoutABearer(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, &testsupport.FakeGateway{MasterKey: masterKey, SpendUSD: 7.25})
	token := issueKey(t, srv, "alice", 20)

	status, body, _ := call(t, srv, http.MethodGet, "/v1/balance?token="+token, "", "")
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, map[string]any{"max_budget_usd": 20.0, "spend_usd": 7.25, "remaining_usd": 12.75}, body)

	status, _, _ = call(t, srv, http.MethodGet, "/v1/balance?token="+strings.Repeat("0", 64), "", "")
	require.Equal(t, http.StatusNotFound, status)
	for _, bad := range []string{"/v1/balance", "/v1/balance?token=sk-raw-key", "/v1/balance?token=" + strings.ToUpper(token)} {
		status, _, _ = call(t, srv, http.MethodGet, bad, "", "")
		require.Equal(t, http.StatusBadRequest, status, bad)
	}
	fake.Block(token)
	status, _, _ = call(t, srv, http.MethodGet, "/v1/balance?token="+token, "", "")
	require.Equal(t, http.StatusNotFound, status, "a blocked key answers as an unknown one")
}

// A key that spent past its budget has nothing left, never less.
func TestBalanceLeftIsNeverNegative(t *testing.T) {
	t.Parallel()
	srv, _ := newService(t, &testsupport.FakeGateway{MasterKey: masterKey, SpendUSD: 20.5})
	token := issueKey(t, srv, "alice", 20)
	status, body, _ := call(t, srv, http.MethodGet, "/v1/balance?token="+token, "", "")
	require.Equal(t, http.StatusOK, status, body)
	require.Zero(t, body["remaining_usd"])
}

// The route takes no key and each read is a lookup at the gateway, so all readers together are held to a rate.
func TestBalanceReadsAreRateLimited(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	path := "/v1/balance?token=" + strings.Repeat("0", 64)
	refused := 0
	for range keys.BalanceBurst + 20 {
		status, _, _ := call(t, srv, http.MethodGet, path, "", "")
		if status == http.StatusTooManyRequests {
			refused++
		}
	}
	require.Positive(t, refused)
	require.LessOrEqual(t, fake.Calls("/key/info"), keys.BalanceBurst+20-refused)
}
