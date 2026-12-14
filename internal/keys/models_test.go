package keys_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/internal/gateway"
	"github.com/sealedin/gateway/internal/keys"
	"github.com/sealedin/gateway/internal/testsupport"
	"github.com/sealedin/gateway/internal/usage"
)

// A key issued under an earlier catalog is widened to the measured one; its budget, rate and metadata stay.
func TestModelsSyncScopesOlderKeysToTheCatalog(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	older := issueKey(t, srv, "older", 5)
	current := issueKey(t, srv, "current", 7)
	fake.SetModels(older, gateway.CatalogModels()[:2])
	fake.SetMetadataField(older, "operator_credits", []any{"pay-1"})
	before := fake.Key(older)

	status, body, raw := call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusOK, status, raw)
	require.Equal(t, counts(2, 1, 0), body)

	after := fake.Key(older)
	require.ElementsMatch(t, gateway.CatalogModels(), after.Models)
	before.Models, after.Models = nil, nil
	require.Equal(t, before, after)
	require.ElementsMatch(t, gateway.CatalogModels(), fake.Key(current).Models)

	status, body, _ = call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, counts(2, 0, 0), body, "a repeat changes nothing")
}

// A key with no model list is not one this service issued: it is left as it is.
func TestModelsSyncLeavesAnUnscopedKeyAlone(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	srv, _ := newService(t, fake)
	issued, err := fake.Client(t).Issue(t.Context(), "unscoped", usage.KeyLimits{MaxBudgetUSD: 1, RPMLimit: 1})
	require.NoError(t, err)

	status, body, raw := call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusOK, status, raw)
	require.Equal(t, counts(1, 0, 0), body)
	require.Empty(t, fake.Key(issued.Key).Models)
}

func TestModelsSyncNeedsTheOperatorAndNamesNoKey(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	token := issueKey(t, srv, "older", 5)
	fake.SetModels(token, gateway.CatalogModels()[:1])

	status, _, raw := call(t, srv, http.MethodPost, "/v1/keys/models", "wrong", "")
	require.Equal(t, http.StatusUnauthorized, status)
	require.Empty(t, raw)
	require.Len(t, fake.Key(token).Models, 1)

	status, _, raw = call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusOK, status)
	require.NotContains(t, raw, token)
	require.NotContains(t, raw, "older")
}

// A key the gateway refuses to change is counted and the pass goes on to the others.
func TestModelsSyncCountsAFailedKeyAndGoesOn(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	for _, alias := range []string{"one", "two"} {
		fake.SetModels(issueKey(t, srv, alias, 5), gateway.CatalogModels()[:1])
	}
	fake.SetFail("/key/update", true)
	status, body, raw := call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusOK, status, raw)
	require.Equal(t, counts(2, 0, 2), body)

	fake.SetFail("/key/update", false)
	_, body, _ = call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, counts(2, 2, 0), body, "the next pass finishes what failed")
}

func TestModelsSyncFailsWhenTheKeysCannotBeRead(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	fake.SetFail("/key/list", true)
	status, body, _ := call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusBadGateway, status)
	require.Equal(t, map[string]any{"error": "gateway unavailable"}, body)
}

// stopAfterFirstUpdate ends the pass's time while its first update is on the way.
type stopAfterFirstUpdate struct {
	next http.RoundTripper
	stop context.CancelFunc
}

func (s stopAfterFirstUpdate) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/key/update" {
		s.stop()
	}
	return s.next.RoundTrip(r)
}

// A pass that runs out of time says so and leaves the rest to the next one.
func TestModelsSyncOutOfTimeIsPartial(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	client := fake.Client(t)
	for _, alias := range []string{"one", "two", "three"} {
		_, err := client.Issue(t.Context(), alias, usage.KeyLimits{MaxBudgetUSD: 1, RPMLimit: 1, Models: []string{"old"}})
		require.NoError(t, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client.HTTP = &http.Client{Transport: stopAfterFirstUpdate{next: http.DefaultTransport, stop: cancel}}
	svc := &keys.Service{Gateway: client, Operator: operatorKey, Models: gateway.CatalogModels()}

	result, err := svc.SyncModels(ctx)
	require.NoError(t, err)
	require.Equal(t, keys.ModelSync{Keys: 3, Partial: true}, result)

	client.HTTP = http.DefaultClient
	result, err = svc.SyncModels(t.Context())
	require.NoError(t, err)
	require.Equal(t, keys.ModelSync{Keys: 3, Updated: 3}, result)
}

// At start the pass waits for the gateway and stops after the first clean one.
func TestSyncModelsAtStartRetriesUntilTheGatewayAnswers(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	client := fake.Client(t)
	issued, err := client.Issue(t.Context(), "older", usage.KeyLimits{MaxBudgetUSD: 1, RPMLimit: 1, Models: []string{"old"}})
	require.NoError(t, err)
	fake.SetFail("/key/list", true)
	svc := &keys.Service{Gateway: client, Operator: operatorKey, Models: gateway.CatalogModels()}
	done := make(chan struct{})
	go func() {
		svc.SyncModelsAtStart(t.Context(), 1000, time.Millisecond)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	require.Equal(t, []string{"old"}, fake.Key(issued.Key).Models)
	fake.SetFail("/key/list", false)
	<-done
	require.ElementsMatch(t, gateway.CatalogModels(), fake.Key(issued.Key).Models)
}

// A gateway that never answers does not hold the caller for ever.
func TestSyncModelsAtStartGivesUp(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	fake.SetFail("/key/list", true)
	svc := &keys.Service{Gateway: fake.Client(t), Operator: operatorKey, Models: gateway.CatalogModels()}
	svc.SyncModelsAtStart(t.Context(), 3, time.Millisecond)
}

func counts(all, updated, failed int) map[string]any {
	return map[string]any{"keys": float64(all), "updated": float64(updated), "failed": float64(failed), "partial": false}
}
