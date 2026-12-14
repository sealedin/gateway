package keys_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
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
	require.Equal(t, counts(2, 1, 0, 0), body)

	after := fake.Key(older)
	require.ElementsMatch(t, gateway.CatalogModels(), after.Models)
	before.Models, after.Models = nil, nil
	require.Equal(t, before, after)
	require.ElementsMatch(t, gateway.CatalogModels(), fake.Key(current).Models)

	status, body, _ = call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, counts(2, 0, 0, 0), body, "a repeat changes nothing")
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
	require.Equal(t, counts(1, 0, 0, 1), body)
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
	refused := issueKey(t, srv, "one", 5)
	served := issueKey(t, srv, "two", 5)
	fake.SetModels(refused, gateway.CatalogModels()[:1])
	fake.SetModels(served, gateway.CatalogModels()[:1])
	fake.RefuseUpdate(refused)

	status, body, raw := call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusOK, status, raw)
	require.Equal(t, counts(2, 1, 1, 0), body)
	require.ElementsMatch(t, gateway.CatalogModels(), fake.Key(served).Models)
	require.Len(t, fake.Key(refused).Models, 1)
}

// A scope with an id this gateway never sold was set by someone else: the key keeps it. A scope of retired ids alone
// is an older release's, and is replaced.
func TestModelsSyncLeavesAForeignScopeAlone(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	foreign := issueKey(t, srv, "foreign", 5)
	retired := issueKey(t, srv, "retired", 5)
	scope := []string{gateway.CatalogModels()[0], "someone/elses-model"}
	fake.SetModels(foreign, scope)
	fake.SetModels(retired, gateway.RetiredModels())

	status, body, raw := call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusOK, status, raw)
	require.Equal(t, counts(2, 1, 0, 1), body)
	require.Equal(t, scope, fake.Key(foreign).Models)
	require.ElementsMatch(t, gateway.CatalogModels(), fake.Key(retired).Models)
}

// The scopes a pass takes for ours and the ones it leaves alone and counts as skipped.
func TestModelsSyncOwnershipRule(t *testing.T) {
	t.Parallel()
	current, retired := gateway.CatalogModels(), gateway.RetiredModels()
	cases := map[string]struct {
		scope   []string
		rewrite bool
	}{
		"retired ids only":            {retired, true},
		"current and retired mixed":   {[]string{current[0], retired[0]}, true},
		"one id twice":                {[]string{current[0], current[0]}, true},
		"a part of the catalog":       {current[:2], true},
		"the catalog already":         {current, false},
		"empty: every model":          {[]string{}, false},
		"a wildcard":                  {[]string{"*"}, false},
		"a group of the gateway":      {[]string{"all-team-models"}, false},
		"an id never sold":            {[]string{current[0], "someone/elses-model"}, false},
		"an id of ours in other case": {[]string{strings.ToUpper(current[0])}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, fake := newService(t, nil)
			token := issueKey(t, srv, "key", 5)
			fake.SetModels(token, tc.scope)
			status, body, raw := call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
			require.Equal(t, http.StatusOK, status, raw)
			if tc.rewrite {
				require.Equal(t, counts(1, 1, 0, 0), body)
				require.ElementsMatch(t, current, fake.Key(token).Models)
				return
			}
			skipped := 1
			if slices.Equal(tc.scope, current) {
				skipped = 0
			}
			require.Equal(t, counts(1, 0, 0, skipped), body)
			require.Equal(t, tc.scope, fake.Key(token).Models)
		})
	}
}

func TestModelsSyncFailsWhenTheKeysCannotBeRead(t *testing.T) {
	t.Parallel()
	srv, fake := newService(t, nil)
	fake.SetFail("/key/list", true)
	status, body, _ := call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusBadGateway, status)
	require.Equal(t, map[string]any{"error": "gateway unavailable"}, body)
}

// A gateway that stops saying how many keys there are is not read by halves.
func TestModelsSyncFailsWithoutTheListTotals(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey, OmitListTotals: true}
	srv, _ := newService(t, fake)
	token := issueKey(t, srv, "older", 5)
	fake.SetModels(token, gateway.CatalogModels()[:1])
	status, _, _ := call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusBadGateway, status)
	require.Len(t, fake.Key(token).Models, 1)
}

// onPath runs do before a request to path leaves.
type onPath struct {
	next http.RoundTripper
	path string
	do   func()
}

func (o onPath) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == o.path {
		o.do()
	}
	return o.next.RoundTrip(r)
}

// syncService is a service over client that logs to out.
func syncService(client *usage.Gateway, out io.Writer) *keys.Service {
	svc := &keys.Service{Gateway: client, Operator: operatorKey, Models: gateway.CatalogModels(),
		Retired: gateway.RetiredModels()}
	if out != nil {
		svc.Logger = slog.New(slog.NewTextHandler(out, nil))
	}
	return svc
}

// While one pass runs, the route answers at once that it does, and does not wait for it.
func TestModelsSyncRefusesASecondPass(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	client := fake.Client(t)
	reading, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	client.HTTP = &http.Client{Transport: onPath{next: http.DefaultTransport, path: "/key/list", do: func() {
		once.Do(func() { close(reading); <-release })
	}}}
	svc := syncService(client, nil)
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	first := make(chan error, 1)
	go func() {
		_, err := svc.SyncModels(context.WithoutCancel(t.Context()))
		first <- err
	}()
	<-reading
	status, body, _ := call(t, srv, http.MethodPost, "/v1/keys/models", operatorKey, "")
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, map[string]any{"error": "a pass is running"}, body)
	close(release)
	require.NoError(t, <-first)
}

// Time that runs out while the keys are still being read is a partial pass, not a failed gateway.
func TestModelsSyncOutOfTimeWhileListingIsPartial(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	client := fake.Client(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client.HTTP = &http.Client{Transport: onPath{next: http.DefaultTransport, path: "/key/list", do: cancel}}
	result, err := syncService(client, nil).SyncModels(ctx)
	require.NoError(t, err)
	require.Equal(t, keys.ModelSync{Partial: true}, result)
}

// A pass that runs out of time says so and leaves the rest to the next one.
func TestModelsSyncOutOfTimeIsPartial(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	client := fake.Client(t)
	for _, alias := range []string{"one", "two", "three"} {
		_, err := client.Issue(t.Context(), alias, usage.KeyLimits{MaxBudgetUSD: 1, RPMLimit: 1, Models: gateway.RetiredModels()[:1]})
		require.NoError(t, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client.HTTP = &http.Client{Transport: onPath{next: http.DefaultTransport, path: "/key/update", do: cancel}}
	svc := syncService(client, nil)

	result, err := svc.SyncModels(ctx)
	require.NoError(t, err)
	require.Equal(t, keys.ModelSync{Keys: 3, Partial: true}, result)

	client.HTTP = http.DefaultClient
	result, err = svc.SyncModels(t.Context())
	require.NoError(t, err)
	require.Equal(t, keys.ModelSync{Keys: 3, Updated: 3}, result)
}

// At start the pass is tried again while the keys cannot be read, and ends with the first pass that read them.
func TestSyncModelsAtStartRetriesUntilTheGatewayAnswers(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	client := fake.Client(t)
	issued, err := client.Issue(t.Context(), "older", usage.KeyLimits{MaxBudgetUSD: 1, RPMLimit: 1, Models: gateway.RetiredModels()[:1]})
	require.NoError(t, err)
	fake.SetFail("/key/list", true)
	svc := syncService(client, nil)
	done := make(chan struct{})
	go func() {
		svc.SyncModelsAtStart(t.Context(), time.Minute, time.Millisecond)
		close(done)
	}()
	require.Eventually(t, func() bool { return fake.Calls("/key/list") >= 3 }, 5*time.Second, time.Millisecond)
	require.Equal(t, gateway.RetiredModels()[:1], fake.Key(issued.Key).Models)
	fake.SetFail("/key/list", false)
	<-done
	require.ElementsMatch(t, gateway.CatalogModels(), fake.Key(issued.Key).Models)
	require.Equal(t, 1, fake.Calls("/key/update"))
}

// A pass of the operator's that holds the keys at start is waited out: the start then runs its own, since the
// operator's may have ended partial.
func TestSyncModelsAtStartWaitsOutARunningPass(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	client := fake.Client(t)
	reading, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	client.HTTP = &http.Client{Transport: onPath{next: http.DefaultTransport, path: "/key/list", do: func() {
		once.Do(func() { close(reading); <-release })
	}}}
	var log lockedBuffer
	svc := syncService(client, &log)
	first := make(chan error, 1)
	go func() {
		_, err := svc.SyncModels(context.WithoutCancel(t.Context()))
		first <- err
	}()
	<-reading
	done := make(chan struct{})
	go func() {
		svc.SyncModelsAtStart(t.Context(), time.Minute, time.Millisecond)
		close(done)
	}()
	require.Eventually(t, func() bool { return strings.Contains(log.String(), "not synced yet") }, 5*time.Second, time.Millisecond)
	select {
	case <-done:
		require.Fail(t, "the start gave up while a pass was running")
	default:
	}
	close(release)
	require.NoError(t, <-first)
	<-done
	require.Equal(t, 2, fake.Calls("/key/list"), "the operator's pass, then the start's own")
}

// A pass that read the keys ends the start, whatever it left: a key the gateway keeps refusing is not tried for ever.
func TestSyncModelsAtStartStopsAfterOneCompletePass(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	client := fake.Client(t)
	issued, err := client.Issue(t.Context(), "older", usage.KeyLimits{MaxBudgetUSD: 1, RPMLimit: 1, Models: gateway.RetiredModels()[:1]})
	require.NoError(t, err)
	fake.RefuseUpdate(issued.Key)
	var log lockedBuffer
	syncService(client, &log).SyncModelsAtStart(t.Context(), time.Minute, time.Millisecond)
	require.Equal(t, 1, fake.Calls("/key/list"))
	require.Equal(t, 1, fake.Calls("/key/update"))
	require.Contains(t, log.String(), "not fully synced at start")
	require.Contains(t, log.String(), "status 500")
	require.NotContains(t, log.String(), issued.Key)
	require.NotContains(t, log.String(), usage.TokenHash(issued.Key))
	require.NotContains(t, log.String(), "older")
}

// A gateway that never answers holds the start no longer than its deadline, and the last cause is logged.
func TestSyncModelsAtStartGivesUpAtTheDeadline(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	fake.SetFail("/key/list", true)
	var log lockedBuffer
	syncService(fake.Client(t), &log).SyncModelsAtStart(t.Context(), 50*time.Millisecond, time.Millisecond)
	require.GreaterOrEqual(t, fake.Calls("/key/list"), 2)
	require.Contains(t, log.String(), "models not synced at start")
	require.Contains(t, log.String(), "/key/list: status 500")
}

// A shutdown ends the wait at once and logs no failure.
func TestSyncModelsAtStartStopsWhenCancelled(t *testing.T) {
	t.Parallel()
	fake := &testsupport.FakeGateway{MasterKey: masterKey}
	fake.SetFail("/key/list", true)
	var log lockedBuffer
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		syncService(fake.Client(t), &log).SyncModelsAtStart(ctx, time.Hour, time.Hour)
		close(done)
	}()
	require.Eventually(t, func() bool { return fake.Calls("/key/list") >= 1 }, 5*time.Second, time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the start pass outlived its context")
	}
	require.NotContains(t, log.String(), "level=WARN")
}

// lockedBuffer is a log sink two goroutines may share.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func counts(all, updated, failed, skipped int) map[string]any {
	return map[string]any{"keys": float64(all), "updated": float64(updated), "failed": float64(failed),
		"skipped": float64(skipped), "partial": false}
}
