package egress_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/router/egress"
	"github.com/sealedin/gateway/router/egress/upstream"
)

// member is a scripted provider: it fails, answers at once, or holds its stream until released or cancelled.
type member struct {
	err     error
	reply   string
	hold    chan struct{} // a stream waits on it before its first byte
	stall   chan struct{} // Invoke itself waits on it and does not watch the context
	calls   int
	seen    string
	gotBody string
}

func (m *member) Invoke(ctx context.Context, model, _ string, _ bool, body []byte, call *upstream.Call) (*upstream.Reply, error) {
	m.calls++
	m.seen, m.gotBody = model, string(body)
	call.Instance = "i-" + model
	if m.stall != nil {
		<-m.stall
	}
	if m.err != nil {
		return nil, m.err
	}
	pr, pw := io.Pipe()
	go func() {
		if m.hold != nil {
			select {
			case <-m.hold:
			case <-ctx.Done():
				_ = pw.CloseWithError(ctx.Err())
				return
			}
		}
		_, _ = io.WriteString(pw, m.reply)
		_ = pw.Close()
	}()
	return &upstream.Reply{ContentType: "text/event-stream", Body: pr}, nil
}

const (
	classID   = "class"
	cheapSSE  = "data: {\"model\":\"cheap-id\",\"choices\":[]}\n\ndata: [DONE]\n\n"
	backupSSE = "data: {\"model\":\"backup-id\",\"choices\":[]}\n\ndata: [DONE]\n\n"
)

func classRouter(t *testing.T, cheap, backup upstream.Provider, deadline time.Duration) *egress.Router {
	t.Helper()
	r, err := egress.NewRouter(map[string]upstream.Provider{"a": cheap, "b": backup},
		map[string][]upstream.Member{
			classID:        {{Provider: "a", Model: "cheap-id"}, {Provider: "b", Model: "backup-id"}},
			"single":       {{Provider: "a", Model: "cheap-id"}},
			"other-single": {{Provider: "b", Model: "backup-id"}},
		}, deadline, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	return r
}

func invoke(t *testing.T, r *egress.Router, model string, stream bool) (string, upstream.Call, error) {
	t.Helper()
	var call upstream.Call
	reply, err := r.Invoke(t.Context(), model, "/v1/chat/completions", stream, []byte(`{"model":"`+model+`","stream":true}`), &call)
	if err != nil {
		return "", call, err
	}
	defer func() { require.NoError(t, reply.Body.Close()) }()
	out, err := io.ReadAll(reply.Body)
	return string(out), call, err
}

func TestRouterServesFromTheFirstMember(t *testing.T) {
	cheap, backup := &member{reply: cheapSSE}, &member{reply: backupSSE}
	out, call, err := invoke(t, classRouter(t, cheap, backup, time.Minute), classID, true)
	require.NoError(t, err)
	require.Contains(t, out, `"model":"a/cheap-id"`)
	require.True(t, strings.HasSuffix(out, "data: [DONE]\n\n"))
	require.Equal(t, "cheap-id", cheap.seen)
	require.Contains(t, cheap.gotBody, `"model":"cheap-id"`)
	require.Zero(t, backup.calls)
	require.Equal(t, upstream.Call{Provider: "a", Model: "cheap-id", Instance: "i-cheap-id"}, call)
}

func TestRouterFailsOver(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"no attested instance", upstream.ErrNoAttestedInstance},
		{"model gone upstream", upstream.ErrUnknownModel},
		{"capacity", &upstream.Error{Status: http.StatusServiceUnavailable}},
		{"rate limit", &upstream.Error{Status: http.StatusTooManyRequests}},
		{"transport", errors.New("dial failed")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cheap, backup := &member{err: tt.err}, &member{reply: backupSSE}
			out, call, err := invoke(t, classRouter(t, cheap, backup, time.Minute), classID, true)
			require.NoError(t, err)
			require.Contains(t, out, `"model":"b/backup-id"`)
			require.Contains(t, backup.gotBody, `"model":"backup-id"`)
			require.Equal(t, "b", call.Provider)
			require.Equal(t, 1, call.Skipped)
			require.Zero(t, call.SlowStarts)
		})
	}
}

func TestRouterKeepsTheRequestsOwnFault(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity} {
		cheap, backup := &member{err: &upstream.Error{Status: status}}, &member{reply: backupSSE}
		_, _, err := invoke(t, classRouter(t, cheap, backup, time.Minute), classID, true)
		refusal, ok := errors.AsType[*upstream.Error](err)
		require.True(t, ok)
		require.Equal(t, status, refusal.Status)
		require.Zero(t, backup.calls)
	}
}

func TestRouterCutsAnEndlessStreamLine(t *testing.T) {
	cheap := &member{reply: "data: " + strings.Repeat("a", 9<<20)}
	_, _, err := invoke(t, classRouter(t, cheap, &member{}, time.Minute), classID, true)
	require.ErrorContains(t, err, "exceeds the limit")
}

func TestRouterLeavesASlowStart(t *testing.T) {
	cheap, backup := &member{reply: cheapSSE, hold: make(chan struct{})}, &member{reply: backupSSE}
	out, call, err := invoke(t, classRouter(t, cheap, backup, 20*time.Millisecond), classID, true)
	require.NoError(t, err)
	require.Contains(t, out, `"model":"b/backup-id"`)
	require.Equal(t, "backup-id", call.Model)
	require.Equal(t, 1, call.Skipped)
	require.Equal(t, 1, call.SlowStarts)
}

// A member can wait on a round of attestation that ignores the context: the deadline still holds.
func TestRouterLeavesAMemberStuckBeforeItsReply(t *testing.T) {
	stall := make(chan struct{})
	t.Cleanup(func() { close(stall) })
	cheap, backup := &member{reply: cheapSSE, stall: stall}, &member{reply: backupSSE}
	out, call, err := invoke(t, classRouter(t, cheap, backup, 20*time.Millisecond), classID, true)
	require.NoError(t, err)
	require.Contains(t, out, `"model":"b/backup-id"`)
	require.Equal(t, upstream.Call{Provider: "b", Model: "backup-id", Skipped: 1, SlowStarts: 1, Instance: "i-backup-id"}, call)
}

// unlisted is a member whose upstream no longer lists its model.
type unlisted struct{ member }

func (*unlisted) Unlisted(context.Context, string) bool { return true }

// A fallback its upstream dropped is no fallback: the member before it is waited for like a last one.
func TestRouterWaitsForAMemberWhoseFallbackIsUnlisted(t *testing.T) {
	hold := make(chan struct{})
	cheap, backup := &member{reply: cheapSSE, hold: hold}, &unlisted{member{err: upstream.ErrUnknownModel}}
	time.AfterFunc(60*time.Millisecond, func() { close(hold) })
	out, call, err := invoke(t, classRouter(t, cheap, backup, 20*time.Millisecond), classID, true)
	require.NoError(t, err)
	require.Contains(t, out, `"model":"a/cheap-id"`, "a class reply still names its member")
	require.Zero(t, backup.calls)
	require.Equal(t, upstream.Call{Provider: "a", Model: "cheap-id", Instance: "i-cheap-id"}, call)
}

func TestRouterPassesOverAnUnlistedFirstMember(t *testing.T) {
	cheap, backup := &unlisted{member{err: upstream.ErrUnknownModel}}, &member{reply: backupSSE}
	out, call, err := invoke(t, classRouter(t, cheap, backup, time.Minute), classID, true)
	require.NoError(t, err)
	require.Contains(t, out, `"model":"b/backup-id"`)
	require.Zero(t, cheap.calls)
	require.Zero(t, call.Skipped, "a member left out was not tried")
}

// With every member unlisted the last one answers for the class, so the refusal is the upstream's own.
func TestRouterAsksTheLastMemberWhenNoneIsListed(t *testing.T) {
	cheap, backup := &unlisted{member{err: upstream.ErrUnknownModel}}, &unlisted{member{err: upstream.ErrUnknownModel}}
	_, _, err := invoke(t, classRouter(t, cheap, backup, time.Minute), classID, true)
	require.ErrorIs(t, err, upstream.ErrUnknownModel)
	require.Zero(t, cheap.calls)
	require.Equal(t, 1, backup.calls)
}

func TestRouterWaitsForTheLastMember(t *testing.T) {
	hold := make(chan struct{})
	cheap, backup := &member{err: upstream.ErrNoAttestedInstance}, &member{reply: backupSSE, hold: hold}
	time.AfterFunc(60*time.Millisecond, func() { close(hold) })
	out, _, err := invoke(t, classRouter(t, cheap, backup, 20*time.Millisecond), classID, true)
	require.NoError(t, err)
	require.Contains(t, out, `"model":"b/backup-id"`)
}

func TestRouterReturnsTheLastFailure(t *testing.T) {
	cheap, backup := &member{err: upstream.ErrNoAttestedInstance}, &member{err: &upstream.Error{Status: http.StatusBadGateway}}
	_, _, err := invoke(t, classRouter(t, cheap, backup, time.Minute), classID, true)
	_, ok := errors.AsType[*upstream.Error](err)
	require.True(t, ok)
}

func TestRouterLeavesASingleMemberReplyAlone(t *testing.T) {
	cheap := &member{reply: cheapSSE}
	out, _, err := invoke(t, classRouter(t, cheap, &member{}, time.Minute), "single", true)
	require.NoError(t, err)
	require.Equal(t, cheapSSE, out)
}

// A model sold from the second upstream alone goes there and nowhere else, its reply as it came.
func TestRouterServesASingleMemberOfAnyProvider(t *testing.T) {
	cheap, backup := &member{reply: cheapSSE}, &member{reply: backupSSE}
	out, call, err := invoke(t, classRouter(t, cheap, backup, time.Minute), "other-single", true)
	require.NoError(t, err)
	require.Equal(t, backupSSE, out)
	require.Zero(t, cheap.calls)
	require.Contains(t, backup.gotBody, `"model":"backup-id"`)
	require.Equal(t, upstream.Call{Provider: "b", Model: "backup-id", Instance: "i-backup-id"}, call)
}

func TestRouterRenamesAPlainReply(t *testing.T) {
	cheap := &member{reply: `{"id":"x","model":"cheap-id","choices":[]}`}
	out, _, err := invoke(t, classRouter(t, cheap, &member{}, time.Minute), classID, false)
	require.NoError(t, err)
	require.JSONEq(t, `{"id":"x","model":"a/cheap-id","choices":[]}`, out)
}

func TestRouterRenamesALongPlainReply(t *testing.T) {
	content := strings.Repeat("a", 5<<20)
	cheap := &member{reply: `{"model":"cheap-id","content":"` + content + `"}`}
	out, _, err := invoke(t, classRouter(t, cheap, &member{}, time.Minute), classID, false)
	require.NoError(t, err)
	require.Contains(t, out, `"model":"a/cheap-id"`)
	require.Contains(t, out, content)
}

func TestRouterRefusesAnUnknownModel(t *testing.T) {
	_, _, err := invoke(t, classRouter(t, &member{}, &member{}, time.Minute), "other", true)
	require.ErrorIs(t, err, upstream.ErrUnknownModel)
}

func TestNewRouterRefusesABrokenTable(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	_, err := egress.NewRouter(map[string]upstream.Provider{}, map[string][]upstream.Member{"m": {}}, time.Second, log)
	require.Error(t, err)
	unwired := map[string][]upstream.Member{"m": {{Provider: "x", Model: "y"}}}
	_, err = egress.NewRouter(map[string]upstream.Provider{}, unwired, time.Second, log)
	require.Error(t, err)
}
