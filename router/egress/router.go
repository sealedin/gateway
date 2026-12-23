package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/sealedin/gateway/router/egress/upstream"
)

// FirstTokenDeadline is how long a member of a class has to start a streamed reply before the next one is tried. The
// last member has no deadline: a slow answer beats none.
const FirstTokenDeadline = 5 * time.Second

const (
	firstChunk = 32 << 10
	// listCheck bounds the look at the upstreams' lists before a class is served.
	listCheck = 2 * time.Second
)

var (
	errNoRoute      = errors.New("egress: no route for model")
	errSlowStart    = errors.New("egress: no first token within the deadline")
	errEmptyStream  = errors.New("egress: stream ended before its first byte")
	errNoSuchMember = errors.New("egress: route names a provider that is not wired")
)

// Router sends a catalog id to its members in order: the first that answers serves the request. A member is left for
// the next on any failure that is not the request's own fault, and on a stream that does not start in time. A member
// its upstream no longer lists is not tried at all.
type Router struct {
	providers map[string]upstream.Provider
	routes    map[string][]upstream.Member
	deadline  time.Duration
	log       *slog.Logger
}

// NewRouter checks that every route has a member and every member a provider, so a broken table stops the start.
func NewRouter(providers map[string]upstream.Provider, routes map[string][]upstream.Member, deadline time.Duration,
	log *slog.Logger) (*Router, error) {
	for id, members := range routes {
		if len(members) == 0 {
			return nil, fmt.Errorf("%w: %s", errNoRoute, id)
		}
		for _, m := range members {
			if _, ok := providers[m.Provider]; !ok {
				return nil, fmt.Errorf("%w: %s for %s", errNoSuchMember, m.Provider, id)
			}
		}
	}
	return &Router{providers: providers, routes: routes, deadline: deadline, log: log}, nil
}

// Invoke implements upstream.Provider over the members of model.
func (r *Router) Invoke(ctx context.Context, model, path string, stream bool, body []byte,
	call *upstream.Call) (*upstream.Reply, error) {
	members, ok := r.routes[model]
	if !ok {
		return nil, fmt.Errorf("%w: %s", upstream.ErrUnknownModel, model)
	}
	class := len(members) > 1
	members = r.listed(ctx, model, members)
	var err error
	slowStarts := 0
	for i, member := range members {
		last := i == len(members)-1
		var reply *upstream.Reply
		attempt := upstream.Call{Provider: member.Provider, Model: member.Model, Skipped: i, SlowStarts: slowStarts}
		reply, err = r.try(ctx, member, path, stream, body, &attempt, !last)
		*call = attempt
		if err == nil {
			if !class {
				return reply, nil
			}
			if reply.Body, err = renamed(reply.Body, stream, member.Name()); err != nil {
				return nil, err
			}
			return reply, nil
		}
		if last || ctx.Err() != nil || !failsOver(err) {
			return nil, err
		}
		if errors.Is(err, errSlowStart) {
			slowStarts++
		}
		r.log.Warn("egress: member failed, trying the next", "model", model, "member", member.Name(),
			"reason", refusalStatus(err), "err", err)
	}
	return nil, err
}

// listed is the members of a class their upstreams still list, in order. With none left the last member stands for
// the class, so the refusal the client gets is the upstream's own.
func (r *Router) listed(ctx context.Context, model string, members []upstream.Member) []upstream.Member {
	if len(members) == 1 {
		return members
	}
	checkCtx, cancel := context.WithTimeout(ctx, listCheck)
	defer cancel()
	live := make([]upstream.Member, 0, len(members))
	for _, member := range members {
		if lister, ok := r.providers[member.Provider].(upstream.Lister); ok && lister.Unlisted(checkCtx, member.Model) {
			r.log.Warn("egress: member not listed by its upstream, left out", "model", model, "member", member.Name())
			continue
		}
		live = append(live, member)
	}
	if len(live) == 0 {
		return members[len(members)-1:]
	}
	return live
}

// try runs one member. With a deadline, the reply's first bytes must arrive in time; they are handed back in front of
// the rest, and the attempt's context lives until the reply is closed. The member runs aside, so the deadline holds
// even while it waits on something that does not watch the context, such as a round of attestation.
func (r *Router) try(ctx context.Context, member upstream.Member, path string, stream bool, body []byte,
	call *upstream.Call, deadline bool) (*upstream.Reply, error) {
	body, err := withModel(body, member.Model)
	if err != nil {
		return nil, err
	}
	provider := r.providers[member.Provider]
	if !stream || !deadline {
		return provider.Invoke(ctx, member.Model, path, stream, body, call)
	}
	attemptCtx, cancel := context.WithCancel(ctx)
	attempt := *call // the member's own copy: an abandoned attempt may still write to it
	done := make(chan started, 1)
	go func() {
		reply, startErr := start(attemptCtx, cancel, provider, member.Model, path, body, &attempt)
		done <- started{reply: reply, err: startErr}
	}()
	timer := time.NewTimer(r.deadline)
	defer timer.Stop()
	select {
	case res := <-done:
		*call = attempt
		if res.err != nil {
			cancel()
			return nil, res.err
		}
		return res.reply, nil
	case <-timer.C:
		err = errSlowStart
	case <-ctx.Done():
		err = ctx.Err()
	}
	cancel()
	go func() { // whatever the abandoned attempt brings back is closed unread
		if res := <-done; res.err == nil {
			_ = res.reply.Body.Close()
		}
	}()
	return nil, err
}

type started struct {
	reply *upstream.Reply
	err   error
}

// start invokes a member and waits for the first bytes of its stream.
func start(ctx context.Context, cancel context.CancelFunc, provider upstream.Provider, model, path string, body []byte,
	call *upstream.Call) (*upstream.Reply, error) {
	reply, err := provider.Invoke(ctx, model, path, true, body, call)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, firstChunk)
	n, err := reply.Body.Read(buf)
	if n == 0 {
		_ = reply.Body.Close()
		if err == nil || errors.Is(err, io.EOF) {
			err = errEmptyStream
		}
		return nil, err
	}
	reply.Body = &startedBody{Reader: io.MultiReader(bytes.NewReader(buf[:n]), reply.Body), body: reply.Body, cancel: cancel}
	return reply, nil
}

// startedBody is a reply whose first bytes were already read; closing it ends the attempt.
type startedBody struct {
	io.Reader

	body   io.Closer
	cancel context.CancelFunc
}

func (b *startedBody) Close() error {
	b.cancel()
	return b.body.Close()
}

// failsOver tells a failure of the member from a fault of the request, which the next member would only repeat.
func failsOver(err error) bool {
	if refusal, ok := errors.AsType[*upstream.Error](err); ok {
		switch refusal.Status {
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
			return false
		}
	}
	return true
}

// withModel names the member's own model id in the request.
func withModel(body []byte, model string) ([]byte, error) {
	var fields requestFields
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, fmt.Errorf("egress: request: %w", err)
	}
	name, err := json.Marshal(model)
	if err != nil {
		return nil, fmt.Errorf("egress: model name: %w", err)
	}
	fields["model"] = name
	return json.Marshal(fields)
}
