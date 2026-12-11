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

	"github.com/sealedin/gateway/internal/egress/upstream"
)

// FirstTokenDeadline is how long a member of a class has to start a streamed reply before the next one is tried. The
// last member has no deadline: a slow answer beats none.
const FirstTokenDeadline = 5 * time.Second

const firstChunk = 32 << 10

var (
	errNoRoute      = errors.New("egress: no route for model")
	errSlowStart    = errors.New("egress: no first token within the deadline")
	errEmptyStream  = errors.New("egress: stream ended before its first byte")
	errNoSuchMember = errors.New("egress: route names a provider that is not wired")
)

// Router sends a catalog id to its members in order: the first that answers serves the request. A member is left for
// the next on any failure that is not the request's own fault, and on a stream that does not start in time.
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
	var err error
	for i, member := range members {
		last := i == len(members)-1
		var reply *upstream.Reply
		attempt := upstream.Call{Provider: member.Provider, Model: member.Model}
		reply, err = r.try(ctx, member, path, stream, body, &attempt, !last)
		*call = attempt
		if err == nil {
			if len(members) > 1 {
				reply.Body = renamed(reply.Body, stream, member.Name())
			}
			return reply, nil
		}
		if last || ctx.Err() != nil || !failsOver(err) {
			return nil, err
		}
		r.log.Warn("egress: member failed, trying the next", "model", model, "member", member.Name(),
			"reason", refusalStatus(err), "err", err)
	}
	return nil, err
}

// try runs one member. With a deadline, the reply's first bytes must arrive in time; they are handed back in front of
// the rest, and the attempt's context lives until the reply is closed.
func (r *Router) try(ctx context.Context, member upstream.Member, path string, stream bool, body []byte,
	call *upstream.Call, deadline bool) (*upstream.Reply, error) {
	body, err := withModel(body, member.Model)
	if err != nil {
		return nil, err
	}
	if !stream || !deadline {
		return r.providers[member.Provider].Invoke(ctx, member.Model, path, stream, body, call)
	}
	attemptCtx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(r.deadline, cancel)
	reply, err := r.providers[member.Provider].Invoke(attemptCtx, member.Model, path, stream, body, call)
	if err == nil {
		buf := make([]byte, firstChunk)
		var n int
		n, err = reply.Body.Read(buf)
		if n > 0 {
			err = nil
			reply.Body = &startedBody{Reader: io.MultiReader(bytes.NewReader(buf[:n]), reply.Body), body: reply.Body, cancel: cancel}
		} else {
			_ = reply.Body.Close()
			if err == nil || errors.Is(err, io.EOF) {
				err = errEmptyStream
			}
		}
	}
	if !timer.Stop() && ctx.Err() == nil { // the deadline fired: whatever came back, this member was too slow
		if err == nil {
			_ = reply.Body.Close()
		}
		return nil, errSlowStart
	}
	if err != nil {
		cancel()
		return nil, err
	}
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
		return refusal.Status != http.StatusBadRequest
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
