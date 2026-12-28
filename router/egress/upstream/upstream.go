// Package upstream is the provider-neutral contract between the egress HTTP surface and a TEE upstream provider.
package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"
)

const (
	// MaxErrorBody is how many bytes of a refusal's answer an Error keeps.
	MaxErrorBody = 512
	// maxRetryAfter bounds the Retry-After an Error keeps: a number of seconds or an HTTP date.
	maxRetryAfter = 40
)

var (
	// ErrUnknownModel is returned for a model id the provider does not serve.
	ErrUnknownModel = errors.New("upstream: model not in catalog")
	// ErrNotConfidential is returned for a model the provider does not serve from a TEE.
	ErrNotConfidential = errors.New("upstream: model is not served from a TEE")
	// ErrNoAttestedInstance is returned when no instance currently passes verification.
	ErrNoAttestedInstance = errors.New("upstream: no attested instance available")
)

// reasoned is a failure with the word the operator's stats count it under.
type reasoned struct {
	error

	reason string
}

func (r *reasoned) Unwrap() error { return r.error }

// WithReason names why err happened in one fixed word for the operator's stats: never content, a key or a nonce.
func WithReason(err error, reason string) error {
	if err == nil {
		return nil
	}
	return &reasoned{error: err, reason: reason}
}

// Reason is the word the outermost WithReason gave err, or nothing.
func Reason(err error) string {
	if named, ok := errors.AsType[*reasoned](err); ok {
		return named.reason
	}
	return ""
}

// TransportReason is what, with _timeout when err is a timeout: the reason of a call that got no HTTP answer.
func TransportReason(what string, err error) string {
	if timeout, ok := errors.AsType[net.Error](err); errors.Is(err, context.DeadlineExceeded) || (ok && timeout.Timeout()) {
		return what + "_timeout"
	}
	return what
}

// Reply is a decrypted upstream reply: JSON for a non-streaming request, SSE for a streaming one.
type Reply struct {
	ContentType string
	Body        io.ReadCloser
}

// Call is what one upstream call reports for its log line: routing and timing, never content, keys or nonces.
type Call struct {
	Provider, Model  string // the member that answered, set by the router
	Skipped          int    // members of the class tried before this one, set by the router
	SlowStarts       int    // those of them left for not starting in time, set by the router
	Chute, Instance  string
	AttestWait       time.Duration
	Sent             time.Time // when the request left; zero if it never did
	FirstByte        time.Time // a reply's headers; for a stream, set by whoever reads the first decrypted chunk
	CompletionTokens *int      // nil until the upstream reports it
}

// Error carries a provider API refusal through to the client with its status. Detail is logged, so it holds nothing an
// upstream wrote freely. Body and RetryAfter are what the upstream answered, kept out of the error's text and of the
// client's answer: they go to the operator's stats only, since an upstream's words may quote the prompt.
type Error struct {
	Status     int
	Detail     string
	Body       string // the start of the answer, at most MaxErrorBody bytes
	RetryAfter string // the answer's Retry-After header, if it had one
}

func (e *Error) Error() string { return fmt.Sprintf("upstream: HTTP %d: %s", e.Status, e.Detail) }

// Refused is the Error of an upstream's answer: its status, the log-safe detail, and the start of its body and its
// Retry-After header for the operator's stats.
func Refused(status int, header http.Header, body []byte, detail string) *Error {
	return &Error{Status: status, Detail: detail, Body: excerpt(body, MaxErrorBody),
		RetryAfter: excerpt([]byte(header.Get("Retry-After")), maxRetryAfter)}
}

// excerpt is the first limit bytes of raw as one line of valid UTF-8: a rune cut in half is dropped and a control
// character becomes a space.
func excerpt(raw []byte, limit int) string {
	raw = raw[:min(len(raw), limit)]
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(string(raw), "")))
}

// Member is one upstream that serves a catalog id: a provider by its policy name and the model id it knows.
type Member struct {
	Provider string
	Model    string
}

// Name is the member as replies and logs call it.
func (m Member) Name() string { return m.Provider + "/" + m.Model }

// Provider forwards an OpenAI-compatible request for model to an attested instance, filling call as it goes. Every
// error from Invoke and from reading a Reply's Body is logged, so none may carry content, keys or nonces.
type Provider interface {
	Invoke(ctx context.Context, model, path string, stream bool, body []byte, call *Call) (*Reply, error)
}

// Lister is a provider that can tell when its upstream no longer lists a model. A router leaves such a member out of
// its class, so a fallback that is gone does not cost the member before it its deadline.
type Lister interface {
	// Unlisted is true only when the upstream's list was read and does not carry model as a TEE model: a list that
	// cannot be read says nothing.
	Unlisted(ctx context.Context, model string) bool
}

// CompletionTokens reads only the count from a plain reply; one without it logs without it.
func CompletionTokens(reply []byte) *int {
	var parsed struct {
		Usage struct {
			CompletionTokens *int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(reply, &parsed) != nil {
		return nil
	}
	return parsed.Usage.CompletionTokens
}
