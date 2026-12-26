package nearai

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	sdk "github.com/nearai/inference-sdk/go"

	"github.com/sealedin/gateway/router/egress/upstream"
)

const (
	chatPath = "/v1/chat/completions"
	maxReply = 32 << 20
	// maxRecord bounds one event of a stream: the relay is not trusted, and the SDK holds a whole event in memory.
	maxRecord = 4 << 20
)

var errRecord = errors.New("nearai: a stream event exceeds the limit")

// boundedEvents fails a stream whose event does not end within maxRecord bytes. An event ends at an empty line.
type boundedEvents struct {
	body    io.ReadCloser
	pending int // bytes since the last empty line
	line    int // bytes of the current line, carriage returns aside
}

func (b *boundedEvents) Read(p []byte) (int, error) {
	if b.pending > maxRecord {
		return 0, errRecord
	}
	n, err := b.body.Read(p)
	for _, c := range p[:n] {
		if b.pending > maxRecord {
			break
		}
		b.pending++
		switch c {
		case '\n':
			if b.line == 0 {
				b.pending = 0
			}
			b.line = 0
		case '\r':
		default:
			b.line++
		}
	}
	if b.pending > maxRecord {
		return n, errRecord
	}
	return n, err
}

func (b *boundedEvents) Close() error { return b.body.Close() }

// suspecting reports a stream that broke for a reason other than the client leaving.
type suspecting struct {
	io.ReadCloser

	failed func()
}

func (s *suspecting) Read(p []byte) (int, error) {
	n, err := s.ReadCloser.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
		s.failed()
	}
	return n, err
}

var errPath = errors.New("nearai: only chat completions are served")

// Provider routes OpenAI-compatible requests to NEAR AI model enclaves, encrypted to the attested model key.
type Provider struct {
	api      string
	apiKey   string
	client   *http.Client
	attester *Attester
}

// NewProvider sends through client to the gateway at api with the account's key.
func NewProvider(api, apiKey string, client *http.Client, attester *Attester) *Provider {
	return &Provider{api: api, apiKey: apiKey, client: client, attester: attester}
}

// refused is the error of a request the NEAR AI gateway did not answer with a reply.
func (p *Provider) refused(model string, resp *http.Response) error {
	defer func() { _ = resp.Body.Close() }()
	p.attester.Suspect(model)
	// Withheld from the error, which is logged: only the size of what the gateway answered.
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxReply))
	return &upstream.Error{Status: resp.StatusCode, Detail: fmt.Sprintf("withheld, %d bytes", n)}
}

// Invoke encrypts body to the model's verified key and returns the decrypted reply.
func (p *Provider) Invoke(ctx context.Context, model, path string, stream bool, body []byte,
	call *upstream.Call) (*upstream.Reply, error) {
	if path != chatPath {
		return nil, fmt.Errorf("%w: %s", errPath, path)
	}
	attestStart := time.Now()
	key, err := p.attester.Key(ctx, model)
	call.AttestWait = time.Since(attestStart)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.api+chatPath, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("nearai: request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.apiKey)
	prepared, err := sdk.PrepareE2EEV4Request(req, key, chatPath)
	if err != nil {
		return nil, fmt.Errorf("nearai: encrypt: %w", err)
	}
	call.Sent = time.Now()
	resp, err := p.client.Do(prepared.Request)
	if err != nil {
		return nil, upstream.WithReason(fmt.Errorf("nearai: send: %w", err), upstream.TransportReason("send", err))
	}
	if !stream {
		call.FirstByte = time.Now()
	}
	if resp.StatusCode != http.StatusOK {
		return nil, p.refused(model, resp)
	}
	if stream {
		events := prepared.DecryptSSE(&boundedEvents{body: resp.Body})
		return &upstream.Reply{ContentType: "text/event-stream",
			Body: &suspecting{ReadCloser: events, failed: func() { p.attester.Suspect(model) }}}, nil
	}
	defer func() { _ = resp.Body.Close() }()
	wire, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return nil, fmt.Errorf("nearai: read reply: %w", err)
	}
	if len(wire) > maxReply {
		return nil, fmt.Errorf("nearai: reply exceeds %d bytes", maxReply)
	}
	plain, err := prepared.DecryptJSON(wire)
	if err != nil {
		p.attester.Suspect(model)
		return nil, fmt.Errorf("nearai: decrypt: %w", err)
	}
	call.CompletionTokens = upstream.CompletionTokens(plain)
	return &upstream.Reply{ContentType: "application/json", Body: io.NopCloser(bytes.NewReader(plain))}, nil
}
