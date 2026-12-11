package nearai

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	sdk "github.com/nearai/inference-sdk/go"

	"github.com/sealedin/gateway/internal/egress/upstream"
)

const (
	chatPath = "/v1/chat/completions"
	maxReply = 32 << 20
)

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

// Invoke encrypts body to the model's verified key and returns the decrypted reply.
func (p *Provider) Invoke(ctx context.Context, model, _ string, stream bool, body []byte,
	call *upstream.Call) (*upstream.Reply, error) {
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
		return nil, fmt.Errorf("nearai: send: %w", err)
	}
	if !stream {
		call.FirstByte = time.Now()
	}
	if resp.StatusCode != http.StatusOK {
		defer func() { _ = resp.Body.Close() }()
		// Withheld from the error, which is logged: only the size of what the gateway answered.
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxReply))
		return nil, &upstream.Error{Status: resp.StatusCode, Detail: fmt.Sprintf("withheld, %d bytes", n)}
	}
	if stream {
		return &upstream.Reply{ContentType: "text/event-stream", Body: prepared.DecryptSSE(resp.Body)}, nil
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
		return nil, fmt.Errorf("nearai: decrypt: %w", err)
	}
	call.CompletionTokens = upstream.CompletionTokens(plain)
	return &upstream.Reply{ContentType: "application/json", Body: io.NopCloser(bytes.NewReader(plain))}, nil
}
