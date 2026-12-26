// Package limits holds the numbers two services must agree on, most of them also limits the signed catalog publishes;
// stdlib only, so the drain can link it.
package limits

import "time"

const (
	// UpstreamCall is how long the egress holds one upstream call, streaming included.
	UpstreamCall = 10 * time.Minute
	// ParallelRequests is how many requests one key may have running. A judgment, not a measurement: room for an agent's
	// subagents, and a bound on what one key has running upstream.
	ParallelRequests = 10
	// MinPurchaseUSD is the least one purchase may pay; there is no most.
	MinPurchaseUSD = 5
	// DefaultRPM is the requests a minute of a key whose issuer names none: every key bought over x402 or Solana Pay.
	DefaultRPM = 60
	// RequestBodyBytes caps a request body, at the edge (edge/Caddyfile) and again at the drain.
	RequestBodyBytes = 32 << 20
	// RecoverWindow is how far the timestamp of a key recovery proof may be from now.
	RecoverWindow = 2 * time.Minute
	// OperatorReply bounds the work behind one operator route that walks the gateway's keys or spend: under the write
	// timeout of the identity's listener (a test holds it there), so a long read or pass answers, never a torn reply.
	OperatorReply = 7 * time.Second
	// UpstreamReattest is how often the egress attests a NEAR AI model again; the egress itself reads it from that
	// measured policy, which a test holds to this value. A Chutes instance is attested once per E2EE key.
	UpstreamReattest = 15 * time.Minute
)
