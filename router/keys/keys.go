// Package keys is the operator's key issuance on the identity's private listener: bearer-authenticated, every key scoped
// to the measured catalog, backed by the gateway's admin API with the in-CVM master key the client never sees.
package keys

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/sealedin/gateway/router/callstats"
	"github.com/sealedin/gateway/router/httpjson"
	"github.com/sealedin/gateway/router/usage"
)

const (
	// MaxBudgetUSD is the measured ceiling of one key's budget: a typo or a stolen operator token cannot mint an
	// unbounded key.
	MaxBudgetUSD = 10_000
	// MaxRPMLimit is the measured ceiling of one key's rate limit.
	MaxRPMLimit  = 600
	maxBodyBytes = 4 << 10 // alias, budget, rpm: anything larger is not a request of ours

	// creditsField is where a key's metadata lists the credits the operator added, so each is added once.
	creditsField = "operator_credits"
	microUSD     = 1_000_000 // budgets are kept to six decimals, as the sales service keeps them

	aliasReply  = "alias"
	budgetReply = "max_budget_usd"
	spendReply  = "spend_usd"

	// BalanceBurst and balancesPerSecond hold all readers of /v1/balance together to a rate: the route takes no key,
	// and each read is a lookup at the gateway.
	BalanceBurst      = 40
	balancesPerSecond = 20
	balanceRetryAfter = "1"
)

// aliasPattern bounds what a key alias may be; it is echoed to LiteLLM and back, nothing else.
var aliasPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// tokenPattern is a key's token hash, the SHA-256 the gateway keeps it under: a handle that is no secret.
var tokenPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

var (
	errBadAlias = errors.New("alias must match " + aliasPattern.String())
	errBadToken = errors.New("token must be the SHA-256 of the key in lowercase hex")
)

// Service issues and looks up virtual keys; an empty Operator refuses every request.
type Service struct {
	Gateway  *usage.Gateway
	Operator string   // bearer the edge-only route requires
	Models   []string // the measured catalog every key is scoped to
	Retired  []string // ids sold by an earlier release: with Models, what a key of ours may carry
	Logger   *slog.Logger
	Now      func() time.Time // the clock of the stats period; nil means time.Now
	// Upstream reads the egress's call sums for the stats; nil leaves them out.
	Upstream func(context.Context) (callstats.Snapshot, error)

	rejected atomic.Int64 // bearer failures since start, logged so a probing client is visible
	balances struct {
		once    sync.Once
		limiter *rate.Limiter
	}
	creditMu sync.Mutex // a credit reads a key's budget, then writes it
	syncMu   sync.Mutex // one pass over the keys at a time
	perf     performanceCache
}

// log is the injected logger, or the process default when a caller wired none.
func (s *Service) log() *slog.Logger {
	if s.Logger == nil {
		return slog.Default()
	}
	return s.Logger
}

// Register mounts the routes on mux; all demand the operator bearer but the public figures of /v1/performance and a
// key's balance by its token hash.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/keys", s.authed(s.issue))
	mux.HandleFunc("GET /v1/keys/{alias}", s.authed(s.lookup))
	mux.HandleFunc("GET /v1/keys/token/{token}", s.authed(s.known))
	mux.HandleFunc("POST /v1/keys/token/{token}/credits", s.authed(s.credit))
	mux.HandleFunc("POST /v1/keys/models", s.authed(s.syncModels))
	mux.HandleFunc("GET /v1/stats", s.authed(s.stats))
	mux.HandleFunc("GET /v1/performance", s.performance)
	mux.HandleFunc("GET /v1/balance", s.balance)
}

// authed answers 401 with no body unless the bearer equals the operator key; empty never matches empty.
func (s *Service) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || s.Operator == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.Operator)) != 1 {
			s.log().Warn("keys: bearer rejected", "path", r.URL.Path, "rejected_total", s.rejected.Add(1))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// issueRequest is the whole request contract: unknown fields are rejected, so a caller cannot widen the scope.
type issueRequest struct {
	Alias        string   `json:"alias"`
	MaxBudgetUSD *float64 `json:"max_budget_usd"`
	RPMLimit     *int     `json:"rpm_limit"`
}

func (s *Service) issue(w http.ResponseWriter, r *http.Request) {
	req, err := decodeIssue(r)
	if err != nil {
		httpjson.Error(w, httpjson.DecodeStatus(err), err.Error())
		return
	}
	rpm := usage.DefaultRPMLimit
	if req.RPMLimit != nil {
		rpm = *req.RPMLimit
	}
	issued, err := s.Gateway.Issue(r.Context(), req.Alias, usage.KeyLimits{
		MaxBudgetUSD: *req.MaxBudgetUSD,
		Models:       s.Models,
		RPMLimit:     rpm,
	})
	if err != nil {
		s.writeGatewayError(w, err)
		return
	}
	s.log().Info("keys: issued", "alias", issued.Alias, "max_budget_usd", issued.MaxBudgetUSD, "rpm_limit", issued.RPMLimit)
	httpjson.Write(w, http.StatusOK, map[string]any{
		"key":       issued.Key,
		aliasReply:  issued.Alias,
		budgetReply: issued.MaxBudgetUSD,
		"rpm_limit": issued.RPMLimit,
		"models":    issued.Models,
	})
}

func decodeIssue(r *http.Request) (issueRequest, error) {
	var req issueRequest
	if err := httpjson.DecodeStrict(r, maxBodyBytes, &req); err != nil {
		return req, err
	}
	switch {
	case !aliasPattern.MatchString(req.Alias):
		return req, errBadAlias
	case req.MaxBudgetUSD == nil || !(*req.MaxBudgetUSD > 0) || *req.MaxBudgetUSD > MaxBudgetUSD:
		return req, fmt.Errorf("max_budget_usd must be a number > 0 and <= %d", MaxBudgetUSD)
	case req.RPMLimit != nil && (*req.RPMLimit <= 0 || *req.RPMLimit > MaxRPMLimit):
		return req, fmt.Errorf("rpm_limit must be an integer > 0 and <= %d", MaxRPMLimit)
	}
	return req, nil
}

func (s *Service) lookup(w http.ResponseWriter, r *http.Request) {
	alias := r.PathValue("alias")
	if !aliasPattern.MatchString(alias) {
		httpjson.Error(w, http.StatusBadRequest, errBadAlias.Error())
		return
	}
	info, err := s.Gateway.LookupAlias(r.Context(), alias)
	if errors.Is(err, usage.ErrKeyUnknown) {
		httpjson.Error(w, http.StatusNotFound, "unknown alias")
		return
	}
	if err != nil {
		s.writeGatewayError(w, err)
		return
	}
	httpjson.Write(w, http.StatusOK, map[string]any{
		aliasReply:  info.Alias,
		spendReply:  info.SpendUSD,
		budgetReply: info.MaxBudgetUSD,
	})
}

// balance tells anyone what the key a token hash names has left: the hash is a handle its holder passes on, as a
// page's address, and no secret. It names no alias, which for a key bought on-chain names the payment.
func (s *Service) balance(w http.ResponseWriter, r *http.Request) {
	s.balances.once.Do(func() { s.balances.limiter = rate.NewLimiter(balancesPerSecond, BalanceBurst) })
	if !s.balances.limiter.Allow() {
		w.Header().Set("Retry-After", balanceRetryAfter)
		httpjson.Error(w, http.StatusTooManyRequests, "too many balance reads, retry shortly")
		return
	}
	info, ok := s.usableToken(w, r, r.URL.Query().Get("token"))
	if !ok {
		return
	}
	left := math.Max(0, math.Round((info.MaxBudgetUSD-info.SpendUSD)*microUSD)/microUSD)
	httpjson.Write(w, http.StatusOK, map[string]any{budgetReply: info.MaxBudgetUSD, spendReply: info.SpendUSD, "remaining_usd": left})
}

// usable reads the key the token hash of the path names.
func (s *Service) usable(w http.ResponseWriter, r *http.Request) (usage.KeyInfo, bool) {
	return s.usableToken(w, r, r.PathValue("token"))
}

// usableToken reads the key a token hash names. A blocked key answers as an unknown one: it can spend nothing, and the
// markers the sales service leaves are blocked keys.
func (s *Service) usableToken(w http.ResponseWriter, r *http.Request, token string) (usage.KeyInfo, bool) {
	if !tokenPattern.MatchString(token) {
		httpjson.Error(w, http.StatusBadRequest, errBadToken.Error())
		return usage.KeyInfo{}, false
	}
	info, err := s.Gateway.LookupKey(r.Context(), token)
	switch {
	case errors.Is(err, usage.ErrKeyUnknown), err == nil && info.Blocked:
		httpjson.Error(w, http.StatusNotFound, "unknown key")
		return usage.KeyInfo{}, false
	case err != nil:
		s.writeGatewayError(w, err)
		return usage.KeyInfo{}, false
	}
	return info, true
}

// known tells the operator that a token hash names a key that can be credited, and nothing of its budget or spend.
func (s *Service) known(w http.ResponseWriter, r *http.Request) {
	if info, ok := s.usable(w, r); ok {
		httpjson.Write(w, http.StatusOK, map[string]any{aliasReply: info.Alias})
	}
}

// creditRequest names one credit: the same name is added once, however often it is sent.
type creditRequest struct {
	Credit    string   `json:"credit"`
	AmountUSD *float64 `json:"amount_usd"`
}

// credit adds to the budget of the key a token hash names, as a payment taken outside the enclave tops a key up. The
// budget and the record of the credit change in one update, so a repeated request adds nothing.
func (s *Service) credit(w http.ResponseWriter, r *http.Request) {
	var req creditRequest
	if err := httpjson.DecodeStrict(r, maxBodyBytes, &req); err != nil {
		httpjson.Error(w, httpjson.DecodeStatus(err), err.Error())
		return
	}
	switch {
	case !aliasPattern.MatchString(req.Credit):
		httpjson.Error(w, http.StatusBadRequest, "credit must match "+aliasPattern.String())
		return
	case req.AmountUSD == nil || !(*req.AmountUSD > 0) || *req.AmountUSD > MaxBudgetUSD:
		httpjson.Error(w, http.StatusBadRequest, fmt.Sprintf("amount_usd must be a number > 0 and <= %d", MaxBudgetUSD))
		return
	}
	s.creditMu.Lock()
	defer s.creditMu.Unlock()
	info, ok := s.usable(w, r)
	if !ok {
		return
	}
	applied, isList := info.Metadata[creditsField].([]any)
	if info.Metadata[creditsField] != nil && !isList {
		s.writeGatewayError(w, errors.New("keys: the key's record of credits is not a list"))
		return
	}
	added := !slices.Contains(applied, any(req.Credit))
	if added {
		budget := math.Round((info.MaxBudgetUSD+*req.AmountUSD)*microUSD) / microUSD
		if budget > MaxBudgetUSD {
			httpjson.Error(w, http.StatusBadRequest, fmt.Sprintf("the key's budget would pass %d USD", MaxBudgetUSD))
			return
		}
		metadata := make(map[string]any, len(info.Metadata)+1)
		maps.Copy(metadata, info.Metadata)
		metadata[creditsField] = append(slices.Clone(applied), req.Credit)
		if err := s.Gateway.SetBudget(r.Context(), info.Token, budget, metadata); err != nil {
			s.writeGatewayError(w, err)
			return
		}
		info.MaxBudgetUSD = budget
		s.log().Info("keys: credited", "alias", info.Alias, "credit", req.Credit, "amount_usd", *req.AmountUSD)
	}
	httpjson.Write(w, http.StatusOK, map[string]any{aliasReply: info.Alias, budgetReply: info.MaxBudgetUSD, "added": added})
}

// writeGatewayError logs the detail and answers a generic 502: the admin API's errors are the operator's, not a client's.
func (s *Service) writeGatewayError(w http.ResponseWriter, err error) {
	s.log().Error("keys: gateway call failed", "err", err)
	httpjson.Error(w, http.StatusBadGateway, "gateway unavailable")
}
