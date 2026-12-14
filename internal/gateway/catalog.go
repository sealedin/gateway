package gateway

import (
	"slices"
	"strings"
	"time"

	"github.com/sealedin/gateway/internal/limits"
)

// ProviderChutes and Tier name the first upstream and what every catalog model is: a GPU TEE instance behind the attested
// egress, at Chutes, at NEAR AI or, for a class, at either.
const (
	ProviderChutes = "chutes"
	Tier           = "gpu-tee"
)

// CatalogModel is one priced model of the signed catalog.
type CatalogModel struct {
	ID               string `json:"id"`   // the gateway model id a client requests
	Name             string `json:"name"` // what a page calls the model
	Uncensored       bool   `json:"uncensored"`
	MaxInputTokens   int    `json:"max_input_tokens"`
	MaxOutputTokens  int    `json:"max_output_tokens"` // the egress clamps a request to it
	InputUSDPerMTok  string `json:"input_usd_per_mtok"`
	OutputUSDPerMTok string `json:"output_usd_per_mtok"`
	Provider         string `json:"provider"`
	Tier             string `json:"tier"`
	UpstreamID       string `json:"upstream_id"`
	// Members is set for a class only: the upstream models behind it, in the order they are tried.
	Members []CatalogMember `json:"members,omitempty"`
}

// CatalogMember is one upstream model of a class.
type CatalogMember struct {
	Provider   string `json:"provider"`
	UpstreamID string `json:"upstream_id"`
}

// PriceList is the public list an upstream's prices and limits were read from, and the day they were read.
type PriceList struct {
	Provider string `json:"provider"`
	URL      string `json:"url"`
	AsOf     string `json:"as_of"`
}

// Limits is what the gateway enforces on every client, each value read from the constant that enforces it.
type Limits struct {
	MinPurchaseUSD          int `json:"min_purchase_usd"` // a purchase has no maximum
	RequestsPerMinute       int `json:"requests_per_minute"`
	ParallelRequests        int `json:"parallel_requests"`
	RequestBodyBytes        int `json:"request_body_bytes"`
	CallTimeoutSeconds      int `json:"call_timeout_seconds"`
	KeyRecoverWindowSeconds int `json:"key_recover_window_seconds"`
	UpstreamReattestSeconds int `json:"upstream_reattest_seconds"`
}

// MeasuredLimits is the limits of every deployment.
func MeasuredLimits() Limits {
	seconds := func(d time.Duration) int { return int(d / time.Second) }
	return Limits{MinPurchaseUSD: limits.MinPurchaseUSD, RequestsPerMinute: limits.DefaultRPM,
		ParallelRequests: limits.ParallelRequests, RequestBodyBytes: limits.RequestBodyBytes,
		CallTimeoutSeconds: seconds(limits.UpstreamCall), KeyRecoverWindowSeconds: seconds(limits.RecoverWindow),
		UpstreamReattestSeconds: seconds(limits.UpstreamReattest)}
}

// PriceLists is the list of each upstream, in the order the upstreams joined.
func PriceLists() []PriceList {
	return []PriceList{
		{Provider: ProviderChutes, URL: ListSource, AsOf: ListAsOf},
		{Provider: ProviderNearAI, URL: NearAIListSource, AsOf: NearAIListAsOf},
	}
}

// Catalog is the measured price sheet with its provenance, the content the identity signs. ListAsOf and ListSource
// name the first upstream's list alone and stay for clients written before ListSources.
type Catalog struct {
	Limits        Limits         `json:"limits"`
	ListAsOf      string         `json:"list_as_of"`
	ListSource    string         `json:"list_source"`
	ListSources   []PriceList    `json:"list_sources"`
	MarkupPercent uint           `json:"markup_percent"`
	Models        []CatalogModel `json:"models"`
	PayTo         string         `json:"pay_to"`   // the treasury a purchase pays
	Networks      []string       `json:"networks"` // CAIP-2 ids a purchase can settle on
	Asset         string         `json:"asset"`    // the mint a purchase pays in
}

// MeasuredCatalog is the price sheet with the measured payment terms.
func MeasuredCatalog() Catalog { return CatalogFor(MeasuredTerms()) }

// CatalogFor is every model of CanonicalModelPrices() under its served id, sorted by id; only the terms vary, and only
// on the unattested branch.
func CatalogFor(terms Terms) Catalog {
	prices := CanonicalModelPrices()
	models := make([]CatalogModel, 0, len(prices))
	for upstream, o := range sold() {
		in, out := prices[upstream].USDPerMTok()
		d := detailOf(upstream)
		model := CatalogModel{ID: ServedModel(upstream), Name: d.name, Uncensored: d.uncensored,
			MaxInputTokens: d.maxInput, MaxOutputTokens: o.maxOutput, InputUSDPerMTok: in, OutputUSDPerMTok: out,
			Provider: o.members[0].Provider, Tier: Tier, UpstreamID: upstream}
		if len(o.members) > 1 {
			model.Provider = ProviderClass
			for _, m := range o.members {
				model.Members = append(model.Members, CatalogMember{Provider: m.Provider, UpstreamID: m.Model})
			}
		}
		models = append(models, model)
	}
	slices.SortFunc(models, func(a, b CatalogModel) int { return strings.Compare(a.ID, b.ID) })
	return Catalog{Limits: MeasuredLimits(), ListAsOf: ListAsOf, ListSource: ListSource, ListSources: PriceLists(),
		MarkupPercent: MarkupPercent, Models: models,
		PayTo: terms.Treasury, Networks: []string{terms.Network}, Asset: terms.Asset}
}
