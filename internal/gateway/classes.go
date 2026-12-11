package gateway

// Member is one upstream model behind a served id. The egress has its own type for it: this package is linked into
// services that must not depend on the egress.
type Member struct {
	Provider, Model string
}

// ProviderNearAI and ProviderClass name the second upstream and a catalog entry served by more than one upstream.
const (
	ProviderNearAI = "nearai"
	ProviderClass  = "class"
)

// Class is close models from different upstreams sold under one id: the members differ in weights, the reply names
// the one that answered, and each member that is in the catalog stays there under its own id.
type Class struct {
	ID      string
	Members []Member // in the order they are tried: the cheaper list price first
}

// Classes is the measured classes. Founder decision of 2026-12-11: the cheaper member answers first, the other takes
// over on failure, and the class is priced at the highest list price among its members.
func Classes() []Class {
	return []Class{
		{ID: "qwen3.8-27b-uncensored", Members: []Member{
			{Provider: Provider, Model: chutesQwenUncensored},
			{Provider: ProviderNearAI, Model: nearAIQwenAbliterated},
		}},
		{ID: "deepseek-v4.1-flash-uncensored", Members: []Member{
			{Provider: Provider, Model: chutesDeepSeekUncensored},
			{Provider: ProviderNearAI, Model: nearAIDeepSeekAbliterated},
		}},
	}
}

// The members of the classes: Chutes, then NEAR AI.
const (
	chutesQwenUncensored      = "orcarouter/Qwen3.8-27B-Uncensored-TEE"
	chutesDeepSeekUncensored  = "dealignai/DeepSeek-V4.1-Flash-1017-UNCENSORED-TEE"
	nearAIQwenAbliterated     = "Qwen/Qwen3.8-27B-abliterated"
	nearAIDeepSeekAbliterated = "deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated"
)

// NearAIListSource and NearAIListAsOf date the NEAR AI list of gateway/nearai-prices.yaml.
const (
	NearAIListSource = "https://cloud-api.near.ai/v1/model/list"
	NearAIListAsOf   = "2026-12-10"
)

// nearAIList is the NEAR AI list in micro-USD per million tokens with each model's output limit, zero where the list
// names none: the models of gateway/nearai-prices.yaml.
//
//nolint:mnd // price sheet: the literals are the data
func nearAIList() map[string]listed {
	return map[string]listed{
		nearAIQwenAbliterated: {
			Price: Price{InputMicroUSDPerMTok: 40_000, OutputMicroUSDPerMTok: 1_350_000}, maxOutput: 65_536},
		nearAIDeepSeekAbliterated: {
			Price: Price{InputMicroUSDPerMTok: 300_000, OutputMicroUSDPerMTok: 1_200_000}},
	}
}

type listed struct {
	Price

	maxOutput int
}

// memberListed is a member's list entry on its own upstream's list.
func memberListed(m Member) listed {
	if m.Provider == ProviderNearAI {
		return nearAIList()[m.Model]
	}
	return listed{Price: listPrices()[m.Model], maxOutput: chutesMaxOutput()[m.Model]}
}

// listPrice is the highest list price among the members, input and output each.
func (c Class) listPrice() Price {
	var price Price
	for _, m := range c.Members {
		l := memberListed(m)
		price.InputMicroUSDPerMTok = max(price.InputMicroUSDPerMTok, l.InputMicroUSDPerMTok)
		price.OutputMicroUSDPerMTok = max(price.OutputMicroUSDPerMTok, l.OutputMicroUSDPerMTok)
	}
	return price
}

// maxOutput is the lowest output limit among the members that publish one, so no member is asked for more than it gives.
func (c Class) maxOutput() int {
	limit := 0
	for _, m := range c.Members {
		if l := memberListed(m).maxOutput; l > 0 && (limit == 0 || l < limit) {
			limit = l
		}
	}
	return limit
}

func classByID(id string) (Class, bool) {
	for _, c := range Classes() {
		if c.ID == id {
			return c, true
		}
	}
	return Class{}, false
}
