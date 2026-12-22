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

// Class is close models from different upstreams sold under one id: the members differ in weights and the reply names
// the one that answered. A member is sold only as its class, never also under its own id.
type Class struct {
	ID      string
	Members []Member // in the order they are tried: the cheaper list price first
}

// Classes is the measured classes. Founder decisions of 2026-12-11 and 2026-12-14: a model both upstreams serve in a
// TEE is sold only as a class, the cheaper member answers first, the other takes over on failure, and the class is
// priced at the highest list price among its members. Cheaper means the lower output price, which dominates a bill;
// the input price decides only between equal output prices (the order test holds the lists to it).
func Classes() []Class {
	return []Class{
		{ID: classQwen, Members: []Member{
			{Provider: ProviderChutes, Model: chutesQwen},
			{Provider: ProviderNearAI, Model: nearAIQwen},
		}},
		{ID: classQwenUncensored, Members: []Member{
			{Provider: ProviderNearAI, Model: nearAIQwenAbliterated},
			{Provider: ProviderChutes, Model: chutesQwenUncensored},
		}},
		{ID: classDeepSeekUncensored, Members: []Member{
			{Provider: ProviderNearAI, Model: nearAIDeepSeekAbliterated},
			{Provider: ProviderChutes, Model: chutesDeepSeekUncensored},
		}},
	}
}

// The class ids, their members and the NEAR AI models sold on their own.
const (
	classQwen                 = "qwen3.8-27b"
	classQwenUncensored       = "qwen3.8-27b-uncensored"
	classDeepSeekUncensored   = "deepseek-v4.1-flash-uncensored"
	chutesQwen                = "Qwen/Qwen3.8-27B-TEE"
	chutesQwenUncensored      = "orcarouter/Qwen3.8-27B-Uncensored-TEE"
	chutesDeepSeekUncensored  = "dealignai/DeepSeek-V4.1-Flash-1017-UNCENSORED-TEE"
	nearAIQwen                = "Qwen/Qwen3.8-27B"
	nearAIQwenAbliterated     = "Qwen/Qwen3.8-27B-abliterated"
	nearAIDeepSeekAbliterated = "deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated"
	nearAIDeepSeek            = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
	nearAIGLMFlash            = "z-ai/glm-5.3-flash"
)

// NearAIListSource and NearAIListAsOf date the NEAR AI list of gateway/nearai-prices.yaml.
const (
	NearAIListSource = "https://cloud-api.near.ai/v1/model/list"
	NearAIListAsOf   = "2026-12-14"
)

// Output limits of the NEAR AI models sold on their own, both set by us below what the list allows: it names none for
// DeepSeek V4.1 Flash, and for GLM 5.3 Flash it names the whole context.
const (
	maxOutputNearAIDeepSeek = 65_536
	maxOutputNearAIGLMFlash = 131_072
)

// The contexts the lists name.
const (
	context131K = 131_072
	context262K = 262_144
	context1M   = 1_048_576
)

// nearAIList is the NEAR AI list in micro-USD per million tokens with each model's context and output limit, the
// latter zero where the list names none and the model is only a member of a class: the models of
// gateway/nearai-prices.yaml.
//
//nolint:mnd // price sheet: the literals are the data
func nearAIList() map[string]listed {
	return map[string]listed{
		nearAIQwen: {
			Price: Price{InputMicroUSDPerMTok: 40_000, OutputMicroUSDPerMTok: 1_350_000}, maxOutput: 65_536, maxInput: context262K},
		nearAIQwenAbliterated: {
			Price: Price{InputMicroUSDPerMTok: 40_000, OutputMicroUSDPerMTok: 1_350_000}, maxOutput: 65_536, maxInput: context262K},
		nearAIDeepSeekAbliterated: {
			Price: Price{InputMicroUSDPerMTok: 300_000, OutputMicroUSDPerMTok: 1_200_000}, maxInput: context1M},
		nearAIDeepSeek: {
			Price:     Price{InputMicroUSDPerMTok: 300_000, OutputMicroUSDPerMTok: 1_200_000},
			maxOutput: maxOutputNearAIDeepSeek, maxInput: context1M},
		nearAIGLMFlash: {
			Price:     Price{InputMicroUSDPerMTok: 80_000, OutputMicroUSDPerMTok: 500_000},
			maxOutput: maxOutputNearAIGLMFlash, maxInput: context1M},
	}
}

// lists is the list of each upstream, by provider.
func lists() map[string]map[string]listed {
	return map[string]map[string]listed{ProviderChutes: chutesList(), ProviderNearAI: nearAIList()}
}

// sold is what each served id costs before the markup and may produce, with the members behind it: every class, and
// every listed model that is not a member of one, under its upstream id. The ids share one space whatever the upstream,
// so the same id twice, or an id without an output limit or a context, is a broken table and stops the start.
func sold() map[string]offer {
	offers := make(map[string]offer)
	member := make(map[Member]bool)
	add := func(id string, o offer) {
		if _, taken := offers[id]; taken {
			panic("gateway: catalog id sold twice: " + id)
		}
		if o.maxOutput <= 0 || o.maxInput <= 0 {
			panic("gateway: catalog id without an output limit or a context: " + id)
		}
		offers[id] = o
	}
	for _, c := range Classes() {
		add(c.ID, offer{listed: listed{c.listPrice(), c.maxOutput(), c.maxInput()}, members: c.Members})
		for _, m := range c.Members {
			member[m] = true
		}
	}
	for provider, list := range lists() {
		for model, l := range list {
			if m := (Member{Provider: provider, Model: model}); !member[m] {
				add(model, offer{listed: l, members: []Member{m}})
			}
		}
	}
	return offers
}

type offer struct {
	listed

	members []Member
}

type listed struct {
	Price

	maxOutput int
	maxInput  int // the context
}

// memberListed is a member's list entry on its own upstream's list.
func memberListed(m Member) listed {
	return lists()[m.Provider][m.Model]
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

// maxInput is the lowest context among the members, so no member is sent more than it reads.
func (c Class) maxInput() int {
	limit := 0
	for _, m := range c.Members {
		if l := memberListed(m).maxInput; l > 0 && (limit == 0 || l < limit) {
			limit = l
		}
	}
	return limit
}
