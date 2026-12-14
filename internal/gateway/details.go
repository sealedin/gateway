package gateway

// detail is what the catalog says about a served id beyond its price: the name a page shows, whether the model is an
// uncensored variant, and the context it accepts. The context is the upstream list's, for a class the lowest among its
// members, and gateway/config.yaml mirrors it (the limits test holds the three records together).
type detail struct {
	name       string
	uncensored bool
	maxInput   int
}

const (
	context131K = 131_072
	context262K = 262_144
	context1M   = 1_048_576
)

// details is every served id of sold(), under the same keys. An id sold without an entry here stops the start.
func details() map[string]detail {
	return map[string]detail{
		"qwen3.8-27b":                          {name: "Qwen3.8-27B", maxInput: context262K},
		"qwen3.8-27b-uncensored":               {name: "Qwen3.8-27B Uncensored", uncensored: true, maxInput: context262K},
		"deepseek-v4.1-flash-uncensored":       {name: "DeepSeek-V4.1-Flash Uncensored", uncensored: true, maxInput: context1M},
		chutesGLM:                              {name: "GLM-5.2", maxInput: context1M},
		chutesKimi:                             {name: "Kimi-K3", maxInput: context1M},
		chutesErgo:                             {name: "Ergo", maxInput: context1M},
		chutesGLMFlashUncensored:               {name: "GLM-5.3-Flash Uncensored", uncensored: true, maxInput: context1M},
		chutesGemmaHeretic:                     {name: "Gemma-4-31B Heretic", uncensored: true, maxInput: context131K},
		chutesQwen4:                            {name: "Qwen4-35B", maxInput: context1M},
		chutesGemma26:                          {name: "Gemma-4-26B", maxInput: context262K},
		chutesGemmaTurbo:                       {name: "Gemma-4-31B Turbo", maxInput: context131K},
		chutesInkling:                          {name: "Inkling-2-Mini", maxInput: context262K},
		"deepseek-ai/DeepSeek-V4.1-Flash-1017": {name: "DeepSeek-V4.1-Flash", maxInput: context1M},
		"z-ai/glm-5.3-flash":                   {name: "GLM-5.3-Flash", maxInput: context1M},
	}
}

// detailOf is the entry of a sold id; a missing or unfinished one is a broken table.
func detailOf(id string) detail {
	d, ok := details()[id]
	if !ok || d.name == "" || d.maxInput <= 0 {
		panic("gateway: catalog id without a name or a context: " + id)
	}
	return d
}

// MaxInputTokens is the context of each id the egress serves.
func MaxInputTokens() map[string]int {
	limits := make(map[string]int)
	for id := range sold() {
		limits[id] = detailOf(id).maxInput
	}
	return limits
}
