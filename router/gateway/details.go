package gateway

// detail is how the catalog presents a served id: the name a page shows and whether the model is an uncensored
// variant. Prices and limits are the upstream lists' (chutesList, nearAIList), not typed here.
type detail struct {
	name       string
	uncensored bool
}

// details is every served id of sold(), under the same keys: a test holds the two sets equal, and an id sold without
// an entry here stops the start.
func details() map[string]detail {
	return map[string]detail{
		classQwen:                {name: "Qwen3.8-27B"},
		classQwenUncensored:      {name: "Qwen3.8-27B Uncensored", uncensored: true},
		classDeepSeekUncensored:  {name: "DeepSeek-V4.1-Flash Uncensored", uncensored: true},
		chutesGLM:                {name: "GLM-5.2"},
		chutesKimi:               {name: "Kimi-K3"},
		chutesErgo:               {name: "Ergo"},
		chutesGLMFlashUncensored: {name: "GLM-5.3-Flash Uncensored", uncensored: true},
		chutesGemmaHeretic:       {name: "Gemma-4-31B Heretic", uncensored: true},
		chutesQwen4:              {name: "Qwen4-35B"},
		chutesGemma26:            {name: "Gemma-4-26B"},
		chutesGemmaTurbo:         {name: "Gemma-4-31B Turbo"},
		chutesInkling:            {name: "Inkling-2-Mini"},
		nearAIDeepSeek:           {name: "DeepSeek-V4.1-Flash"},
		nearAIGLMFlash:           {name: "GLM-5.3-Flash"},
	}
}

// detailOf is the entry of a sold id; a missing or unnamed one is a broken table.
func detailOf(id string) detail {
	d, ok := details()[id]
	if !ok || d.name == "" {
		panic("gateway: catalog id without a name: " + id)
	}
	return d
}

// RetiredModels is the served ids a key may still carry from an earlier release: sold once, sold no longer. The key
// scope pass reads it to tell a key of ours from a key someone scoped by hand. Removed on 2026-12-14: three models the
// upstream withdrew and the three that became classes.
func RetiredModels() []string {
	return []string{
		"chutes/Qwen/Qwen3.5-397B-A17B-TEE",
		"chutes/deepseek-ai/DeepSeek-V4-Flash-0731-TEE",
		"chutes/OpenUncensored/Inkling-2-Mini-Uncensored-TEE",
		"chutes/" + chutesQwen,
		"chutes/" + chutesQwenUncensored,
		"chutes/dealignai/DeepSeek-V4.1-Flash-1017-UNCENSORED-TEE", // the snapshot sold then, not the class member of now
	}
}
