package gateway

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// gateway/chutes-prices.yaml mirrors these; the sheet is list × (100 + MarkupPercent) / 100, exact, per the list test.
// MarkupPercent is the one markup parameter: chutesList() carries the upstream list, CanonicalModelPrices() applies it.
const (
	ChutesListSource = "https://llm.chutes.ai/v1/models"
	ChutesListAsOf   = "2026-12-29"
	MarkupPercent    = 0
	percent          = 100
)

const (
	maxOutputGLM         = 65535
	maxOutputKimi        = 65535
	maxOutputQwen        = 65536
	maxOutputGLMFlash    = 131072
	maxOutputDeepSeekV41 = 393216
	maxOutputInkling     = 65536
	maxOutputGemma       = 65536
	maxOutputErgo        = 131072
)

// The Chutes models sold on their own.
const (
	chutesGLM                = "zai-org/GLM-5.2-TEE"
	chutesKimi               = "moonshotai/Kimi-K3-TEE"
	chutesErgo               = "Amazon-FMR/Ergo-TEE"
	chutesGLMFlashUncensored = "dealignai/GLM-5.3-Flash-UNCENSORED-TEE"
	chutesGemmaHeretic       = "coder3101/gemma-4-31B-it-heretic-TEE"
	chutesQwen4              = "Qwen/Qwen4-35B-A3B-TEE"
	chutesGemma26            = "google/gemma-4-26B-A4B-it-TEE"
	chutesGemmaTurbo         = "google/gemma-4-31B-turbo-TEE"
	chutesInkling            = "thinkingmachines/Inkling-2-Mini-TEE"
)

// MaxOutputTokens is the output limit of each id the egress serves: a model's own, a class's lowest among its
// members. LiteLLM reserves against it, and the egress clamps every request to it, so a larger max_tokens cannot overrun.
func MaxOutputTokens() map[string]int {
	limits := make(map[string]int)
	for id, o := range sold() {
		limits[id] = o.maxOutput
	}
	return limits
}

const (
	microPerUSD   = 1_000_000
	tokensPerMTok = 1_000_000
	// microPerMTokPerToken scales USD per token to micro-USD per million tokens.
	microPerMTokPerToken = microPerUSD * tokensPerMTok
)

var errNotWholeMicroUSD = errors.New("not a whole number of micro-USD per million tokens")

// Price is micro-USD per million tokens: an exact integer the catalog prints and the config literals must equal.
type Price struct {
	InputMicroUSDPerMTok  uint64
	OutputMicroUSDPerMTok uint64
}

// USDPerMTok is the (input, output) price as exact decimal strings, the form the signed catalog serves.
func (p Price) USDPerMTok() (string, string) {
	return formatMicroUSD(p.InputMicroUSDPerMTok), formatMicroUSD(p.OutputMicroUSDPerMTok)
}

// formatMicroUSD prints micro-USD as USD without exponent or trailing zeros: 1312500 is "1.3125".
func formatMicroUSD(micro uint64) string {
	whole := strconv.FormatUint(micro/microPerUSD, 10)
	frac := micro % microPerUSD
	if frac == 0 {
		return whole
	}
	return whole + "." + strings.TrimRight(fmt.Sprintf("%06d", frac), "0")
}

// microUSDPerMTok converts a cost_per_token literal exactly; a value not whole in micro-USD per 1M tokens is off-sheet.
func microUSDPerMTok(costPerToken string) (uint64, error) {
	r, ok := new(big.Rat).SetString(costPerToken)
	if !ok {
		return 0, fmt.Errorf("%q is not a decimal", costPerToken)
	}
	r.Mul(r, new(big.Rat).SetInt64(microPerMTokPerToken))
	if !r.IsInt() || !r.Num().IsUint64() {
		return 0, fmt.Errorf("%q: %w", costPerToken, errNotWholeMicroUSD)
	}
	return r.Num().Uint64(), nil
}

// chutesList is the Chutes list of ChutesListAsOf in micro-USD per million tokens, with each model's max_output_length
// and context_length: the models of gateway/chutes-prices.yaml.
//
//nolint:mnd // price sheet: the literals are the data
func chutesList() map[string]listed {
	return map[string]listed{
		chutesGLM: {
			Price:     Price{InputMicroUSDPerMTok: 1_350_000, OutputMicroUSDPerMTok: 4_250_000},
			maxOutput: maxOutputGLM, maxInput: context1M},
		chutesKimi: {
			Price:     Price{InputMicroUSDPerMTok: 2_300_000, OutputMicroUSDPerMTok: 12_000_000},
			maxOutput: maxOutputKimi, maxInput: context1M},
		chutesQwen: {
			Price:     Price{InputMicroUSDPerMTok: 75_000, OutputMicroUSDPerMTok: 1_560_000},
			maxOutput: maxOutputQwen, maxInput: context262K},
		chutesGLMFlashUncensored: {
			Price:     Price{InputMicroUSDPerMTok: 700_000, OutputMicroUSDPerMTok: 2_400_000},
			maxOutput: maxOutputGLMFlash, maxInput: context1M},
		chutesDeepSeekUncensored: {
			Price:     Price{InputMicroUSDPerMTok: 550_000, OutputMicroUSDPerMTok: 1_400_000},
			maxOutput: maxOutputDeepSeekV41, maxInput: context1M},
		chutesQwenUncensored: {
			Price:     Price{InputMicroUSDPerMTok: 100_000, OutputMicroUSDPerMTok: 2_000_000},
			maxOutput: maxOutputQwen, maxInput: context262K},
		chutesGemmaHeretic: {
			Price:     Price{InputMicroUSDPerMTok: 400_000, OutputMicroUSDPerMTok: 1_200_000},
			maxOutput: maxOutputGemma, maxInput: context131K},
		chutesQwen4: {
			Price:     Price{InputMicroUSDPerMTok: 60_000, OutputMicroUSDPerMTok: 370_000},
			maxOutput: maxOutputQwen, maxInput: context1M},
		chutesGemma26: {
			Price:     Price{InputMicroUSDPerMTok: 40_000, OutputMicroUSDPerMTok: 146_000},
			maxOutput: maxOutputGemma, maxInput: context262K},
		chutesGemmaTurbo: {
			Price:     Price{InputMicroUSDPerMTok: 95_000, OutputMicroUSDPerMTok: 290_000},
			maxOutput: maxOutputGemma, maxInput: context131K},
		chutesInkling: {
			Price:     Price{InputMicroUSDPerMTok: 60_000, OutputMicroUSDPerMTok: 240_000},
			maxOutput: maxOutputInkling, maxInput: context262K},
		chutesErgo: {
			Price:     Price{InputMicroUSDPerMTok: 1_600_000, OutputMicroUSDPerMTok: 5_050_000},
			maxOutput: maxOutputErgo, maxInput: context1M},
	}
}

// CanonicalModelPrices is the price sheet gateway/config.yaml must mirror: the list price of every model sold on its
// own and each class's highest member price, plus MarkupPercent. The list test recomputes it with exact arithmetic
// from the list files, so a markup a list does not divide by whole micro-USD fails there, not here.
func CanonicalModelPrices() map[string]Price {
	prices := make(map[string]Price)
	for id, o := range sold() {
		prices[id] = Price{InputMicroUSDPerMTok: markedUp(o.InputMicroUSDPerMTok),
			OutputMicroUSDPerMTok: markedUp(o.OutputMicroUSDPerMTok)}
	}
	return prices
}

// markedUp is micro × (100 + MarkupPercent) / 100 in integer arithmetic.
func markedUp(micro uint64) uint64 {
	return micro * (percent + MarkupPercent) / percent
}

// CanonicalModel strips the LiteLLM provider prefix so providers serving the same weights key the same price.
func CanonicalModel(model string) string {
	if _, rest, ok := strings.Cut(model, "/"); ok {
		return rest
	}
	return model
}

// ValidatePricing fails unless the model list carries exactly the price sheet: no entry off it, none missing, no drift.
func (m ModelList) ValidatePricing() error {
	return m.validatePricing(CanonicalModelPrices())
}

func (m ModelList) validatePricing(prices map[string]Price) error {
	var bad []string
	used := make(map[string]bool, len(prices))
	for _, e := range m.ModelList {
		canonical := CanonicalModel(e.Params.Model)
		want, priced := prices[canonical]
		if !priced {
			bad = append(bad, fmt.Sprintf("%s: %q is not on the price sheet", e.ModelName, canonical))
			continue
		}
		used[canonical] = true
		got, err := e.price()
		switch {
		case err != nil:
			bad = append(bad, e.ModelName+": "+err.Error())
		case got != want:
			bad = append(bad, fmt.Sprintf("%s: cost %s/%s differs from price sheet %s/%s", e.ModelName,
				e.Params.InputCostPerToken, e.Params.OutputCostPerToken, formatMicroUSD(want.InputMicroUSDPerMTok),
				formatMicroUSD(want.OutputMicroUSDPerMTok)))
		}
	}
	for canonical := range prices {
		if !used[canonical] {
			bad = append(bad, canonical+": priced model missing from the catalog")
		}
	}
	if len(bad) > 0 {
		slices.Sort(bad)
		return fmt.Errorf("catalog pricing mismatch: %s", strings.Join(bad, "; "))
	}
	return nil
}

// price is the entry's cost literals in whole micro-USD per 1M tokens; a missing literal is not a decimal and fails.
func (e ModelListEntry) price() (Price, error) {
	in, err := microUSDPerMTok(e.Params.InputCostPerToken)
	if err != nil {
		return Price{}, fmt.Errorf("input cost %w", err)
	}
	out, err := microUSDPerMTok(e.Params.OutputCostPerToken)
	if err != nil {
		return Price{}, fmt.Errorf("output cost %w", err)
	}
	return Price{InputMicroUSDPerMTok: in, OutputMicroUSDPerMTok: out}, nil
}
