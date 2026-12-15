package gateway_test

import (
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/sealedin/gateway/internal/gateway"
)

const (
	microPerUSD = 1_000_000
	percent     = 100
)

// listSheet is a list file of gateway/, every price kept as its decimal text so the arithmetic below stays exact.
type listSheet struct {
	AsOf          string               `yaml:"as_of"`
	Source        string               `yaml:"source"`
	MarkupPercent uint64               `yaml:"markup_percent"`
	Models        map[string]listEntry `yaml:"models"`
}

type listEntry struct {
	Input   string `yaml:"input_usd_per_mtok"`
	Output  string `yaml:"output_usd_per_mtok"`
	Max     int    `yaml:"max_output_tokens"`
	Context int    `yaml:"max_input_tokens"`
}

// higher is the larger of two decimal texts; an empty one loses.
func higher(t *testing.T, a, b string) string {
	t.Helper()
	if a == "" {
		return b
	}
	x, okA := new(big.Rat).SetString(a)
	y, okB := new(big.Rat).SetString(b)
	require.True(t, okA && okB, "not decimals: %q %q", a, b)
	if x.Cmp(y) >= 0 {
		return a
	}
	return b
}

// lower is the smaller of two limits, where zero means none is published.
func lower(a, b int) int {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}

// measuredList is what the price sheet must equal before the markup, rebuilt from the two list files: every class at
// the highest price and the lowest limits among its members, each read from its own list, and every other listed model
// under its own id. A model both upstreams serve is a member of a class and so is never sold on its own.
func measuredList(t *testing.T) listSheet {
	t.Helper()
	var chutes, nearai listSheet
	decodeYAML(t, "chutes-prices.yaml", &chutes)
	decodeYAML(t, "nearai-prices.yaml", &nearai)
	require.Equal(t, gateway.NearAIListAsOf, nearai.AsOf)
	require.Equal(t, gateway.NearAIListSource, nearai.Source)
	lists := map[string]map[string]listEntry{gateway.ProviderChutes: chutes.Models, gateway.ProviderNearAI: nearai.Models}
	sold := listSheet{AsOf: chutes.AsOf, Source: chutes.Source, MarkupPercent: chutes.MarkupPercent, Models: map[string]listEntry{}}
	members := map[gateway.Member]bool{}
	for _, class := range gateway.Classes() {
		var entry listEntry
		for _, member := range class.Members {
			listed, ok := lists[member.Provider][member.Model]
			require.True(t, ok, "%s is not on the %s list", member.Model, member.Provider)
			require.False(t, members[member], "%s is a member twice", member.Model)
			members[member] = true
			entry = listEntry{Input: higher(t, entry.Input, listed.Input), Output: higher(t, entry.Output, listed.Output),
				Max: lower(entry.Max, listed.Max), Context: lower(entry.Context, listed.Context)}
		}
		sold.Models[class.ID] = entry
	}
	for provider, list := range lists {
		for id, entry := range list {
			if members[gateway.Member{Provider: provider, Model: id}] {
				continue
			}
			require.NotContains(t, sold.Models, id, "one id on both lists, or a class named like a model")
			sold.Models[id] = entry
		}
	}
	return sold
}

// cmp compares two decimal texts.
func cmp(t *testing.T, a, b string) int {
	t.Helper()
	x, okA := new(big.Rat).SetString(a)
	y, okB := new(big.Rat).SetString(b)
	require.True(t, okA && okB, "not decimals: %q %q", a, b)
	return x.Cmp(y)
}

// The cheaper member answers first. Output dominates a bill, so the lower output price decides, and the input price
// only where the output prices are equal: no later member of a class undercuts the first by that rule.
func TestClassMembersRunCheapestFirst(t *testing.T) {
	t.Parallel()
	var chutes, nearai listSheet
	decodeYAML(t, "chutes-prices.yaml", &chutes)
	decodeYAML(t, "nearai-prices.yaml", &nearai)
	lists := map[string]listSheet{gateway.ProviderChutes: chutes, gateway.ProviderNearAI: nearai}
	listedOf := func(member gateway.Member) listEntry {
		entry, ok := lists[member.Provider].Models[member.Model]
		require.True(t, ok, "%s is not on the %s list", member.Model, member.Provider)
		return entry
	}
	for _, class := range gateway.Classes() {
		require.GreaterOrEqual(t, len(class.Members), 2, class.ID)
		first := listedOf(class.Members[0])
		for _, member := range class.Members[1:] {
			next := listedOf(member)
			if output := cmp(t, first.Output, next.Output); output != 0 {
				require.Negative(t, output, "%s: %s has the lower output price", class.ID, member.Model)
				continue
			}
			require.LessOrEqual(t, cmp(t, first.Input, next.Input), 0, "%s: %s has the lower input price", class.ID, member.Model)
		}
		require.Equal(t, class.Members, gateway.Routes()[class.ID])
	}
}

// The catalog of the founder decision of 2026-12-14: what is sold, from whom, at what price, and what is gone.
func TestCatalogIsTheDecidedOne(t *testing.T) {
	t.Parallel()
	type sold struct{ provider, input, output string }
	want := map[string]sold{
		"qwen3.8-27b":                                   {gateway.ProviderClass, "0.06", "1.35"},
		"qwen3.8-27b-uncensored":                        {gateway.ProviderClass, "0.06", "1.5"},
		"deepseek-v4.1-flash-uncensored":                {gateway.ProviderClass, "0.35", "1.4"},
		"chutes/moonshotai/Kimi-K3-TEE":                 {gateway.ProviderChutes, "1.85", "9.5"},
		"chutes/zai-org/GLM-5.2-TEE":                    {gateway.ProviderChutes, "1.25", "3.95"},
		"chutes/dealignai/GLM-5.3-Flash-UNCENSORED-TEE": {gateway.ProviderChutes, "0.165", "0.55"},
		"chutes/coder3101/gemma-4-31B-it-heretic-TEE":   {gateway.ProviderChutes, "0.4", "1.2"},
		"chutes/Qwen/Qwen4-35B-A3B-TEE":                 {gateway.ProviderChutes, "0.029", "0.175"},
		"chutes/google/gemma-4-26B-A4B-it-TEE":          {gateway.ProviderChutes, "0.032", "0.117"},
		"chutes/google/gemma-4-31B-turbo-TEE":           {gateway.ProviderChutes, "0.12", "0.37"},
		"chutes/thinkingmachines/Inkling-2-Mini-TEE":    {gateway.ProviderChutes, "0.0241", "0.0965"},
		"chutes/Amazon-FMR/Ergo-TEE":                    {gateway.ProviderChutes, "0.85", "2.65"},
		"nearai/deepseek-ai/DeepSeek-V4.1-Flash-1017":   {gateway.ProviderNearAI, "0.3", "1.2"},
		"nearai/z-ai/glm-5.3-flash":                     {gateway.ProviderNearAI, "0.08", "0.5"},
	}
	got := map[string]sold{}
	for _, m := range gateway.MeasuredCatalog().Models {
		got[m.ID] = sold{m.Provider, m.InputUSDPerMTok, m.OutputUSDPerMTok}
	}
	require.Equal(t, want, got)
	for _, gone := range []string{
		"chutes/Qwen/Qwen3.5-397B-A17B-TEE", "chutes/deepseek-ai/DeepSeek-V4-Flash-0731-TEE",
		"chutes/OpenUncensored/Inkling-2-Mini-Uncensored-TEE", "chutes/Qwen/Qwen3.8-27B-TEE",
		"chutes/orcarouter/Qwen3.8-27B-Uncensored-TEE", "chutes/dealignai/DeepSeek-V4.1-Flash-1017-UNCENSORED-TEE",
	} {
		require.NotContains(t, gateway.CatalogModels(), gone)
	}
	chutes := func(model string) gateway.Member {
		return gateway.Member{Provider: gateway.ProviderChutes, Model: model}
	}
	nearAI := func(model string) gateway.Member {
		return gateway.Member{Provider: gateway.ProviderNearAI, Model: model}
	}
	require.Equal(t, []gateway.Class{
		{ID: "qwen3.8-27b", Members: []gateway.Member{chutes("Qwen/Qwen3.8-27B-TEE"), nearAI("Qwen/Qwen3.8-27B")}},
		{ID: "qwen3.8-27b-uncensored", Members: []gateway.Member{
			nearAI("Qwen/Qwen3.8-27B-abliterated"), chutes("orcarouter/Qwen3.8-27B-Uncensored-TEE")}},
		{ID: "deepseek-v4.1-flash-uncensored", Members: []gateway.Member{
			nearAI("deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated"),
			chutes("dealignai/DeepSeek-V4.1-Flash-1017-UNCENSORED-TEE")}},
	}, gateway.Classes())
}

// A model sold on its own is one member at its own upstream, NEAR AI included, and a member of a class has no route
// of its own: it is sold only as the class.
func TestRoutes(t *testing.T) {
	t.Parallel()
	routes := gateway.Routes()
	require.Len(t, routes, len(gateway.CatalogModels()))
	require.Equal(t, []gateway.Member{{Provider: gateway.ProviderNearAI, Model: "z-ai/glm-5.3-flash"}}, routes["z-ai/glm-5.3-flash"])
	require.Equal(t, []gateway.Member{{Provider: gateway.ProviderChutes, Model: "zai-org/GLM-5.2-TEE"}}, routes["zai-org/GLM-5.2-TEE"])
	for _, class := range gateway.Classes() {
		for _, member := range class.Members {
			require.NotContains(t, routes, member.Model)
		}
	}
}

func decodeYAML(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "gateway", name))
	require.NoError(t, err)
	require.NoError(t, yaml.Unmarshal(raw, into))
}

// exactInt scales the decimal text by den and requires the result to be a whole number.
func exactInt(t *testing.T, decimal string, den int64) uint64 {
	t.Helper()
	r, ok := new(big.Rat).SetString(decimal)
	require.True(t, ok, "not a decimal: %q", decimal)
	r.Mul(r, new(big.Rat).SetInt64(den))
	require.True(t, r.IsInt(), "%s * %d is not whole", decimal, den)
	require.True(t, r.Num().IsUint64())
	return r.Num().Uint64()
}

// markedUp is list × (100 + markup) / 100 in micro-USD, refusing a markup that does not divide evenly.
func markedUp(t *testing.T, listUSD string, markup uint64) uint64 {
	t.Helper()
	scaled := exactInt(t, listUSD, microPerUSD) * (percent + markup)
	require.Zero(t, scaled%percent, "%s with %d%% markup is not whole in micro-USD", listUSD, markup)
	return scaled / percent
}

// The price sheet is the upstream list plus the markup, exactly: a list change without a config change, or a markup
// drift between the list file and the code, fails here before it changes what users are charged.
func TestPriceSheetIsListPlusMarkup(t *testing.T) {
	t.Parallel()
	list := measuredList(t)
	require.Equal(t, gateway.ChutesListAsOf, list.AsOf)
	require.Equal(t, gateway.ChutesListSource, list.Source)
	require.Equal(t, uint64(gateway.MarkupPercent), list.MarkupPercent)

	prices := gateway.CanonicalModelPrices()
	require.Len(t, list.Models, len(prices), "every priced model is on the list and vice versa")
	for id, entry := range list.Models {
		want, ok := prices[id]
		require.True(t, ok, "%s is on the list but not on the price sheet", id)
		require.Equal(t, want.InputMicroUSDPerMTok, markedUp(t, entry.Input, list.MarkupPercent), "%s input", id)
		require.Equal(t, want.OutputMicroUSDPerMTok, markedUp(t, entry.Output, list.MarkupPercent), "%s output", id)
	}
}

// The served decimal is the exact micro-USD value, no exponent, no trailing zeros.
func TestPriceUSDPerMTok(t *testing.T) {
	t.Parallel()
	tests := []struct {
		micro uint64
		want  string
	}{
		{1_312_500, "1.3125"},
		{40_950, "0.04095"},
		{3_150_000, "3.15"},
		{9_975_000, "9.975"},
		{2_000_000, "2"},
		{1, "0.000001"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()
			in, out := gateway.Price{InputMicroUSDPerMTok: tt.micro, OutputMicroUSDPerMTok: tt.micro}.USDPerMTok()
			require.Equal(t, tt.want, in)
			require.Equal(t, tt.want, out)
		})
	}
}

// The signed catalog is the price sheet and nothing else: every priced model under its served id, prices as the exact
// decimals, the list provenance, sorted by id.
func TestMeasuredCatalogEqualsPriceSheet(t *testing.T) {
	t.Parallel()
	catalog := gateway.MeasuredCatalog()
	require.Equal(t, uint(gateway.MarkupPercent), catalog.MarkupPercent)

	prices := gateway.CanonicalModelPrices()
	require.Len(t, catalog.Models, len(prices))
	ids := make([]string, 0, len(catalog.Models))
	for _, m := range catalog.Models {
		price, ok := prices[m.UpstreamID]
		require.True(t, ok, "%s is not on the price sheet", m.UpstreamID)
		in, out := price.USDPerMTok()
		route := gateway.Routes()[m.UpstreamID]
		require.NotEmpty(t, route, m.UpstreamID)
		// The name, kind and limits are held by TestCatalogDescribesEveryModel.
		want := gateway.CatalogModel{ID: route[0].Provider + "/" + m.UpstreamID, InputUSDPerMTok: in,
			OutputUSDPerMTok: out, Provider: route[0].Provider, Tier: gateway.Tier, UpstreamID: m.UpstreamID,
			Name: m.Name, Uncensored: m.Uncensored, MaxInputTokens: m.MaxInputTokens, MaxOutputTokens: m.MaxOutputTokens}
		for _, class := range gateway.Classes() {
			if class.ID != m.UpstreamID {
				continue
			}
			want.ID, want.Provider = class.ID, gateway.ProviderClass
			for _, member := range class.Members {
				want.Members = append(want.Members, gateway.CatalogMember{Provider: member.Provider, UpstreamID: member.Model})
			}
		}
		require.Equal(t, want, m)
		ids = append(ids, m.ID)
	}
	require.Equal(t, gateway.CatalogModels(), ids, "sorted by id, exactly the models a key is scoped to")
}

// Every catalog string is printable ASCII, so no JSON escape, no Unicode form and no parser quirk can make two
// verifiers rebuild different preimages from the same reply.
func TestMeasuredCatalogIsPrintableASCII(t *testing.T) {
	t.Parallel()
	catalog := gateway.MeasuredCatalog()
	strs := []string{catalog.Limits.MinPurchaseUSD}
	for _, l := range catalog.ListSources {
		strs = append(strs, l.Provider, l.URL, l.AsOf)
	}
	for _, m := range catalog.Models {
		strs = append(strs, m.ID, m.Name, m.InputUSDPerMTok, m.OutputUSDPerMTok, m.Provider, m.Tier, m.UpstreamID)
		for _, member := range m.Members {
			strs = append(strs, member.Provider, member.UpstreamID)
		}
	}
	for _, s := range strs {
		require.NotEmpty(t, s)
		for _, r := range s {
			require.True(t, r >= ' ' && r <= '~' && r != '"' && r != '\\', "%q carries %q", s, r)
		}
	}
}

// Three records of one limit: the list, the code the egress clamps with, the config LiteLLM reserves against.
func TestMaxOutputTokensAgree(t *testing.T) {
	t.Parallel()
	list := measuredList(t)
	var config struct {
		ModelList []struct {
			Params struct {
				Model string `yaml:"model"`
			} `yaml:"litellm_params"`
			Info struct {
				MaxOutputTokens int `yaml:"max_output_tokens"`
				MaxInputTokens  int `yaml:"max_input_tokens"`
			} `yaml:"model_info"`
		} `yaml:"model_list"`
	}
	decodeYAML(t, "config.yaml", &config)
	limits := gateway.MaxOutputTokens()
	require.Len(t, limits, len(gateway.ConfidentialModels()), "every served model has a limit")
	contexts := map[string]int{}
	for _, m := range gateway.MeasuredCatalog().Models {
		contexts[m.UpstreamID] = m.MaxInputTokens
	}
	require.Len(t, config.ModelList, len(limits))
	for _, entry := range config.ModelList {
		upstream := strings.TrimPrefix(entry.Params.Model, "hosted_vllm/")
		require.Positive(t, limits[upstream], upstream)
		require.Equal(t, limits[upstream], entry.Info.MaxOutputTokens, upstream)
		require.Equal(t, limits[upstream], list.Models[upstream].Max, upstream)
		require.Positive(t, entry.Info.MaxInputTokens, upstream)
		require.Equal(t, list.Models[upstream].Context, entry.Info.MaxInputTokens, upstream)
		require.Equal(t, contexts[upstream], entry.Info.MaxInputTokens, "the catalog publishes the context: %s", upstream)
		require.Contains(t, gateway.ConfidentialModels(), upstream)
	}
}

// gateway/request_guard_test.py computes with Kimi-K3's figures, without YAML on the runner: they are the measured ones.
func TestGuardArithmeticUsesTheMeasuredConfig(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "gateway", "request_guard_test.py"))
	require.NoError(t, err)
	var config struct {
		ModelList []struct {
			Name   string `yaml:"model_name"`
			Params struct {
				Input  float64 `yaml:"input_cost_per_token"`
				Output float64 `yaml:"output_cost_per_token"`
			} `yaml:"litellm_params"`
			Info struct {
				MaxOutputTokens int `yaml:"max_output_tokens"`
				MaxInputTokens  int `yaml:"max_input_tokens"`
			} `yaml:"model_info"`
		} `yaml:"model_list"`
	}
	decodeYAML(t, "config.yaml", &config)
	for _, entry := range config.ModelList {
		if entry.Name != "chutes/moonshotai/Kimi-K3-TEE" {
			continue
		}
		pattern := regexp.MustCompile(`KIMI = \{"input_usd": ([0-9.e-]+), "output_usd": ([0-9.e-]+), "max_input": (\d+), "max_output": (\d+)\}`)
		got := pattern.FindStringSubmatch(string(raw))
		require.Len(t, got, 5)
		input, parseErr := strconv.ParseFloat(got[1], 64)
		require.NoError(t, parseErr)
		output, parseErr := strconv.ParseFloat(got[2], 64)
		require.NoError(t, parseErr)
		require.Equal(t, entry.Params.Input, input)   //nolint:testifylint // literals, not arithmetic
		require.Equal(t, entry.Params.Output, output) //nolint:testifylint // literals, not arithmetic
		require.Equal(t, strconv.Itoa(entry.Info.MaxInputTokens), got[3])
		require.Equal(t, strconv.Itoa(entry.Info.MaxOutputTokens), got[4])
		return
	}
	t.Fatal("Kimi-K3 is gone from the config")
}

// The catalog is where a page reads a model's name and kind, so every sold id carries them: these are the names.
func TestCatalogDescribesEveryModel(t *testing.T) {
	t.Parallel()
	catalog := gateway.MeasuredCatalog()
	names := map[string]string{}
	uncensored := []string{}
	for _, m := range catalog.Models {
		names[m.ID] = m.Name
		if m.Uncensored {
			uncensored = append(uncensored, m.ID)
		}
	}
	require.Equal(t, map[string]string{
		"qwen3.8-27b":                                   "Qwen3.8-27B",
		"qwen3.8-27b-uncensored":                        "Qwen3.8-27B Uncensored",
		"deepseek-v4.1-flash-uncensored":                "DeepSeek-V4.1-Flash Uncensored",
		"chutes/moonshotai/Kimi-K3-TEE":                 "Kimi-K3",
		"chutes/zai-org/GLM-5.2-TEE":                    "GLM-5.2",
		"chutes/Amazon-FMR/Ergo-TEE":                    "Ergo",
		"chutes/dealignai/GLM-5.3-Flash-UNCENSORED-TEE": "GLM-5.3-Flash Uncensored",
		"chutes/coder3101/gemma-4-31B-it-heretic-TEE":   "Gemma-4-31B Heretic",
		"chutes/Qwen/Qwen4-35B-A3B-TEE":                 "Qwen4-35B",
		"chutes/google/gemma-4-26B-A4B-it-TEE":          "Gemma-4-26B",
		"chutes/google/gemma-4-31B-turbo-TEE":           "Gemma-4-31B Turbo",
		"chutes/thinkingmachines/Inkling-2-Mini-TEE":    "Inkling-2-Mini",
		"nearai/deepseek-ai/DeepSeek-V4.1-Flash-1017":   "DeepSeek-V4.1-Flash",
		"nearai/z-ai/glm-5.3-flash":                     "GLM-5.3-Flash",
	}, names)
	require.Equal(t, []string{"chutes/coder3101/gemma-4-31B-it-heretic-TEE", "chutes/dealignai/GLM-5.3-Flash-UNCENSORED-TEE",
		"deepseek-v4.1-flash-uncensored", "qwen3.8-27b-uncensored"}, uncensored)
	require.ElementsMatch(t, gateway.CatalogModels(), gateway.DetailIDs(), "no name for an id that is not sold")
}

// A retired id is one a key may still carry: never one that is sold.
func TestRetiredModelsAreNotSold(t *testing.T) {
	t.Parallel()
	for _, id := range gateway.RetiredModels() {
		require.NotContains(t, gateway.CatalogModels(), id)
	}
}

// Each upstream's list is named with its own date.
func TestCatalogNamesEveryList(t *testing.T) {
	t.Parallel()
	catalog := gateway.MeasuredCatalog()
	require.Equal(t, []gateway.PriceList{
		{Provider: gateway.ProviderChutes, URL: gateway.ChutesListSource, AsOf: gateway.ChutesListAsOf},
		{Provider: gateway.ProviderNearAI, URL: gateway.NearAIListSource, AsOf: gateway.NearAIListAsOf},
	}, catalog.ListSources)
	providers := map[string]bool{}
	for _, m := range catalog.Models {
		for _, member := range m.Members {
			providers[member.Provider] = true
		}
		if len(m.Members) == 0 {
			providers[m.Provider] = true
		}
	}
	for _, l := range catalog.ListSources {
		require.True(t, providers[l.Provider], l.Provider)
	}
	require.Len(t, catalog.ListSources, len(providers), "every upstream that serves a model names its list")
}

// The published limits are the enforced ones. Two of them are enforced by measured files Go does not import, the edge
// table and the egress policies, so those files are read here.
func TestCatalogLimitsAreTheEnforcedOnes(t *testing.T) {
	t.Parallel()
	got := gateway.MeasuredCatalog().Limits
	require.Equal(t, gateway.Limits{MinPurchaseUSD: "5", DefaultRequestsPerMinute: 60, ParallelRequests: 10,
		RequestBodyBytes: 32 << 20, CallTimeoutSeconds: 600, KeyRecoverWindowSeconds: 120, UpstreamReattestSeconds: 900}, got)

	caddyfile, err := os.ReadFile(filepath.Join("..", "..", "edge", "Caddyfile"))
	require.NoError(t, err)
	size := regexp.MustCompile(`max_size (\d+)MiB`).FindAllStringSubmatch(string(caddyfile), -1)
	require.Len(t, size, 1, "one body limit at the edge")
	mib, err := strconv.Atoi(size[0][1])
	require.NoError(t, err)
	require.Equal(t, got.RequestBodyBytes, mib<<20)

	for _, name := range []string{"policy.yaml", "nearai-policy.yaml"} {
		var policy struct {
			ReattestInterval time.Duration `yaml:"reattest_interval"`
		}
		raw, readErr := os.ReadFile(filepath.Join("..", "..", "egress", name))
		require.NoError(t, readErr)
		require.NoError(t, yaml.Unmarshal(raw, &policy))
		require.Equal(t, time.Duration(got.UpstreamReattestSeconds)*time.Second, policy.ReattestInterval, name)
	}
}

// everSold is every id this gateway has sold, in any release. A model that leaves the catalog stays here and must be
// added to RetiredModels, or the keys that still carry it are skipped by the scope pass for good: removing a model
// fails this test until both lists are edited.
func everSold() []string {
	return []string{
		"qwen3.8-27b",
		"qwen3.8-27b-uncensored",
		"deepseek-v4.1-flash-uncensored",
		"chutes/moonshotai/Kimi-K3-TEE",
		"chutes/zai-org/GLM-5.2-TEE",
		"chutes/Amazon-FMR/Ergo-TEE",
		"chutes/dealignai/GLM-5.3-Flash-UNCENSORED-TEE",
		"chutes/coder3101/gemma-4-31B-it-heretic-TEE",
		"chutes/Qwen/Qwen4-35B-A3B-TEE",
		"chutes/google/gemma-4-26B-A4B-it-TEE",
		"chutes/google/gemma-4-31B-turbo-TEE",
		"chutes/thinkingmachines/Inkling-2-Mini-TEE",
		"nearai/deepseek-ai/DeepSeek-V4.1-Flash-1017",
		"nearai/z-ai/glm-5.3-flash",
		"chutes/Qwen/Qwen3.5-397B-A17B-TEE",
		"chutes/deepseek-ai/DeepSeek-V4-Flash-0731-TEE",
		"chutes/OpenUncensored/Inkling-2-Mini-Uncensored-TEE",
		"chutes/Qwen/Qwen3.8-27B-TEE",
		"chutes/orcarouter/Qwen3.8-27B-Uncensored-TEE",
		"chutes/dealignai/DeepSeek-V4.1-Flash-1017-UNCENSORED-TEE",
	}
}

func TestSoldAndRetiredAreEveryIDEverSold(t *testing.T) {
	t.Parallel()
	require.ElementsMatch(t, everSold(), slices.Concat(gateway.CatalogModels(), gateway.RetiredModels()))
}
