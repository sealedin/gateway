package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/internal/enclave"
	"github.com/sealedin/gateway/internal/gateway"
	"github.com/sealedin/gateway/internal/keys"
	"github.com/sealedin/gateway/internal/limits"
)

// goRoutes is every "METHOD /path" a package registers on a ServeMux, read from its source: the first argument of each
// Handle and HandleFunc call, a string literal, a package constant or a concatenation of them. Path parameters lose
// their names, which a description is free to choose.
func goRoutes(t *testing.T, dir string) []string {
	t.Helper()
	pkgs, err := parser.ParseDir(token.NewFileSet(), dir, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	require.NoError(t, err)
	consts := map[string]ast.Expr{}
	var calls []ast.Expr
	for _, pkg := range pkgs {
		ast.Inspect(pkg, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.ValueSpec:
				for i, name := range node.Names {
					if i < len(node.Values) {
						consts[name.Name] = node.Values[i]
					}
				}
			case *ast.CallExpr:
				sel, ok := node.Fun.(*ast.SelectorExpr)
				if ok && (sel.Sel.Name == "HandleFunc" || sel.Sel.Name == "Handle") && len(node.Args) > 0 {
					calls = append(calls, node.Args[0])
				}
			}
			return true
		})
	}
	var text func(e ast.Expr) string
	text = func(e ast.Expr) string {
		switch node := e.(type) {
		case *ast.BasicLit:
			s, unquoteErr := strconv.Unquote(node.Value)
			require.NoError(t, unquoteErr)
			return s
		case *ast.BinaryExpr:
			return text(node.X) + text(node.Y)
		case *ast.Ident:
			value, ok := consts[node.Name]
			require.True(t, ok, "%s: a route built from %s, which is no constant of the package", dir, node.Name)
			return text(value)
		default:
			require.Failf(t, "unreadable route", "%s: %T", dir, e)
			return ""
		}
	}
	routes := make([]string, 0, len(calls))
	for _, call := range calls {
		routes = append(routes, unnamed(text(call)))
	}
	require.NotEmpty(t, routes, dir)
	return routes
}

// unnamed drops the names of path parameters.
func unnamed(route string) string {
	return regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(route, "{}")
}

type apiDoc struct {
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		Schemas map[string]json.RawMessage `json:"schemas"`
	} `json:"components"`
}

func readAPIDoc(t *testing.T) (apiDoc, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "openapi.json"))
	require.NoError(t, err)
	var doc apiDoc
	require.NoError(t, json.Unmarshal(raw, &doc))
	return doc, string(raw)
}

// docs/openapi.json describes exactly the routes that exist. Behind the edge: every route the identity and the sales
// service register, method and path, and every path the edge hands to the gateway. Outside it, under a server of their
// own: routes the coin payment and bonus services register. A route added to a service without a description fails
// here, whatever prefix the edge already forwards.
func TestAPIDescriptionListsTheRoutes(t *testing.T) {
	t.Parallel()
	doc, _ := readAPIDoc(t)
	internal := func(pkg string) string { return filepath.Join("..", "..", "internal", pkg) }
	behindEdge := slices.Concat(goRoutes(t, "."), goRoutes(t, internal("enclave")), goRoutes(t, internal("keys")),
		goRoutes(t, internal("sales")))
	outside := map[string][]string{
		"https://pay.sealedin.ai":   goRoutes(t, internal("coinpay")),
		"https://bonus.sealedin.ai": goRoutes(t, internal("bonus")),
	}
	registered := map[string]bool{}
	for _, route := range behindEdge {
		_, path, _ := strings.Cut(route, " ")
		registered[path] = true
	}
	caddyfile, err := os.ReadFile(filepath.Join("..", "..", "edge", "Caddyfile"))
	require.NoError(t, err)
	var proxied []string // paths the edge hands to the gateway, which registers them itself
	for _, block := range []string{"(public)", "(inference)", "{$EDGE_DOMAIN}"} {
		for _, route := range caddyRoutes(caddyBlock(t, string(caddyfile), block)) {
			for _, path := range route.paths {
				if !strings.HasSuffix(path, "*") && !registered[path] {
					proxied = append(proxied, path)
				}
			}
		}
	}
	require.NotEmpty(t, proxied)

	var described []string
	for path, item := range doc.Paths {
		var servers []struct {
			URL string `json:"url"`
		}
		if raw, ok := item["servers"]; ok {
			require.NoError(t, json.Unmarshal(raw, &servers))
		}
		for method := range item {
			if method == "servers" {
				continue
			}
			route := strings.ToUpper(method) + " " + unnamed(path)
			switch {
			case len(servers) > 0:
				require.Contains(t, outside[servers[0].URL], route, "%s names a server that does not register it", route)
			case slices.Contains(proxied, path):
			default:
				require.Contains(t, behindEdge, route, "described, but no service registers it")
			}
			described = append(described, route)
		}
	}
	for _, route := range behindEdge {
		require.Contains(t, described, route, "registered, but docs/openapi.json does not describe it")
	}
	for _, path := range proxied {
		require.Contains(t, doc.Paths, path, "the edge routes it, but docs/openapi.json does not describe it")
	}
}

// jsonFields is the JSON names of a struct's fields, embedded structs included.
func jsonFields(typ reflect.Type) []string {
	var names []string
	for field := range typ.Fields() {
		if field.Anonymous {
			names = append(names, jsonFields(field.Type)...)
			continue
		}
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		names = append(names, name)
	}
	return names
}

// The Catalog schema names exactly the fields the reply carries, at every level: a field added to the Go types
// without its description, or described without existing, fails here.
func TestAPIDescriptionCatalogSchemaMatchesTheReply(t *testing.T) {
	t.Parallel()
	doc, raw := readAPIDoc(t)
	type object struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Items      json.RawMessage            `json:"items"`
	}
	properties := func(raw json.RawMessage) map[string]json.RawMessage {
		var o object
		require.NoError(t, json.Unmarshal(raw, &o))
		if o.Properties == nil && o.Items != nil {
			require.NoError(t, json.Unmarshal(o.Items, &o))
		}
		return o.Properties
	}
	same := func(typ reflect.Type, props map[string]json.RawMessage) {
		keys := make([]string, 0, len(props))
		for key := range props {
			keys = append(keys, key)
		}
		require.ElementsMatch(t, jsonFields(typ), keys, typ.Name())
	}
	catalog := properties(doc.Components.Schemas["Catalog"])
	same(reflect.TypeFor[enclave.SignedCatalog](), catalog)
	same(reflect.TypeFor[gateway.Limits](), properties(catalog["limits"]))
	same(reflect.TypeFor[gateway.PriceList](), properties(catalog["list_sources"]))
	model := properties(catalog["models"])
	same(reflect.TypeFor[gateway.CatalogModel](), model)
	same(reflect.TypeFor[gateway.CatalogMember](), properties(model["members"]))
	require.Contains(t, raw, "sealedin-catalog-v3")
}

// The limits a route enforces are named by their catalog field, so a changed constant cannot leave the description
// wrong. The numbers that must stay, since their place is a schema keyword, are the constants.
func TestAPIDescriptionRepeatsNoLimit(t *testing.T) {
	t.Parallel()
	doc, raw := readAPIDoc(t)
	for _, stale := range []string{"MiB", "10 minutes", "two minutes", "10 requests", "999999999", `"max":`} {
		require.NotContains(t, raw, stale)
	}
	var buy struct {
		Post struct {
			Payment struct {
				Price map[string]string `json:"price"`
			} `json:"x-payment-info"`
		} `json:"post"`
	}
	item, err := json.Marshal(doc.Paths["/v1/keys/buy"])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(item, &buy))
	require.Equal(t, gateway.MeasuredLimits().MinPurchaseUSD, buy.Post.Payment.Price["min"])
	require.NotContains(t, buy.Post.Payment.Price, "max", "a purchase has no maximum")

	var amount struct {
		Properties struct {
			AmountUSD map[string]any `json:"amount_usd"`
		} `json:"properties"`
	}
	require.NoError(t, json.Unmarshal(doc.Components.Schemas["BuyRequest"], &amount))
	require.InDelta(t, limits.MinPurchaseUSD, amount.Properties.AmountUSD["minimum"], 0)
	require.NotContains(t, amount.Properties.AmountUSD, "maximum")

	var issue struct {
		Post struct {
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						Properties map[string]map[string]any `json:"properties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		} `json:"post"`
	}
	item, err = json.Marshal(doc.Paths["/v1/keys"])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(item, &issue))
	props := issue.Post.RequestBody.Content["application/json"].Schema.Properties
	require.InDelta(t, keys.MaxBudgetUSD, props["max_budget_usd"]["maximum"], 0)
	require.InDelta(t, keys.MaxRPMLimit, props["rpm_limit"]["maximum"], 0)
}

// The work behind an operator route ends before the listener would cut its reply off.
func TestOperatorReplyBudgetIsUnderTheWriteTimeout(t *testing.T) {
	t.Parallel()
	require.Less(t, limits.OperatorReply, writeTimeout)
	require.Less(t, limits.OperatorReply, gatewayTimeout, "the budget, not the client's timeout, ends a slow call")
}
