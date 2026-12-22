package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sealedin/gateway/router/enclave"
	"github.com/sealedin/gateway/router/gateway"
	"github.com/sealedin/gateway/router/keys"
	"github.com/sealedin/gateway/router/limits"
)

// goRoutes is every "METHOD /path" a package registers on a ServeMux, read from its source: the first argument of each
// Handle and HandleFunc call, a string literal, a package constant or a concatenation of them. Path parameters lose
// their names, which a description is free to choose.
func goRoutes(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	src := routeSource{t: t, dir: dir, consts: map[string]ast.Expr{}}
	for _, entry := range entries {
		if name := entry.Name(); strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			file, parseErr := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, 0)
			require.NoError(t, parseErr)
			src.constants(file)
			ast.Inspect(file, src.collect)
		}
	}
	routes := make([]string, 0, len(src.calls))
	for _, call := range src.calls {
		routes = append(routes, unnamed(src.text(call)))
	}
	require.NotEmpty(t, routes, dir)
	return routes
}

// routeSource is the constants of a package and the patterns it registers, as syntax.
type routeSource struct {
	t      *testing.T
	dir    string
	consts map[string]ast.Expr
	calls  []ast.Expr
}

// constants records the constants a file declares at package level: a local name or a variable never stands for one.
func (s *routeSource) constants(file *ast.File) {
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			value, isValue := spec.(*ast.ValueSpec)
			if !isValue {
				continue
			}
			for i, name := range value.Names {
				if i < len(value.Values) {
					s.consts[name.Name] = value.Values[i]
				}
			}
		}
	}
}

func (s *routeSource) collect(n ast.Node) bool {
	if call, ok := n.(*ast.CallExpr); ok {
		sel, isSel := call.Fun.(*ast.SelectorExpr)
		if isSel && (sel.Sel.Name == "HandleFunc" || sel.Sel.Name == "Handle") && len(call.Args) > 0 {
			s.calls = append(s.calls, call.Args[0])
		}
	}
	return true
}

// text is the string a constant expression spells.
func (s *routeSource) text(e ast.Expr) string {
	s.t.Helper()
	switch node := e.(type) {
	case *ast.BasicLit:
		value, err := strconv.Unquote(node.Value)
		require.NoError(s.t, err)
		return value
	case *ast.BinaryExpr:
		return s.text(node.X) + s.text(node.Y)
	case *ast.Ident:
		value, ok := s.consts[node.Name]
		require.True(s.t, ok, "%s: a route built from %s, which is no constant of the package", s.dir, node.Name)
		return s.text(value)
	default:
		require.Failf(s.t, "unreadable route", "%s: %T", s.dir, e)
		return ""
	}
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

// proxiedPaths is the exact paths the edge hands to an upstream that no Go service registers: the gateway's own.
func proxiedPaths(t *testing.T, registered []string) []string {
	t.Helper()
	caddyfile, err := os.ReadFile(filepath.Join("..", "..", "edge", "Caddyfile"))
	require.NoError(t, err)
	var proxied []string
	for _, block := range []string{"(public)", "(inference)", "{$EDGE_DOMAIN}"} {
		for _, route := range caddyRoutes(caddyBlock(t, string(caddyfile), block)) {
			for _, path := range route.paths {
				ours := slices.ContainsFunc(registered, func(r string) bool { return strings.HasSuffix(r, " "+path) })
				if !strings.HasSuffix(path, "*") && !ours {
					proxied = append(proxied, path)
				}
			}
		}
	}
	require.NotEmpty(t, proxied)
	return proxied
}

// describedRoute is one operation of the description: its "METHOD /path", its path as written and its server, if it
// names one of its own.
type describedRoute struct {
	route, path, server string
}

func describedRoutes(t *testing.T, doc apiDoc) []describedRoute {
	t.Helper()
	var routes []describedRoute
	for path, item := range doc.Paths {
		var servers []struct {
			URL string `json:"url"`
		}
		if raw, ok := item["servers"]; ok {
			require.NoError(t, json.Unmarshal(raw, &servers))
			require.Len(t, servers, 1, path)
		}
		for method := range item {
			if method == "servers" {
				continue
			}
			r := describedRoute{route: strings.ToUpper(method) + " " + unnamed(path), path: path}
			if len(servers) > 0 {
				r.server = servers[0].URL
			}
			routes = append(routes, r)
		}
	}
	return routes
}

// docs/openapi.json describes exactly the routes that exist. Behind the edge: every route the identity and the sales
// service register, method and path, and every path the edge hands to the gateway. Outside it, under a server of their
// own: every route the coin payment and bonus services register, but the ones notDescribed names. A route added to a
// service without a description fails here, whatever prefix the edge already forwards.
func TestAPIDescriptionListsTheRoutes(t *testing.T) {
	t.Parallel()
	doc, _ := readAPIDoc(t)
	internal := func(pkg string) string { return filepath.Join("..", "..", "internal", pkg) }
	router := func(pkg string) string { return filepath.Join("..", "..", "router", pkg) }
	behindEdge := slices.Concat(goRoutes(t, "."), goRoutes(t, router("enclave")), goRoutes(t, router("keys")),
		goRoutes(t, internal("sales")))
	outside := map[string][]string{
		"https://pay.sealedin.ai":   goRoutes(t, internal("coinpay")),
		"https://bonus.sealedin.ai": goRoutes(t, internal("bonus")),
	}
	proxied := proxiedPaths(t, behindEdge)
	var described []string
	for _, d := range describedRoutes(t, doc) {
		switch {
		case d.server != "":
			require.Contains(t, outside[d.server], d.route, "%s names a server that does not register it", d.route)
		case slices.Contains(proxied, d.path):
		default:
			require.Contains(t, behindEdge, d.route, "described, but no service registers it")
		}
		described = append(described, d.route)
	}
	for _, route := range behindEdge {
		require.Contains(t, described, route, "registered, but docs/openapi.json does not describe it")
	}
	for server, routes := range outside {
		for _, route := range routes {
			if !slices.Contains(notDescribed(), route) {
				require.Contains(t, described, route, "%s registers it, but docs/openapi.json does not describe it", server)
			}
		}
	}
	for _, route := range notDescribed() {
		require.NotContains(t, described, route, "described after all: take it off the exemptions")
		require.Contains(t, slices.Concat(outside["https://pay.sealedin.ai"], outside["https://bonus.sealedin.ai"]), route,
			"an exemption for a route nobody registers")
	}
	for _, path := range proxied {
		require.Contains(t, doc.Paths, path, "the edge routes it, but docs/openapi.json does not describe it")
	}
}

// notDescribed is the routes outside the edge that the description leaves out on purpose: no client calls them. A
// browser is sent to the two of the bonus flow by a redirect, the payment processor calls the callback, and the
// preflight is the browser's own.
func notDescribed() []string {
	return []string{"GET /x/start", "GET /x/callback", "GET /pay/callback", "OPTIONS /pay/"}
}

// jsonFields is the JSON name of each field of a struct, embedded structs included, with the type a description
// gives a value of its Go kind.
func jsonFields(t *testing.T, typ reflect.Type) map[string]string {
	t.Helper()
	fields := map[string]string{}
	for field := range typ.Fields() {
		if field.Anonymous {
			maps.Copy(fields, jsonFields(t, field.Type))
			continue
		}
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		fields[name] = schemaType(t, field.Type)
	}
	return fields
}

// schemaType is the OpenAPI type of a Go type's JSON form.
func schemaType(t *testing.T, typ reflect.Type) string {
	t.Helper()
	switch typ.Kind() { //nolint:exhaustive // the kinds a reply is built from; any other fails below
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "integer"
	case reflect.Float32, reflect.Float64:
		return "number"
	case reflect.Slice, reflect.Array:
		return "array"
	case reflect.Struct, reflect.Map:
		return "object"
	case reflect.Pointer:
		return schemaType(t, typ.Elem())
	default:
		require.Failf(t, "no schema type", "%s", typ)
		return ""
	}
}

// The Catalog schema names exactly the fields the reply carries, each with the type its Go field encodes to, at every
// level: a field added to the Go types without its description, described without existing, or changed from a number
// to a string, fails here.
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
		described := map[string]string{}
		for key, prop := range props {
			var schema struct {
				Type string `json:"type"`
			}
			require.NoError(t, json.Unmarshal(prop, &schema))
			described[key] = schema.Type
		}
		require.Equal(t, jsonFields(t, typ), described, typ.Name())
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
	buy := doc.Paths["/v1/keys/buy"]["post"]
	require.Equal(t, gateway.MeasuredLimits().MinPurchaseUSD, at(t, buy, "x-payment-info", "price", "min"))
	require.Nil(t, at(t, buy, "x-payment-info", "price", "max"), "a purchase has no maximum")

	amount := doc.Components.Schemas["BuyRequest"]
	require.InDelta(t, limits.MinPurchaseUSD, at(t, amount, "properties", "amount_usd", "minimum"), 0)
	require.Nil(t, at(t, amount, "properties", "amount_usd", "maximum"))

	issue := doc.Paths["/v1/keys"]["post"]
	body := []string{"requestBody", "content", "application/json", "schema", "properties"}
	require.InDelta(t, keys.MaxBudgetUSD, at(t, issue, append(body, "max_budget_usd", "maximum")...), 0)
	require.InDelta(t, keys.MaxRPMLimit, at(t, issue, append(body, "rpm_limit", "maximum")...), 0)
}

// at is the value under a path of object keys.
func at(t *testing.T, raw json.RawMessage, path ...string) any {
	t.Helper()
	var value any
	require.NoError(t, json.Unmarshal(raw, &value))
	for _, key := range path {
		object, ok := value.(map[string]any)
		require.True(t, ok, "nothing at %s", key)
		value = object[key]
	}
	return value
}

// The work behind an operator route ends before the listener would cut its reply off.
func TestOperatorReplyBudgetIsUnderTheWriteTimeout(t *testing.T) {
	t.Parallel()
	require.Less(t, limits.OperatorReply, writeTimeout)
	require.Less(t, limits.OperatorReply, gatewayTimeout, "the budget, not the client's timeout, ends a slow call")
}
