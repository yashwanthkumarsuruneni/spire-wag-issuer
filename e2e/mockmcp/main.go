// mockmcp is a stand-in MCP server acting as an OAuth resource server. It
// speaks just enough JSON-RPC (tools/list, tools/call) to show authorization:
// it accepts only JWT access tokens (RFC 9068) from the mock AS whose `aud`
// is this server's own resource identifier. Test use only.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	asIssuer = "https://as.saas-vendor.example"               // the only AS this server trusts
	asJWKS   = "http://127.0.0.1:9090/.well-known/jwks.json" // where that AS publishes its keys (HTTPS + internal CA in real life)
)

var (
	name = flag.String("name", "", "server name, e.g. tickets")
	// The resource identifier is a name, not necessarily the network address:
	// tokens must carry it in `aud`, which is what keeps MCP servers apart.
	resource = flag.String("resource", "", "this server's resource identifier (RFC 8707)")
	addr     = flag.String("addr", "", "listen address")
)

// Each JSON-RPC method needs one scope in the access token.
var methodScope = map[string]string{
	"tools/list": "tools:read",
	"tools/call": "tools:call",
}

func main() {
	flag.Parse()
	// RFC 9728 Protected Resource Metadata: tells clients which AS to get a token from.
	http.HandleFunc("GET /.well-known/oauth-protected-resource", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"resource":                 *resource,
			"authorization_servers":    []string{asIssuer},
			"scopes_supported":         []string{"tools:read", "tools:call"},
			"bearer_methods_supported": []string{"header"},
		})
	})
	http.HandleFunc("POST /mcp", handleMCP)
	log.Printf("mock MCP %q (%s) listening on %s", *name, *resource, *addr)
	log.Fatal(http.ListenAndServe(*addr, nil))
}

func handleMCP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad JSON-RPC request", http.StatusBadRequest)
		return
	}
	scopes, err := authenticate(r)
	if err != nil {
		unauthorized(w, err)
		return
	}
	need, ok := methodScope[req.Method]
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": req.ID,
			"error": map[string]any{"code": -32601, "message": "method not found"}})
		return
	}
	if !slices.Contains(scopes, need) { // valid token, but not allowed to do this
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="insufficient_scope", scope=%q`, need))
		http.Error(w, "insufficient_scope: "+req.Method+" needs "+need, http.StatusForbidden)
		return
	}
	var result any
	switch req.Method {
	case "tools/list":
		result = map[string]any{"tools": []map[string]string{{"name": *name + "_search"}}}
	case "tools/call":
		result = map[string]any{"content": []map[string]string{{"type": "text", "text": "ok from " + *name}}}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}

// authenticate validates the bearer token and returns its scopes.
func authenticate(r *http.Request) ([]string, error) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return nil, errNoToken
	}
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, errors.New("malformed token")
	}
	// Only JWT access tokens. A WAG, JWT-SVID or ID token is refused even if
	// some trusted key signed it.
	if typ, _ := tok.Headers[0].ExtraHeaders[jose.HeaderType].(string); typ != "at+jwt" {
		return nil, fmt.Errorf("typ is %q, want at+jwt", typ)
	}
	keys, err := fetchJWKS() // a real server would cache these and refresh on unknown kid
	if err != nil {
		return nil, errors.New("cannot fetch AS keys")
	}
	var claims jwt.Claims
	var extra struct {
		Scope string `json:"scope"`
	}
	if err := tok.Claims(keys, &claims, &extra); err != nil {
		return nil, errors.New("bad signature")
	}
	// aud must be *this* server, so a token minted for another MCP server fails here.
	err = claims.ValidateWithLeeway(jwt.Expected{
		Issuer:      asIssuer,
		AnyAudience: jwt.Audience{*resource},
		Time:        time.Now(),
	}, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("token not for %s: %v", *resource, err)
	}
	return strings.Fields(extra.Scope), nil
}

var errNoToken = errors.New("missing bearer token")

// unauthorized sends 401 with a pointer to the resource metadata, so a client
// can discover which AS to use (the MCP authorization flow starts this way).
func unauthorized(w http.ResponseWriter, err error) {
	h := fmt.Sprintf(`Bearer resource_metadata=%q`, *resource+"/.well-known/oauth-protected-resource")
	if !errors.Is(err, errNoToken) { // RFC 6750: no error code when no token was sent
		h += fmt.Sprintf(`, error="invalid_token", error_description=%q`, err.Error())
	}
	w.Header().Set("WWW-Authenticate", h)
	log.Printf("401: %v", err)
	http.Error(w, err.Error(), http.StatusUnauthorized)
}

func fetchJWKS() (*jose.JSONWebKeySet, error) {
	resp, err := http.Get(asJWKS)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var set jose.JSONWebKeySet
	return &set, json.NewDecoder(resp.Body).Decode(&set)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
