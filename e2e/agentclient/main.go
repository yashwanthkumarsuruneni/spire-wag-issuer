// agentclient plays the agent workload: it gets its SVID from SPIRE, asks the
// WIP for WAGs, exchanges them at the mock AS for per-MCP-server access
// tokens, and calls two mock MCP servers. It also runs negative tests.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

const (
	wipURL   = "https://127.0.0.1:8443/wag"
	asToken  = "http://127.0.0.1:9090/token"
	asIssuer = "https://as.saas-vendor.example"

	tickets = "https://mcp-tickets.internal" // resource identifiers of the MCP servers
	billing = "https://mcp-billing.internal"
)

// Where each MCP server actually listens. Identifier and address differ on
// purpose: the identifier is what goes in the token's aud.
var mcpEndpoint = map[string]string{
	tickets: "http://127.0.0.1:7001/mcp",
	billing: "http://127.0.0.1:7002/mcp",
}

var (
	failed bool
	wip    *http.Client // mTLS client to the WIP
)

func main() {
	mode := flag.String("mode", "agent", "agent | nonagent")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := workloadapi.New(ctx)
	must(err)
	defer client.Close()
	source, err := workloadapi.NewX509Source(ctx, workloadapi.WithClient(client))
	must(err)
	defer source.Close()
	svid, _ := source.GetX509SVID()
	fmt.Println("my SPIFFE ID:", svid.ID)

	// mTLS to the WIP, and only to the WIP's own SPIFFE ID.
	wip = &http.Client{Transport: &http.Transport{TLSClientConfig: tlsconfig.MTLSClientConfig(
		source, source, tlsconfig.AuthorizeID(spiffeid.RequireFromString("spiffe://acme.example/wag-issuer")))}}

	if *mode == "nonagent" {
		code, body := getWAG(asIssuer, "tools:read")
		expect("non-agent workload is refused a WAG", code == 403, code, body)
		finish()
	}

	fmt.Println("-- WAG -> access token")
	code, wag := getWAG(asIssuer, "tools:read tools:call")
	expect("agent gets a WAG", code == 200, code, wag)
	printJWT("WAG", wag)
	sub := jwtClaims(wag).Sub
	expect("WAG sub is the agent's full SPIFFE ID (trust domain kept)", sub == svid.ID.String(), code, "sub="+sub)

	code, body := exchange(wag, tickets)
	ticketsTok := field(body, "access_token")
	expect("AS issues an access token for the tickets MCP server", code == 200 && ticketsTok != "" && !strings.Contains(body, "refresh_token"), code, body)
	printJWT("access token", ticketsTok)
	wagExp, atExp := jwtClaims(wag).Exp, jwtClaims(ticketsTok).Exp
	expect("access token does not outlive the WAG", atExp > 0 && atExp <= wagExp, code,
		fmt.Sprintf("WAG exp=%d, access token exp=%d", wagExp, atExp))

	code, body = exchange(wag, tickets)
	expect("AS rejects a replayed WAG (same jti)", code == 400 && strings.Contains(body, "jti already used"), code, body)

	_, wag = getWAG(asIssuer, "tools:call")
	code, body = exchange(wag, billing)
	expect("AS refuses tools:call on billing (policy is read-only)", code == 400 && strings.Contains(body, "invalid_scope"), code, body)

	_, wag = getWAG(asIssuer, "tools:read")
	code, body = exchange(wag, "https://mcp-hr.internal")
	expect("AS refuses an unknown resource", code == 400 && strings.Contains(body, "invalid_target"), code, body)

	code, body = getWAG("https://evil.example", "tools:read")
	expect("WIP refuses an unlisted audience", code == 403, code, body)

	jsvid, err := client.FetchJWTSVID(ctx, jwtsvid.Params{Audience: asIssuer})
	must(err)
	code, body = exchange(jsvid.Marshal(), tickets)
	expect("AS rejects a raw JWT-SVID (typ is not oauth-wag+jwt)", code == 400 && strings.Contains(body, "invalid_grant"), code, body)

	fmt.Println("-- access token -> MCP servers")
	code, body, hdr := callMCP(tickets, "", "tools/list")
	expect("tickets MCP: no token -> 401 pointing to resource metadata", code == 401 && strings.Contains(hdr, "resource_metadata="), code, hdr)

	code, body, _ = callMCP(tickets, ticketsTok, "tools/list")
	expect("tickets MCP: tools/list with tickets token", code == 200 && strings.Contains(body, "tickets_search"), code, body)

	code, body, _ = callMCP(tickets, ticketsTok, "tools/call")
	expect("tickets MCP: tools/call with tickets token", code == 200 && strings.Contains(body, "ok from tickets"), code, body)

	code, body, _ = callMCP(billing, ticketsTok, "tools/list")
	expect("billing MCP rejects the tickets token (wrong aud)", code == 401 && strings.Contains(body, "aud"), code, body)

	_, wag = getWAG(asIssuer, "tools:read")
	code, body = exchange(wag, billing)
	billingTok := field(body, "access_token")
	expect("AS issues a read-only token for billing", code == 200 && billingTok != "", code, body)

	code, body, _ = callMCP(billing, billingTok, "tools/list")
	expect("billing MCP: tools/list with billing token", code == 200 && strings.Contains(body, "billing_search"), code, body)

	code, body, hdr = callMCP(billing, billingTok, "tools/call")
	expect("billing MCP: tools/call refused (insufficient_scope)", code == 403 && strings.Contains(hdr, "insufficient_scope"), code, body)

	_, wag = getWAG(asIssuer, "tools:read")
	code, body, _ = callMCP(tickets, wag, "tools/list")
	expect("tickets MCP rejects a WAG used as a bearer token (typ)", code == 401 && strings.Contains(body, "at+jwt"), code, body)

	finish()
}

// getWAG asks the WIP (over mTLS) for a WAG addressed to aud.
func getWAG(aud, scope string) (int, string) {
	return post(wip, wipURL, url.Values{"audience": {aud}, "scope": {scope}})
}

// exchange presents a WAG at the AS token endpoint for one resource.
func exchange(assertion, resource string) (int, string) {
	return post(http.DefaultClient, asToken, url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
		"resource":   {resource},
	})
}

// callMCP sends a JSON-RPC request to an MCP server; returns status, body and WWW-Authenticate.
func callMCP(resource, token, method string) (int, string, string) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method})
	req, _ := http.NewRequest("POST", mcpEndpoint[resource], bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error(), ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b)), resp.Header.Get("WWW-Authenticate")
}

func post(c *http.Client, u string, form url.Values) (int, string) {
	resp, err := c.PostForm(u, form)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}

func field(jsonBody, key string) string {
	var m map[string]any
	json.Unmarshal([]byte(jsonBody), &m)
	s, _ := m[key].(string)
	return s
}

func printJWT(label, tok string) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return
	}
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	fmt.Printf("  %s header: %s\n  %s claims: %s\n", label, h, label, c)
}

type basicClaims struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
}

// jwtClaims reads sub and exp without verifying (display and test checks only).
func jwtClaims(tok string) basicClaims {
	var claims basicClaims
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return claims
	}
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	json.Unmarshal(c, &claims)
	return claims
}

func expect(name string, ok bool, code int, body string) {
	mark := "PASS"
	if !ok {
		mark, failed = "FAIL", true
	}
	if len(body) > 140 {
		body = body[:140] + "..."
	}
	fmt.Printf("[%s] %s (HTTP %d) %s\n", mark, name, code, body)
}

func finish() {
	if failed {
		os.Exit(1)
	}
	os.Exit(0)
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
