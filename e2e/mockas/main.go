// mockas is a minimal OAuth Authorization Server that accepts Workload
// Authorization Grants, following the checks in
// draft-carleton-workload-authz-grant-02 Section 6.1, and issues JWT access
// tokens (RFC 9068) bound to one resource (RFC 8707). Test use only.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	asIssuer      = "https://as.saas-vendor.example"
	tokenEndpoint = asIssuer + "/token"
	jwtBearer     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	wagType       = "oauth-wag+jwt"
	atType        = "at+jwt" // RFC 9068 JWT access token
	atTTL         = 5 * time.Minute
)

// wipRegistration is the one-time, per-platform trust configuration. It is
// not a client registration: no client_id, no per-agent entry.
type wipRegistration struct {
	jwksURL string
}

var registrations = map[string]wipRegistration{
	"https://agents.acme.example": {jwksURL: "http://127.0.0.1:8080/.well-known/jwks.json"},
}

// AS-side policy: (WIP issuer | agent) -> resource -> scopes it may receive.
// Resources are the MCP servers' identifiers (RFC 8707 resource indicators).
var policy = map[string]map[string][]string{
	"https://agents.acme.example|spiffe://acme.example/agent/7f3a9c": {
		"https://mcp-tickets.internal": {"tools:read", "tools:call"},
		"https://mcp-billing.internal": {"tools:read"}, // read-only on billing
	},
}

// Resources this AS knows about at all; anything else is invalid_target.
var knownResources = map[string]bool{
	"https://mcp-tickets.internal": true,
	"https://mcp-billing.internal": true,
}

var (
	seenMu sync.Mutex
	seen   = map[string]time.Time{} // iss|jti -> exp, for replay detection

	atKey    jose.JSONWebKey // the AS's own signing key for access tokens
	atSigner jose.Signer
)

func main() {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	atKey = jose.JSONWebKey{Key: key, KeyID: "as-" + randHex(4), Algorithm: string(jose.ES256), Use: "sig"}
	var err error
	atSigner, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: atKey},
		(&jose.SignerOptions{}).WithType(atType))
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("POST /token", token)
	// MCP servers verify access tokens with these keys.
	http.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/jwk-set+json")
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{atKey.Public()}})
	})
	log.Println("mock AS listening on :9090")
	log.Fatal(http.ListenAndServe(":9090", nil))
}

func token(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("grant_type") != jwtBearer {
		oauthErr(w, "unsupported_grant_type", "only jwt-bearer is accepted")
		return
	}
	// The resource decides the access token's audience. Require it, so no
	// token is ever valid at every MCP server.
	resource := r.FormValue("resource")
	if resource == "" {
		oauthErr(w, "invalid_target", "resource is required")
		return
	}
	if !knownResources[resource] {
		oauthErr(w, "invalid_target", "unknown resource "+resource)
		return
	}
	tok, err := jwt.ParseSigned(r.FormValue("assertion"), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		oauthErr(w, "invalid_grant", "malformed assertion")
		return
	}
	// 1. typ must be oauth-wag+jwt, so other JWTs (e.g. JWT-SVIDs, ID tokens)
	//    can't be replayed here as WAGs.
	if typ, _ := tok.Headers[0].ExtraHeaders[jose.HeaderType].(string); typ != wagType {
		oauthErr(w, "invalid_grant", "typ is "+quote(typ)+", want "+wagType)
		return
	}
	// 2. Match iss to exactly one registration. Reading claims unverified is
	//    fine here: we only use iss to pick which keys to verify with.
	var unverified jwt.Claims
	if err := tok.UnsafeClaimsWithoutVerification(&unverified); err != nil {
		oauthErr(w, "invalid_grant", "unreadable claims")
		return
	}
	reg, ok := registrations[unverified.Issuer]
	if !ok {
		oauthErr(w, "invalid_grant", "untrusted issuer; the AS administrator must register it")
		return
	}
	// 3. Verify only with keys configured for that registration.
	keys, err := fetchJWKS(reg.jwksURL)
	if err != nil {
		oauthErr(w, "invalid_grant", "cannot fetch issuer keys")
		return
	}
	var claims jwt.Claims
	var extra struct {
		Scope string `json:"scope"`
	}
	if err := tok.Claims(keys, &claims, &extra); err != nil {
		oauthErr(w, "invalid_grant", "bad signature")
		return
	}
	// 4. Standard claim checks; aud may be the AS issuer or token endpoint.
	err = claims.ValidateWithLeeway(jwt.Expected{
		Issuer:      unverified.Issuer,
		AnyAudience: jwt.Audience{asIssuer, tokenEndpoint},
		Time:        time.Now(),
	}, 30*time.Second)
	if err != nil {
		oauthErr(w, "invalid_grant", err.Error())
		return
	}
	if claims.Subject == "" || claims.ID == "" || claims.IssuedAt == nil || claims.Expiry == nil {
		oauthErr(w, "invalid_grant", "sub, jti, iat and exp are required")
		return
	}
	// 5. Replay: a jti may be used once, scoped to its issuer.
	if !firstUse(claims.Issuer+"|"+claims.ID, claims.Expiry.Time()) {
		oauthErr(w, "invalid_grant", "jti already used")
		return
	}
	// 6. AS policy for this agent *at this resource* decides what to grant;
	//    the WAG's scope is only a request. All requested scopes must be allowed.
	allowed := policy[claims.Issuer+"|"+claims.Subject][resource]
	requested := strings.Fields(extra.Scope)
	if len(requested) == 0 || !subset(requested, allowed) {
		oauthErr(w, "invalid_scope", "agent may not have "+quote(extra.Scope)+" at "+resource+"; the AS administrator must grant it")
		return
	}

	// 7. Issue a JWT access token whose aud is exactly one MCP server.
	now := time.Now()
	// Section 5: the AS "SHOULD NOT issue access tokens that outlive the
	// assertion by a significant period". Cap the token at the WAG's exp.
	exp := now.Add(atTTL)
	if wagExp := claims.Expiry.Time(); wagExp.Before(exp) {
		exp = wagExp
	}
	at, err := jwt.Signed(atSigner).Claims(jwt.Claims{
		Issuer:   asIssuer,
		Subject:  claims.Subject, // the agent, as named by the WIP
		Audience: jwt.Audience{resource},
		IssuedAt: jwt.NewNumericDate(now),
		Expiry:   jwt.NewNumericDate(exp),
		ID:       randHex(16),
	}).Claims(map[string]any{
		"scope": strings.Join(requested, " "),
		// RFC 9068 requires client_id, but WAG has no client and says
		// client_id "has no meaning". We put the WIP issuer here as a stand-in.
		"client_id": claims.Issuer,
	}).Serialize()
	if err != nil {
		oauthErr(w, "server_error", "cannot sign access token")
		return
	}
	log.Printf("issued token: sub=%s aud=%s scope=%v", claims.Subject, resource, requested)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{ // no refresh_token, per the draft
		"access_token": at,
		"token_type":   "Bearer",
		"expires_in":   int(time.Until(exp).Seconds()),
		"scope":        strings.Join(requested, " "),
	})
}

func fetchJWKS(url string) (*jose.JSONWebKeySet, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var set jose.JSONWebKeySet
	return &set, json.NewDecoder(resp.Body).Decode(&set)
}

func firstUse(key string, exp time.Time) bool {
	seenMu.Lock()
	defer seenMu.Unlock()
	for k, e := range seen { // drop expired entries
		if time.Now().After(e) {
			delete(seen, k)
		}
	}
	if _, dup := seen[key]; dup {
		return false
	}
	seen[key] = exp
	return true
}

// subset reports whether every requested scope is in allowed.
func subset(requested, allowed []string) bool {
	for _, s := range requested {
		found := false
		for _, a := range allowed {
			if s == a {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func oauthErr(w http.ResponseWriter, code, desc string) {
	log.Printf("rejected: %s: %s", code, desc)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}

func quote(s string) string { return `"` + s + `"` }

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
