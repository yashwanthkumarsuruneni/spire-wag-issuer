// A Workload Identity Provider (WIP) that mints Workload Authorization Grants
// (draft-carleton-workload-authz-grant-02), using SPIRE for attestation.
//
//   agent --(mTLS, X.509-SVID from SPIRE)--> WIP /wag  -> signed WAG JWT
//   AS    --(HTTPS)--------------------------> WIP /.well-known/jwks.json
//
// A reference implementation for experimenting with the draft, exercised by
// the end-to-end test in e2e/. Not production code: see README.md.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

const (
	issuer = "https://agents.acme.example" // WAG `iss`; must be https and match the AS's WIP registration
	wagTTL = 2 * time.Minute               // WAGs are meant to be short-lived
)

var (
	trustDomain = spiffeid.RequireTrustDomainFromString("acme.example")

	// Only mint WAGs for authorization servers that have registered this WIP.
	// Otherwise any agent could get a token aimed at any AS.
	allowedAudiences = map[string]bool{
		"https://as.saas-vendor.example": true,
	}
)

// agentPathPrefix is the SPIFFE ID path reserved for agents. SPIRE registration
// entries give each agent spiffe://acme.example/agent/<id>, where <id> is
// assigned once when the platform creates the agent (e.g. a UUID). Selectors
// (namespace, service account, ...) live on the entry, not in the ID, so moving
// or renaming the pod does not change the agent's identity.
const agentPathPrefix = "/agent/"

// agentIDFor decides whether a SPIFFE ID belongs to an agent, and which
// immutable Agent Identifier (`sub`) to put in its WAG.
func agentIDFor(id spiffeid.ID) (sub string, ok bool) {
	if !id.MemberOf(trustDomain) { // mTLS already enforces this; re-check so this function is safe on its own
		return "", false // an ID from another (e.g. federated) trust domain is never one of our agents
	}
	rest, found := strings.CutPrefix(id.Path(), agentPathPrefix) // "/agent/7f3a..." -> "7f3a..."; found=false for any other path
	if !found { // not under /agent/: the issuer itself, ordinary services, etc.
		return "", false // refuse, so only agents can obtain WAGs
	}
	if rest == "" || strings.Contains(rest, "/") { // require exactly one segment: reject "/agent/" and "/agent/x/y"
		return "", false // ambiguous IDs could let two workloads map to look-alike subs
	}
	// Use the full SPIFFE ID as sub. The trust domain namespaces it, so it stays
	// unique even across WIPs (given one trust domain per issuer), and the
	// /agent/<id> shape keeps it immutable and never reassigned (Section 4).
	return id.String(), true
}

func main() {
	ctx := context.Background()

	// 1. Get this WIP's own X.509-SVID from the local SPIRE agent. go-spiffe
	//    rotates it automatically.
	source, err := workloadapi.NewX509Source(ctx)
	if err != nil {
		log.Fatalf("workload API: %v", err)
	}
	defer source.Close()

	// 2. WAG signing key. A real deployment would use a KMS/HSM and rotate
	//    keys, keeping old ones in the JWKS until issued WAGs have expired.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk := jose.JSONWebKey{Key: key, KeyID: randHex(8), Algorithm: string(jose.ES256), Use: "sig"}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: jwk},
		(&jose.SignerOptions{}).WithType("oauth-wag+jwt"), // required `typ` header
	)
	if err != nil {
		log.Fatal(err)
	}

	// 3. Internal endpoint: agents authenticate with their SVID over mTLS.
	//    SPIRE has already attested them, so the peer certificate *is* the proof.
	internal := http.NewServeMux()
	internal.HandleFunc("POST /wag", func(w http.ResponseWriter, r *http.Request) {
		peerID, err := x509svid.IDFromCert(r.TLS.PeerCertificates[0])
		if err != nil {
			http.Error(w, "no SPIFFE ID", http.StatusUnauthorized)
			return
		}
		sub, ok := agentIDFor(peerID)
		if !ok {
			http.Error(w, "not an agent", http.StatusForbidden)
			return
		}
		aud := r.FormValue("audience")
		if !allowedAudiences[aud] {
			http.Error(w, "audience not allowed", http.StatusForbidden)
			return
		}

		now := time.Now()
		claims := jwt.Claims{
			Issuer:   issuer,
			Subject:  sub,
			Audience: jwt.Audience{aud},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(wagTTL)),
			ID:       randHex(16), // jti, so the AS can detect replay
		}
		extra := map[string]any{}
		if s := r.FormValue("scope"); s != "" {
			extra["scope"] = s // a request only; the AS decides what to grant
		}
		wag, err := jwt.Signed(signer).Claims(claims).Claims(extra).Serialize()
		if err != nil {
			http.Error(w, "sign failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/oauth-wag+jwt")
		w.Write([]byte(wag))
	})
	srv := &http.Server{
		Addr:      ":8443",
		Handler:   internal,
		TLSConfig: tlsconfig.MTLSServerConfig(source, source, tlsconfig.AuthorizeMemberOf(trustDomain)),
	}
	go func() { log.Fatal(srv.ListenAndServeTLS("", "")) }()

	// 4. Public endpoint: the AS fetches keys from here (configured in its WIP
	//    registration). Put it behind normal web-PKI TLS at `issuer`.
	public := http.NewServeMux()
	public.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/jwk-set+json")
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk.Public()}})
	})
	log.Fatal(http.ListenAndServe(":8080", public))
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
