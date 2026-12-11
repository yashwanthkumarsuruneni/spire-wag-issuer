# spire-wag-issuer

A Workload Identity Provider (WIP) that turns [SPIFFE](https://spiffe.io) identities issued by SPIRE into OAuth
**Workload Authorization Grants** (WAG,
[draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/)),
plus an end-to-end test that runs it against a real SPIRE server and agent, a WAG-checking
authorization server, and two MCP servers.

> **Status.** WAG is an early individual Internet-Draft with no formal IETF standing, and it will change.
> This repo tracks **`-02`**. It's a reference implementation for exploring the draft, **not production code**:
> signing keys are generated at startup, replay state is in memory, and the authorization server and MCP
> servers are mocks.

## Why SPIRE in front of WAG?

WAG leaves out how a platform knows which agent is asking for a grant. If the platform launches
its agents itself, it already knows, and no attestation is needed. When agents run on shared infrastructure
(Kubernetes, VMs), the WIP is a separate service and can't tell which workload is calling.
SPIRE answers that question by attesting the workload, and the WIP turns the attested identity into a WAG.

```
┌──────────── platform (SPIFFE trust domain: acme.example) ─────────────┐
│  SPIRE agent ──attests──▶ agent workload                              │
│                           spiffe://acme.example/agent/7f3a9c          │
│                               │ ① mTLS POST /wag                      │
│  WIP (main.go) ◀──────────────┘                                       │
│    peer SPIFFE ID → agent check → audience allowlist → signs WAG ②    │
└───────┬───────────────────────────────────────────────────────────────┘
        │ /.well-known/jwks.json
        ▼
   Authorization server ◀── ③ jwt-bearer grant (WAG) + resource=<MCP server>
        └── ④ JWT access token, aud = that one MCP server ──▶ ⑤ MCP server
```

The authorization server never sees SPIFFE. It trusts only the WIP's `iss` and keys.

## Findings against `-02`

1. **SPIFFE IDs cover only half of Section 4's `sub` requirements.** Section 4 requires the Agent Identifier
   to be unique within its WIP, *opaque and immutable*, and never *reassigned to a different Agent*.
   - **Unique across issuers:** SPIFFE IDs handle this by design. The trust domain is part of the ID, so with
     one trust domain per issuer, two platforms can't issue the same `sub`.
   - **Immutable and never reassigned:** SPIFFE doesn't guarantee this. IDs like
     `spiffe://td/ns/<namespace>/sa/<service-account>` change when a namespace is renamed, and can pass to a
     different workload when a namespace is re-created.

   This WIP uses the **full SPIFFE ID as `sub`**, so the trust-domain namespacing carries through, and only
   accepts per-agent IDs assigned at creation (`spiffe://td/agent/<id>`), with placement kept in the SPIRE
   registration entry's selectors. See `agentIDFor` in [`main.go`](main.go).
2. **SPIRE can't issue WAGs directly.** SPIRE v1.16.0 signs JWT-SVIDs with a fixed `typ: JWT` and WIT-SVIDs
   with a fixed `typ: wit+jwt`
   ([source](https://github.com/spiffe/spire/blob/v1.16.0/pkg/server/ca/ca.go#L466)).
   The CredentialComposer plugin can change claims but not headers
   ([interface](https://github.com/spiffe/spire-plugin-sdk/blob/main/proto/spire/plugin/server/credentialcomposer/v1/credentialcomposer.proto)).
   WAG requires `typ: oauth-wag+jwt`, so a WIP has to sit in between. The test checks this: a real JWT-SVID is rejected.
3. **RFC 9068 requires `client_id`, while WAG has no client.** Section 5 "attaches no meaning to client_id",
   but an authorization server issuing [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT access tokens must
   include one. Putting the agent's `sub` there loses the platform scoping Section 4 requires. The mock
   authorization server uses the WIP's issuer as `client_id` and keeps the agent in `sub`.
4. **Access-token lifetime.** Section 5 says access tokens SHOULD NOT outlive the assertion. The mock
   authorization server caps each access token's `exp` at the WAG's, and the test checks it.

## What the end-to-end test checks

All in one Linux container: SPIRE v1.16.0 server and agent (join-token node attestation, Unix workload
attestation by UID), the WIP, the mock authorization server, two mock MCP servers (`tickets`, `billing`), and two test
workloads.

| # | Check | What it shows |
|---|---|---|
| 1 | An agent gets a WAG | mTLS with an X.509-SVID → signed WAG, `typ: oauth-wag+jwt` |
| 2 | The WAG's `sub` is the agent's full SPIFFE ID | Trust-domain namespacing carries through (finding 1) |
| 3 | The authorization server issues an access token for the tickets MCP server | Section 6.1 checks pass; JWT access token, `aud` = that MCP server, no refresh token |
| 4 | The access token doesn't outlive the WAG | Section 5 lifetime rule |
| 5 | A replayed WAG is rejected | `jti` replay detection |
| 6 | `tools:call` on billing is refused | Authorization-server policy is per agent *and* per resource; the WAG's `scope` is only a request |
| 7 | An unknown resource is refused | `invalid_target` |
| 8 | The WIP refuses an unlisted audience | The WIP only issues WAGs for authorization servers it's registered with |
| 9 | A raw JWT-SVID is rejected by the authorization server | `typ` separation (finding 2) |
| 10 | An MCP server answers a request with no token with 401 + `resource_metadata` | RFC 9728 discovery |
| 11–12 | The tickets MCP server accepts the tickets token | `tools/list`, `tools/call` |
| 13 | **The billing MCP server rejects the tickets token** | `aud` keeps MCP servers apart |
| 14–15 | The authorization server issues a read-only billing token, which works for `tools/list` | Per-resource scopes |
| 16 | …and is refused for `tools/call` | `insufficient_scope` |
| 17 | A WAG used directly as a bearer token at an MCP server is rejected | `typ` again: `oauth-wag+jwt` ≠ `at+jwt` |
| 18 | A non-agent workload (`spiffe://acme.example/ns/team-a/sa/billing`) is refused a WAG | `agentIDFor` policy (finding 1) |

The mock authorization server and the WIP were written by the same person. Passing shows the
design is consistent with one reading of `-02`, not that it works with independent implementations.

## Run it

Needs Go 1.26+ and Docker (or OrbStack, Colima and similar). Tested on arm64 (Apple Silicon). `setup.sh` also supports amd64, but that path hasn't been tested yet.

```sh
./e2e/setup.sh   # builds the Linux binaries, downloads SPIRE and verifies its checksum, into e2e/bin
docker run --rm -v "$PWD":/work:ro debian:bookworm-slim /work/e2e/run.sh
```

Expected: 18 `[PASS]` lines and exit code 0. SPIRE logs a few `No identity issued` errors while its
registration entries sync. These are expected.

## Layout

| Path | What it is |
|---|---|
| [`main.go`](main.go) | The WIP. mTLS (X.509-SVIDs) on `:8443` `POST /wag`, JWKS on `:8080` |
| [`e2e/mockas`](e2e/mockas/main.go) | Authorization server: Section 6.1 checks, `jti` replay, per-resource policy, RFC 9068 access tokens bound by RFC 8707 `resource` |
| [`e2e/mockmcp`](e2e/mockmcp/main.go) | MCP server as an OAuth resource server: `at+jwt` only, `aud` = itself, scope per method, RFC 9728 metadata |
| [`e2e/agentclient`](e2e/agentclient/main.go) | The agent workload and every check above |
| [`e2e/run.sh`](e2e/run.sh) | Starts SPIRE, registers workloads by UID, starts everything, runs the checks |
| [`e2e/conf`](e2e/conf) | SPIRE server and agent config |

## Not production-ready

- **Keys:** generated at startup. Use a KMS/HSM and rotate them, keeping old keys in the JWKS until WAGs signed with them have expired.
- **Replay state:** in memory, so it works for a single authorization-server instance only. Use a shared store with TTLs for more than one.
- **Transport:** the authorization server fetches keys over plain HTTP in the test. Use HTTPS (with your internal CA, if internal).
- **Bearer tokens:** WAGs and access tokens are bearer-only. Proof-of-possession is an open issue in the draft.
- **Attestation:** the test uses `unix:uid` selectors. On Kubernetes, use the `k8s` workload attestor.

## References

- [draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02) · [oauth.net/workload-authorization-grant](https://oauth.net/workload-authorization-grant/) · [draft repo and issues](https://github.com/pcarleton/draft-carleton-workload-authz-grant)
- [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) (JWT bearer grant) · [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) (resource indicators) · [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) (JWT access tokens) · [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) (protected resource metadata)
- [SPIFFE JWT-SVID spec](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) · [SPIRE](https://github.com/spiffe/spire)
- Libraries: [go-spiffe](https://github.com/spiffe/go-spiffe) · [go-jose](https://github.com/go-jose/go-jose)

## License

[Apache-2.0](LICENSE)
