# Middleware `oauth2_introspection`

Reference for the kind in `src/middleware/oauth2_introspection.rs`, with the bounded call to the authorization server in `src/middleware/idp.rs`, the redacted secret type in `src/middleware/secret.rs` and the `401` writer in `src/middleware/challenge.rs`. The model it plugs into is in `docs/architecture.md` (`### Middlewares`, rule 4).

Asks an OAuth 2.0 authorization server whether the bearer token of a request is active, using token introspection (RFC 7662). Active tokens that meet the stage's requirements go on. Others get `401` or `403`. **An authorization server that fails closes the door.** The tokens, their lifetime and their revocation live in the authorization server. podgate only asks. This is Traefik Hub only; Caddy has no equivalent.

```json
{
  "name": "introspect",
  "type": "oauth2_introspection",
  "address": "https://idp.internal/oauth2/introspect",
  "transport": "idp-tls",
  "client_id": "podgate",
  "client_secret": "…",
  "token_type_hint": "access_token",
  "required_scopes": ["api.read"],
  "audience": "https://api.example.com",
  "forward_claims": { "sub": "x-user" },
  "cache_secs": 30,
  "timeout_ms": 2000,
  "max_concurrent": 64
}
```

| Field | Meaning |
|---|---|
| `address` | Required. The introspection endpoint. An absolute `http://` or `https://` URL whose host is an IP literal or a host name, at most 512 bytes, no credentials, no `h2c://`, a path of printable ASCII. A query string is allowed and sent as written. Fixed configuration, never derived from the request. |
| `transport` | Name of a `servers_transport` of the app. It holds the CA, SNI and client certificate of an `https://` address. The call is always HTTP/1.1. A transport with TLS options on an `http://` address is `invalid_middleware`. An undeclared name is `unknown_transport`. |
| `client_id` | Optional. The client id of podgate at the authorization server. Not empty, at most 512 bytes, no control character. |
| `client_secret` | Optional. Needs `client_id`, otherwise `invalid_middleware`. Not empty, at most 2048 bytes, no control character. With it the call authenticates with HTTP Basic. Debug output and explain show `[redacted]`. |
| `token_type_hint` | Optional. `access_token` or `refresh_token`. Sent as the form field of the same name. Any other value is `invalid_middleware`. |
| `required_scopes` | Default none. At most 64 scopes, each not empty, at most 512 bytes, with no whitespace and no control character. |
| `audience` | Optional. A value the answer's `aud` must hold. Not empty, at most 512 bytes, no control character. |
| `forward_claims` | Default none. Claim name to the request header it is copied into. Same rules as `forward_claims` of `jwt_auth` (`docs/ref/mw-jwt.md`). |
| `cache_secs` | Default 0, which turns the cache off. At most 3600. |
| `timeout_ms` | One bound for connecting, sending and reading the whole answer. Default 2000, 1 to 10000. A call also never outlives the process's `REQUEST_TIMEOUT_SECS`. |
| `max_concurrent` | Calls in flight at once for this middleware. Default 64, 1 to 4096. |

Unknown fields are `invalid_middleware`. A setting is never ignored. A tenant whose `max_buffer_bytes` could never hold one call is `invalid_middleware` too (see Bounds and safety).

## The call

```
POST /oauth2/introspect HTTP/1.1
Host: idp.internal
Connection: close
Accept: application/json
Authorization: Basic <base64(client_id:client_secret)>
Content-Type: application/x-www-form-urlencoded
Content-Length: <n>

token=<token>&token_type_hint=access_token
```

The token comes only from `Authorization: Bearer`. The scheme is matched case-insensitively. The request must carry exactly one `Authorization` header with exactly one token. The token is at most 4096 bytes and has no whitespace. Anything else counts as no token. The query string, cookies and form bodies are never read for a token.

The form and the client authentication follow the fields set.

| `client_id` | `client_secret` | Sent |
|---|---|---|
| absent | absent | `token` and the hint only. No `Authorization` header. |
| set | absent | `client_id` as a form field. No `Authorization` header. |
| set | set | HTTP Basic with the form-encoded id and secret (RFC 6749 section 2.3.1). No `client_id` in the form. |

`token_type_hint` is sent only when set. Fields are form-encoded.

## What comes back

The answer must be `200` with a JSON object body that has a boolean `active`. A body over 64 KiB, a head over the client's limits or an answer that is not clean HTTP/1.1 is a failure. The checks run in this order.

| Condition | The client gets |
|---|---|
| No token (see above) | `401` |
| `active` is `false` | `401` |
| `exp` is a number at or before now (seconds since the epoch, fractions allowed) | `401` |
| `audience` is set and `aud` neither equals it as a string nor lists it in an array of strings | `401` |
| A `required_scopes` entry is missing from `scope` | `403` |
| All checks pass | the request continues |

`scope` is read as a string and split on single spaces. A missing or non-string `scope` holds no scopes, so any `required_scopes` entry refuses. An `exp` that is not a number is ignored.

A `401` is `{"error":"unauthorized"}` with `WWW-Authenticate: Bearer realm="podgate", error="invalid_token"`, `content-type: application/json` and `cache-control: no-store`. The body never says which check failed. A `403` is `{"error":"forbidden"}` and carries no challenge.

### Claims

On success the whole introspection answer is the request's claims (`RequestCx::claims`). A stage placed after this one, such as `opa` (`docs/ref/mw-opa.md`), sees it as `input.claims`. It comes from the authorization server's answer, never from a request header.

`forward_claims` copies claims into request headers as `jwt_auth` does. A string, number or boolean is copied as text. Before anything else, every header named in `forward_claims` is removed from the client's request, so a client that sends `X-User: mallory` cannot have it survive, whether or not the call succeeds. `forward_claims` may not name `Authorization`, `Cookie` or `Host`, a header the connection or message framing owns, or a name two claims write. Those are `invalid_middleware`. The `Authorization` header itself goes on to the upstream unchanged.

The stage never lets the portal trust it as a login pin. The headers `forward_claims` writes count as identity headers, so a mirror never copies them.

## Cache

With `cache_secs` above 0, the answer for a token is kept until the earlier of `now + cache_secs` and the token's `exp`.

- The key is the SHA-256 of the token. The token is never stored.
- Only answers with `active: true` are kept. A refusal is asked again every time.
- There are at most 4096 entries per stage. A full cache first drops entries that have expired, then the entry that expires first.
- The requirements (`exp`, `audience`, `required_scopes`) are checked on every request, cached or not.
- The cache belongs to the stage's runtime. A push that leaves the declaration as it was keeps it. A push that changes the declaration starts an empty one.
- With the cache on, a token revoked at the authorization server stays accepted for up to `cache_secs`.

## Fail closed

Each of these answers `503 {"error":"authorizer unavailable"}` and the request never reaches the upstream.

- The upstream address policy refuses the address (`docs/ref/upstream-policy.md`, counted in `podgate_upstream_refused_total{tenant}`), or the host name does not resolve.
- No connection, or a timeout.
- An answer body over 64 KiB, or an answer that is not clean HTTP/1.1.
- A status other than `200`.
- A body that is not JSON, not an object, or an object whose `active` is missing or not a boolean.
- No free permit of `max_concurrent`, a tenant with no buffer budget, or a tenant buffer budget that is full right now. These also send `retry-after: 1` and are capacity refusals (auto-revert does not count them).

A `503` is never the code of a refusal, so an operator can tell a revoked token from an outage. There is no fail-open option.

## Bounds and safety

- **Where.** Only the address in the configuration. The exact IP is checked against the upstream address policy of the calling tenant on every call. The connection is never reused and a redirect is never followed.
- **Memory.** Before connecting, podgate charges the tenant's buffer budget the answer cap (64 KiB) plus the 48 KiB allowance of `forward_auth` (`docs/ref/mw-forward-auth.md`, Bounds and safety). A budget full right now answers `503` and nothing is dialled.
- **Time and concurrency.** `timeout_ms` covers connect, request and answer. One permit of `max_concurrent` is held for the call and survives a push that leaves the declaration as it was. A cache hit takes no permit and makes no call.
- **Secrets.** `client_secret` has no `Serialize`. Explain shows `client_authentication` as `client_secret_basic`, `client_id_in_body` or `none`, and never the secret. The call log line on failure names the app and the reason, not the token.
- **Order.** The chain runs before a revision, a tenant slot or a backend permit is taken. A refused request costs the tenant no in-flight slot and wakes no sleeping app.

## Plan and explain

In `POST /v1/snapshot/plan`, a change that accepts a token that was refused before, or accepts it for longer, is a posture change.

| Kind | When |
|---|---|
| `oauth2_introspection_removed` | The middleware is gone (or replaced by another kind). Tokens are no longer checked. |
| `oauth2_introspection_endpoint_changed` | The URL of `address` differs. Another authorization server decides which tokens are active. |
| `oauth2_introspection_requirements_loosened` | A scope of `required_scopes` is dropped, or `audience` was set and now differs or is gone. |
| `oauth2_introspection_cache_longer` | `cache_secs` grows. A revoked token stays accepted for longer. |
| `upstream_tls_verification_disabled` | The transport stops verifying the authorization server's certificate. |

A new scope, a new audience (when none was set) and a shorter cache list nothing. Explain shows `address`, `transport`, `client_id`, `client_authentication`, `token_type_hint`, `required_scopes`, `audience`, `forward_claims`, `cache_secs`, `timeout_ms` and `max_concurrent`.

## Access log reasons

| `reason` | Answer |
|---|---|
| `introspection_unauthorized` | `401` |
| `introspection_forbidden` | `403` |
| `introspection_unavailable` | `503` |
| `idp_saturated` | `503` with `retry-after: 1` |

## Metrics

None of its own. Address policy refusals count in `podgate_upstream_refused_total{tenant}`.

## Not here

No introspection through a request header or query parameter, no JWT-formatted introspection responses (RFC 9701), no mTLS or private key JWT client authentication (use `transport` for a client certificate to the server), no per-request scope derived from the path, no fail-open option.
