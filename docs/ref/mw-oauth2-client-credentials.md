# Middleware `oauth2_client_credentials`

Reference for the kind in `src/middleware/oauth2_client_credentials.rs`, with the bounded call to the token endpoint in `src/middleware/idp.rs` (shared with `oauth2_introspection`), the redacted `Secret` in `src/middleware/secret.rs` and the `401` challenge in `src/middleware/challenge.rs`. The model it plugs into is in `docs/architecture.md` (`### Middlewares`, rule 4).

Gets an OAuth 2.0 access token with the client credentials grant (RFC 6749 section 4.4) and puts it on the request to the upstream as `Authorization: Bearer <token>`. It authenticates podgate, or the caller, **to the upstream**. It does not identify the user and sets no claims. A token endpoint that fails closes the door: the request never reaches the upstream.

```json
{
  "name": "upstream-token",
  "type": "oauth2_client_credentials",
  "token_url": "https://idp.internal/oauth2/token",
  "transport": "idp-tls",
  "mode": "gateway",
  "client_id": "podgate",
  "client_secret": "…",
  "scopes": ["orders.write"],
  "audience": null,
  "auth_method": "header",
  "timeout_ms": 2000,
  "max_concurrent": 16
}
```

| Field | Meaning |
|---|---|
| `token_url` | Required. The token endpoint: an absolute `http://` or `https://` URL of at most 512 bytes, parsed with the same rules as the `address` of `forward_auth` (`docs/ref/mw-forward-auth.md`). Fixed configuration: never derived from the request. |
| `mode` | Required. `gateway` or `client` (see below). |
| `client_id` | Required in `gateway` mode, forbidden in `client` mode. 1 to 512 bytes, no control character. |
| `client_secret` | Required in `gateway` mode, forbidden in `client` mode. 1 to 2048 bytes, no control character. Held as a `Secret`: `Debug` prints `[redacted]` and explain never shows it. |
| `scopes` | Default none. At most 64 scopes of 1 to 512 bytes, with no whitespace and no control character. Sent as one space-joined `scope` field when the list is not empty. |
| `audience` | Default none. 1 to 512 bytes, no control character. Sent as the `audience` field when set. |
| `auth_method` | `header` (default) or `body`. See "The token request". There is no auto-detection. |
| `transport` | Name of a `servers_transport` of the app: CA, SNI and client certificate of an `https://` `token_url`. A transport with TLS options on an `http://` URL is `invalid_middleware`. An undeclared name is `unknown_transport`. |
| `timeout_ms` | One bound for the whole call. Default 2000, 1 to 10000. |
| `max_concurrent` | Token requests in flight at once for this middleware. Default 16, 1 to 4096. |

Unknown fields are `invalid_middleware`: a setting is never ignored.

## Modes

**`gateway`.** podgate is the client. It holds one token for the stage. A request that finds no token, or a token with less than 30 seconds of life left, fetches a new one. Concurrent requests wait on that one fetch. Every request then goes to the upstream with `Authorization: Bearer <token>`, which replaces any `Authorization` header the client sent. The client's own value never reaches the upstream.

**`client`.** The caller is the client. It sends `Authorization: Basic base64(id:secret)`. podgate exchanges those credentials for a token and forwards the request with `Authorization: Bearer <token>` in place of the Basic header. Tokens are kept per credentials, keyed by the SHA-256 of `id:secret`, at most 1024 of them. A token is kept until 30 seconds before it expires, so a nearly stale token is fetched again. When the cache is full, expired entries go first, then the entry that expires soonest. The `id` and `secret` are form-decoded the way RFC 6749 section 2.3.1 describes (`+` is a space and `%XX` is a byte) before they are sent on.

## The token request

```
POST /oauth2/token HTTP/1.1
Host: idp.internal
Connection: close
Accept: application/json
Authorization: Basic <base64(form-encoded id : form-encoded secret)>
Content-Type: application/x-www-form-urlencoded
Content-Length: <n>

grant_type=client_credentials&scope=orders.write&audience=api
```

- `auth_method: "header"` sends HTTP Basic with the id and secret form-encoded before the base64 step. The form has no client fields.
- `auth_method: "body"` sends no `Authorization` header and adds `client_id` and `client_secret` to the form.
- `scope` is left out when there are no scopes. `audience` is left out when unset.
- The call is HTTP/1.1 with a new connection every time and no redirect is followed.

## The answer

The answer must be `200` with a JSON object that has a string `access_token` (1 to 8192 bytes, and a valid header value) and a string `token_type` equal to `bearer` in any case. Anything else is a failure.

`expires_in` is optional. A positive number of seconds is read, capped at 24 hours. With a missing, zero, negative or non-numeric `expires_in` the token is not kept, and the stage requests a new one on every request. In `gateway` mode such a stage also stops serializing requests on one fetch, so each request makes its own call.

## Fail closed

| Event | The client gets | Access log `reason` |
|---|---|---|
| `client` mode, no `Authorization` header, more than one, a scheme other than Basic, bad base64, no `:`, an empty id or secret, or a control character | `401 {"error":"unauthorized"}` with `WWW-Authenticate: Basic realm="podgate"` | `client_credentials_unauthorized` |
| `client` mode, the token endpoint answers `400` or `401` | the same `401` | `client_credentials_unauthorized` |
| no connection, a timeout, the address policy refuses the endpoint, an answer that is not clean HTTP/1.1, a body over 64 KiB | `502 {"error":"token endpoint unavailable"}` | `token_endpoint_unavailable` |
| any status other than `200` (in `gateway` mode that includes `400` and `401`: a refused client is podgate's own misconfiguration) | `502`, same body | `token_endpoint_unavailable` |
| a `200` answer that is not a bearer token | `502`, same body | `token_endpoint_unavailable` |
| no free permit of `max_concurrent`, or the tenant's buffer budget is full right now | `503 {"error":"authorizer unavailable"}` with `retry-after: 1` | `idp_saturated` |

A missing or malformed Basic header in `client` mode never reaches the token endpoint. The `401` body does not say which check failed. A failure is never turned into a request without a token, and there is no fail-open option. The `502` is logged with the reason in the daemon log, never in the response, and the log line carries no secret or token.

The two capacity refusals are capacity refusals: auto-revert does not count them.

## Bounds and safety

- **Where.** Only `token_url`. The exact IP is checked against the upstream address policy of the calling tenant on every call, so a tenant whose allow list excludes the endpoint cannot reach it (`docs/ref/upstream-policy.md`, counted in `podgate_upstream_refused_total{tenant}`). A host name is resolved per call through the resolver.
- **Memory.** Before connecting, podgate charges the tenant's buffer budget 64 KiB for the answer plus the allowance of `forward_auth` (`docs/ref/mw-forward-auth.md`, Bounds and safety). A budget full right now answers `503` and nothing is dialled. A deploy whose tenant `max_buffer_bytes` could never hold one call is `invalid_middleware`. A tenant with no buffer budget is refused with the same `503`.
- **Time and concurrency.** `timeout_ms` covers connect, request and answer. One permit of `max_concurrent` is held for the call. The permits and the kept tokens survive a push that leaves the declaration unchanged.
- **Secrets.** The `client_secret`, the token and the `Authorization` value are sensitive. Debug output shows nothing of them, and explain omits them. The token goes only into the upstream request.
- **Mirrors.** `Authorization` counts as an identity header for this kind, so a mirror never copies it.
- **Order.** The chain runs before a revision, a tenant slot or a backend permit is taken, so a refused request costs the tenant no in-flight slot.

## Plan and explain

In `POST /v1/snapshot/plan`, these changes are posture changes:

| Kind | When |
|---|---|
| `oauth2_client_credentials_removed` | A `client` mode stage is gone: callers' credentials are no longer checked with the token endpoint. A `gateway` mode stage that goes reports nothing. |
| `oauth2_client_credentials_token_url_changed` | The server or path of `token_url` differs: another endpoint issues the token the upstream trusts. |
| `upstream_tls_verification_disabled` | The transport stops verifying the token endpoint's certificate. |

Explain shows `token_url` (without a query), `transport`, `mode`, `client_id`, `scopes`, `audience`, `auth_method`, `timeout_ms` and `max_concurrent`. It never shows the secret or a token.

## Not here

No `client_secret_jwt` or `private_key_jwt` client authentication, no mutual TLS client authentication beyond what `transport` gives the connection, no refresh tokens, no token types other than `bearer`, no auto-detection of `auth_method`, no claims, no metrics of its own.
