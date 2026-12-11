# Middleware `api_key`

Reference for the kind in `src/middleware/api_key.rs`, with the `401` writer in `src/middleware/challenge.rs`. The model it plugs into is in `docs/architecture.md` (`### Middlewares`, rule 4).

Admits a request that presents one of a fixed list of keys. The snapshot holds the SHA-256 of each key and never the key. A request with no key, or a key the stage does not know, gets `401`. A good key sets the request's claims to the key's id and any claims declared for it, so a later `opa` or `quota` stage can decide on them. There is no call to an outside service, so the check has no outage mode.

```json
{
  "name": "keys",
  "type": "api_key",
  "key_source": { "header": "x-api-key" },
  "keys": [
    { "id": "ci-bot", "sha256": "<64 hex>", "claims": { "scope": "deploy" } }
  ],
  "remove_key": true,
  "forward_id_header": "x-api-key-id"
}
```

| Field | Meaning |
|---|---|
| `key_source` | Required. Exactly one of `{"header": name}`, `{"query": name}` or `{"bearer": true}`. Any other shape is `invalid_middleware`. |
| `key_source.header` | A header name that holds the key. `Authorization` and the reserved names of `forward_auth` (`Host`, `Content-Length`, `Connection`, `Proxy-*`, `Forwarded`, `X-Forwarded-*` and so on) are `invalid_middleware`. Use `bearer` for `Authorization`. |
| `key_source.query` | A query parameter name: 1 to 128 of letters, digits, `_`, `-` and `.`. |
| `key_source.bearer` | Must be `true`. The key is the token of `Authorization: Bearer <key>`. The scheme is case-insensitive and one space follows it. |
| `keys` | Required. 1 to 10000 entries. |
| `keys[].id` | Required. 1 to 128 of letters, digits, `_`, `-` and `.`. Unique in the stage, or `invalid_middleware` ("duplicate key id"). It becomes the `sub` claim. |
| `keys[].sha256` | Required. The 64-digit lower-case hex SHA-256 of the key. Upper case or another length is `invalid_middleware`. Two entries with the same hash are `invalid_middleware`. |
| `keys[].claims` | Optional object added to the claims when this key is presented. It cannot contain `sub`. |
| `remove_key` | Default `true`. Removes the key from the request before the upstream sees it. |
| `forward_id_header` | Optional header name that carries the key's id to the upstream. The same reserved names as `key_source.header` are refused, and so is the header the key is read from. |

Unknown fields are `invalid_middleware`: a setting is never ignored.

To make a hash, run `printf %s "$KEY" | sha256sum`. Use `printf %s` so no newline is hashed.

## What a request needs

The stage reads one key from the one place `key_source` names. It treats the request as having no key when any of these holds:

- the header, the query parameter or `Authorization` appears more than once;
- the value is empty or longer than 4096 bytes;
- for `bearer`, the scheme is not `Bearer` or the token is missing;
- the key is not in the list. The comparison is exact, so `ALPHA-KEY` does not match `alpha-key`.

A query value is percent-decoded before it is hashed. Only the first `name=value` pair of each `&` piece is read.

## Checking the key

The presented key is hashed with SHA-256. The hash is compared with every entry with a constant-time comparison, and the scan has no early exit, so the time of the answer does not say which entry came close. Hashes are unique in a stage, so at most one entry matches.

## Result

| Request | The client gets |
|---|---|
| A known key | The request continues. |
| No key, or an unknown key | `401 {"error":"unauthorized"}` with `WWW-Authenticate: ApiKey realm="podgate"`, `content-type: application/json` and `cache-control: no-store`. |

The body and the challenge are the same for every refusal, so a client cannot tell a missing key from a wrong one. The access log `reason` is `api_key_unauthorized`.

On success the stage does these things, in this order:

1. Removes the client's own copy of `forward_id_header`. This happens before the key is checked, so a refused request never carries a forged id either.
2. With `remove_key` (the default), removes the key. A header source drops the header. A `bearer` source drops `Authorization`. A query source drops every parameter with that name and keeps the other pieces of the query in their written order.
3. Sets `forward_id_header` to the key's id, when configured.
4. Sets the request's claims to `{"sub": <id>, ...claims}`.

The claims are handed to the stages after this one inside the proxy. They are never read from a request header. An `opa` stage placed before this one sees no claims, so put `api_key` first. The kind implements no portal pin, so the portal never trusts an `api_key` check as a login.

## Bounds and safety

- **Keys.** At most 10000 entries per stage. A presented key is at most 4096 bytes.
- **No key in the snapshot.** Only the hash is stored. Explain and the overview show the source, the key ids, `remove_key` and `forward_id_header`, and never a hash or a key.
- **No key in logs.** For a query source, the value of that parameter is replaced by `[redacted]` in the access log, the failure recorder and mirrors. A header source is named as a credential header for the same sinks.
- **Caching.** With `forward_id_header` set, or with the key header kept (`remove_key: false`), the request carries identity, so the `cache` stage bypasses it and mirrors never copy those headers.
- **Order.** The chain runs before a revision, a tenant slot or a backend permit is taken, so a refused request costs the tenant no in-flight slot and wakes no sleeping app.
- **Strength.** A SHA-256 of a key is only as hard to guess as the key. Use long random keys. The stage has no rate limit of its own, so put a `rate_limit` stage after it or before it as needed.

## Plan and explain

In `POST /v1/snapshot/plan`, a change that lets in more is a posture change:

| Kind | When |
|---|---|
| `api_key_removed` | The middleware is gone (or replaced by another kind), so requests no longer need a key. |
| `api_key_added_keys` | The new stage holds a hash the old one did not. |

Removing a key, changing an id or a claim, or changing `key_source` lists nothing.

## Not here

No key expiry, no key rotation window (list the old and new hash together, then drop the old one), no per-key rate limit, no plain-text keys in the snapshot, no lookup in an outside store, and no HTTP Basic source (use `basic_auth`).
