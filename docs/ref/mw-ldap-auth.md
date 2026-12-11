# Middleware `ldap_auth`

Reference for the kind in `src/middleware/ldap_auth.rs` (with its LDAP codec in `src/middleware/ldap_auth/ber.rs`). It uses the bounded call helper in `src/middleware/idp.rs` (`Endpoint`, `Settings`, `Cache`), the `Secret` type in `src/middleware/secret.rs` and the `401` writer in `src/middleware/challenge.rs`. The model it plugs into is in `docs/architecture.md` (`### Middlewares`, rule 4).

Checks HTTP Basic credentials against an LDAP directory. A request with good credentials goes on, a request with bad or missing ones gets `401`, and **a directory that fails closes the door** with `503`. There are two modes. In direct mode podgate binds as the user. In search mode podgate binds as a service account, finds the user's entry, then binds as that entry. The accounts and passwords live in the directory; podgate only asks.

```json
{
  "name": "ldap",
  "type": "ldap_auth",
  "address": "ldaps://ldap.internal:636",
  "transport": "ldap-tls",
  "base_dn": "ou=people,dc=example,dc=com",
  "attribute": "uid",
  "bind_dn": null,
  "bind_password": null,
  "search_filter": null,
  "forward_username_header": "x-forwarded-user",
  "remove_authorization": true,
  "cache_secs": 30,
  "timeout_ms": 2000,
  "max_concurrent": 32
}
```

| Field | Meaning |
|---|---|
| `address` | Required. `ldap://host[:port]` or `ldaps://host[:port]`. The default port is 389 for `ldap://` and 636 for `ldaps://`. The host is an IP literal or a name, with no path, query, fragment or credentials. Fixed configuration, never derived from the request. StartTLS is not offered. |
| `transport` | Name of a `servers_transport` of the app: CA, SNI and client certificate for an `ldaps://` address. A transport with TLS options on an `ldap://` address is `invalid_middleware`. An undeclared name is `unknown_transport`. |
| `base_dn` | Required. The entry the users are under. Not empty, at most 1024 bytes, no control character. Used as written, so it must already be a valid DN. |
| `attribute` | Required. The attribute that holds the user name, such as `uid`. Letters, digits and `-`, starting with a letter, at most 64 bytes. |
| `bind_dn`, `bind_password` | Search mode. Set both or neither, otherwise `invalid_middleware`. Each is not empty, at most 1024 bytes, no control character. `bind_password` is a `Secret`, redacted in `Debug` and in explain. |
| `search_filter` | Search mode only. A parenthesized RFC 4515 filter every user must also match, such as `(objectClass=person)`. Without `bind_dn` it is `invalid_middleware`. Text of at most 4096 bytes, nested at most 16 levels. |
| `forward_username_header` | Default none. A header that carries the user name to the upstream. Reserved names (`forward_auth` list), `Authorization` and `Cookie` are `invalid_middleware`. |
| `remove_authorization` | Default `true`. Remove `Authorization` before the upstream sees it. |
| `cache_secs` | Default 0, which is no cache. At most 3600. |
| `timeout_ms` | One bound for the dial and the whole exchange. Default 2000, 1 to 10000. |
| `max_concurrent` | Checks in flight at once for this middleware. Default 32, 1 to 4096. |

Unknown fields (a StartTLS switch, a size limit, a search scope) are `invalid_middleware`: a setting is never ignored.

## The request

The credentials come only from `Authorization: Basic`. The stage refuses with `401`, before any call to the directory, when

- there is no `Authorization` header, or more than one;
- the scheme is not `Basic`, the base64 is bad, the text is not UTF-8 or has no `:`;
- the header is over 2048 bytes, the user over 255 bytes or the password over 1024 bytes;
- the user is empty or has a control character;
- the password is empty (see below).

The client's copy of `forward_username_header` is removed before anything else, so a client cannot name its own user, whatever the outcome.

## Direct mode

With no `bind_dn`, podgate binds as

```
<attribute>=<user>,<base_dn>
```

with the user escaped as one RDN value (RFC 4514). Backslash is put before `"` `+` `,` `;` `<` `>` and `\`, a leading `#` or space, and a trailing space. NUL becomes `\00`. A user such as `alice,ou=admins` is one value, never an extra RDN. The bind uses the user's password. Success is `200`, `invalidCredentials` (49) is `401`.

## Search mode

With `bind_dn` and `bind_password`, one connection does this:

1. Bind as the service account. Anything but success is `503`, not a `401`: the user did nothing wrong.
2. Search `base_dn`, scope whole subtree, derefAliases never, size limit 2, no time limit, asking for no attributes, with the filter `(&(<attribute>=<user>)<search_filter>)`. Without `search_filter` the `&` holds the one term.
3. Require exactly one entry. Zero entries, or two or more, is `401`. The size limit makes a directory with many matches answer two entries and result code `sizeLimitExceeded` (4), which this stage reads as a normal end of the search.
4. Bind as that entry's DN with the user's password.

The user is the value of an equality term in the encoded filter, never text spliced into a filter string. No input changes the shape of the filter. `*)(uid=*` matches the literal text and nothing else, and `al*` is not a wildcard. The test `ldap_a_filter_injection_user_matches_nothing` reads the filter the fake server received and expects the value `\2a\29\28uid=\2a`.

## No empty password

RFC 4513 treats a bind with a DN and an empty password as an unauthenticated bind, and many servers answer it with success. The stage refuses an empty password, and an empty user, with `401` before it opens a connection. `ldap_an_empty_password_is_refused_before_any_call` uses a fake server that would say success, and asserts zero connections and zero binds.

## Answers

| Outcome | The client gets |
|---|---|
| Good credentials | The request continues. |
| No usable Basic header, empty user or password | `401 {"error":"unauthorized"}`, `WWW-Authenticate: Basic realm="podgate"`, `cache-control: no-store`. |
| User bind answers `invalidCredentials` (49) | The same `401`. |
| Search mode finds no entry, or more than one | The same `401`. |
| Any other failure (list below) | `503 {"error":"authentication unavailable"}`. |
| No free permit, or a full tenant buffer budget | `503 {"error":"authorizer unavailable"}` with `retry-after: 1`. |

### Result codes and failures

Only the user's own bind result is mapped to `401`.

| Where | Result | Answer |
|---|---|---|
| User bind | `0` success | continue |
| User bind | `49` invalidCredentials | `401` |
| User bind | any other code (for example `32` noSuchObject, `50`, `51` busy, `52` unavailable, `53`) | `503` |
| Service account bind | `0` | go on to the search |
| Service account bind | any other code, `49` included | `503` |
| Search done | `0` or `4` | judge the entries (one entry binds, none or two is `401`) |
| Search done | any other code | `503` |

A server that answers `32` for a user that does not exist (some do, in direct mode) therefore gives `503`, not `401`. The tests use `51`, `52` and `53` for `503`.

The `503` also covers these, and none of them reaches the upstream:

- no connection, a refused or reset connection, or the directory closing it early;
- the upstream address policy refuses the address, or the host name does not resolve (`docs/ref/upstream-policy.md`);
- a timeout of `timeout_ms`;
- an answer that is malformed, over 64 KiB, of an unsupported kind, with a wrong message id, or a search that returns more entries than its limit allows;
- a message that is not the answer to the request that was sent.

Failures are logged at `warn` with the app id and a short reason, never with a user, a password or a DN. There is no fail-open option.

The access log `reason` is `ldap_unauthorized`, `ldap_unavailable` or `idp_saturated`. The capacity refusal (no permit, or no budget) is a capacity refusal for auto-revert, the other answers are not.

## On success

- `cx.claims` is `{"sub": "<user>"}`, for later stages such as `opa` (`input.claims`).
- `forward_username_header`, when set, carries the user. A value that is not a valid header value is not set.
- With `remove_authorization` (the default) the `Authorization` header is removed. With `false` it stays, and the `cache` stage and mirrors treat it as identity (`carries_identity`).
- The stage never pins a portal login: `login()` is `Unpinnable`.

## Cache

With `cache_secs` above 0 a success is kept, keyed by the SHA-256 of `user:password`, for `cache_secs`. At most 4096 entries per stage. When full, entries past their expiry go first, then the entry that expires soonest. Only successes are cached: a refusal, an outage and a `401` for no entry always go to the directory. The same user with another password is another key. The cache lives in the stage's runtime, so a push that leaves the declaration unchanged keeps it, and a changed declaration starts empty. A cached success is trusted for up to `cache_secs` after the account was disabled or the password changed. The cache never holds a password, only its hash as a key.

## The codec

There is no LDAP library. `ber.rs` is a bounded BER encoder and decoder for what this stage says: one simple bind (LDAP version 3), one whole-subtree search, one unbind, and for the answers a `BindResponse`, `SearchResultEntry` and `SearchResultDone`. It does not panic on any input, and the decoder answers "need more bytes" for an incomplete message.

| Bound | Value |
|---|---|
| Message size | At most 64 KiB, tag and length included. The declared length is checked as soon as the header is read, so a hostile header never makes podgate wait for or hold more. Over the limit is `TooLarge`. A check also stops if its read buffer passes the limit. |
| Filter depth | At most 16 levels, the outer filter being level one. Deeper is `TooDeep` on the wire, and an error for the `search_filter` text. |
| Filter text | At most 4096 bytes. |
| Length encoding | Definite lengths of at most four length bytes. An indefinite length, more than four bytes, or a high tag number is `Malformed`. |
| Structure | Anything that does not match the ASN.1 of RFC 4511 is `Malformed`. A `&` or `\|` with no member is `Malformed`. |
| Per check | A check charges the tenant's buffer budget 147456 bytes (two largest messages and a 16 KiB read buffer). A deploy whose tenant `max_buffer_bytes` is below that is `invalid_middleware`. |

### Unsupported

Well-formed but not handled, and so a `503` when a server sends them and `invalid_middleware` when it is `search_filter` text:

- SASL binds, and any bind that is not simple (the codec encodes only simple).
- Search references, extended responses, intermediate responses and any other message kind. A referral inside a result is dropped, and the codec does not follow it.
- In a filter, `>=`, `<=`, `~=` and extensible matches (`attr:dn:=...`). Only `&`, `|`, `!`, equality, presence (`attr=*`) and substrings are accepted.
- A search scope other than whole subtree, in the server side of the codec used by tests.
- Controls: a trailing controls field is skipped, never acted on.
- StartTLS, connection reuse, paged results and attribute retrieval. The stage takes one connection per check, sends an Unbind, then closes.

Escape helpers `escape_filter_value` (RFC 4515: `*`, `(`, `)`, `\`, NUL and non-ASCII bytes as `\XX`) and `escape_dn_value` (RFC 4514) exist in `ber.rs`. The stage uses the DN one for the direct bind. It does not use the filter one, because the filter is built as a tree and the user is a raw value in it.

## Bounds and safety

- **Where.** Only the address in the configuration. The exact IP is checked against the upstream address policy of the calling tenant on every dial. `ldaps://` uses TLS from `transport`. `ldap://` is plain, so passwords cross the network in clear.
- **Time.** `timeout_ms` covers the dial and the whole exchange together.
- **Concurrency.** One permit of `max_concurrent` per check, kept across a push that leaves the declaration as it was. No permit, or no budget, answers `503` at once and nothing is dialled. A request on a tenant with no buffer budget also answers this way.
- **Secrets.** `bind_password` never appears in `describe()` or in logs. A client's password is sent only to the configured directory.
- **Brute force.** This stage has no failure counter. Put a rate limit (`docs/ref/ratelimit-cluster.md`) or `ip_allow_list` before it to bound guessing. `max_concurrent` bounds load on the directory.
- **Order.** The chain runs before a revision, a tenant slot or a backend permit is taken: a refused request costs the tenant no in-flight slot and wakes no sleeping app.

## Plan and explain

In `POST /v1/snapshot/plan` these are posture changes:

| Kind | When |
|---|---|
| `ldap_auth_removed` | The middleware is gone (or replaced by another kind): credentials are no longer checked. |
| `ldap_auth_directory_changed` | The server of `address`, `base_dn` or `attribute` differs: another directory decides who may sign in. |
| `ldap_plaintext` | The address goes from `ldaps://` to `ldap://`. |
| `ldap_auth_scope_loosened` | An existing `search_filter` was changed or removed. Any change counts, because the filters cannot be compared. Adding a filter where there was none lists nothing. |
| `ldap_auth_cache_longer` | `cache_secs` went up (including from 0). |
| `upstream_tls_verification_disabled` | The transport stops verifying the directory's certificate. |

A new stage on a plain `ldap://` address lists nothing as `ldap_plaintext`, because that kind is a change from TLS. Explain shows `address`, `transport`, `base_dn`, `attribute`, `mode` (`direct` or `search`), `bind_dn`, `search_filter`, `forward_username_header`, `remove_authorization`, `cache_secs`, `timeout_ms` and `max_concurrent`. It never shows a password.

## Not here

No StartTLS, no SASL, no connection pool, no group or attribute checks beyond `search_filter`, no attributes copied into claims (only `sub`), no referral following, no failure counter, no LDAP result codes shown to the client.
