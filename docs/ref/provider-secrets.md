# Secret references

Reference for `crates/podgate-provider/src/secrets.rs`. The provider resolves `secret://` references in an app's JSON and pushes the value. The daemon is push-only (`docs/architecture.md`, Planes), so it never reads a store and sees only the snapshot. podkit is its own writer and is not affected.

A tenant writes the name of a secret where a value goes, for example the `client_secret` of an `oidc` middleware. The operator decides which store holds it and which tenants may name that store.

## Configuration

```toml
[[secret_store]]
name = "vault-main"
type = "vault"
address = "https://vault.internal:8200"
mount = "secret"
token_file = "/run/secrets/vault-token"
ca_file = "/etc/podgate/vault-ca.pem"
tenants = ["team-7"]
refresh_secs = 300

[[secret_store]]
name = "files"
type = "file"
directory = "/run/podgate-secrets"
tenants = ["team-7"]
refresh_secs = 60
```

| Key | Meaning |
|---|---|
| `name` | Required. 1 to 64 of `a-z`, `0-9`, `_` and `-`. Unique. |
| `type` | Required. `vault` or `file`. |
| `tenants` | Required. 1 to 1024 configured tenant ids (the default tenant is `default`). Only apps of these tenants may reference the store. |
| `refresh_secs` | 10 to 86400, default 300. How often the cached values are read again. |
| `address` | `vault` only, required. The server: `https://host[:port]`, or `http://` on loopback only (a token must not travel in clear). No path, query or credentials. |
| `mount` | `vault` only. The KV v2 mount, default `secret`. |
| `token_file` | `vault` only, required. The token. Read again on every refresh, so a Vault agent can rewrite it. Surrounding white space is trimmed. |
| `ca_file` | `vault` only, `https://` only. The CA to trust instead of the platform's roots. |
| `directory` | `file` only, required. |

At most 64 stores. An unknown key is an error, so there is no way to put a value in the configuration.

## The reference

A reference is a whole JSON string value of the form `secret://<store>/<path>#<key>`. Text that only contains the words is not a reference.

| Part | Rule |
|---|---|
| `store` | 1 to 64 of `a-z`, `0-9`, `_`, `-`. |
| `path` | 1 to 512 bytes of letters, digits, `/`, `_`, `.`, `-`. No leading `/`, no empty segment, no `.` or `..` segment. |
| `key` | 1 to 128 bytes of letters, digits, `_`, `.`, `-`. Not `.` or `..`. |

The provider walks every string value of the app (not the keys) after the tenant is known. A string that starts with `secret://` and is not well formed is `secret_invalid`.

## What the stores read

| Store | Read |
|---|---|
| `vault` | `GET {address}/v1/{mount}/data/{path}` with `X-Vault-Token`. The answer must be `200` JSON with a string at `data.data.<key>`. One request serves every key of a path. No redirect is followed. |
| `file` | The file `<directory>/<path>/<key>`, read through `cap-std`: a path or a symbolic link that leads out of the directory is refused. One trailing `\n` is removed. |

Both stores cap a value at 1 MiB and give up after 10 seconds. A value must be UTF-8 and not empty. At most 4096 references are cached per store.

## Findings

| Code | Dropped | Meaning |
|---|---|---|
| `secret_forbidden` | yes | The store is not configured, or does not list the app's tenant. The message is the same in both cases, so a tenant cannot find out which stores exist. |
| `secret_unavailable` | yes | The value is not cached yet or cannot be read. The provider asks the store at once, and the push that follows the first answer carries the app. |
| `secret_invalid` | yes | The reference is not well formed, or the app is not valid once the values are in it. |

An app with one of these findings is left out. Other apps are not affected.

## When a value changes

The cache keeps the last good value of each reference. A read that fails (the server is down, the file is gone) logs the error and keeps the value. A value that changes, or that arrives for the first time, makes the engine merge again through the usual debounce, so the new snapshot is pushed with the new value.

A store that has to be asked again because a reference has no value is read at most once a second.

## What is never shown

- A finding, a log line or the status holds the store, the path and the key, never a value, the token or what the server said.
- `podgate-provider print` replaces every substituted value with `[redacted]`.
- `Debug` of a merge result shows counts only.

The snapshot sent to the daemon does hold the value, over the admin socket (mode `0600`), as `client_secret` does for any other source.

## Limits

- There is no rotation signal from Vault: a change is seen at the next refresh.
- References to values the provider cannot cache (more than 4096 per store) stay `secret_unavailable`.
- The provider keeps the cache in memory only.
