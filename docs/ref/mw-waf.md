# Middleware `waf`

Reference for the kind in `src/middleware/waf.rs` (with the operator's rule sets in `src/middleware/waf/rulesets.rs` and the shared worker pool in `src/middleware/blocking_pool.rs`). The model it plugs into is in `docs/architecture.md` (`### Middlewares`, rule 4).

A web application firewall for requests. The rules are ModSecurity (SecLang) rules that the operator loads, usually the OWASP Core Rule Set. The engine is a Rust library (`zentinel-modsec`), so nothing outside the process is called and no C library is linked. Traefik Hub's WAF and Caddy's `coraza-caddy` plugin do the same job with the Coraza engine.

```json
{
  "name": "waf",
  "type": "waf",
  "ruleset": "crs",
  "mode": "block",
  "inspect_body": true,
  "max_body_bytes": 65536
}
```

| Field | Meaning |
|---|---|
| `ruleset` | Required. A rule set of the operator's `WAF_RULESETS_FILE` that lists the app's tenant. |
| `mode` | `block` (default) or `detect`. |
| `inspect_body` | Default `true`. Holds the request body and gives it to the rules. |
| `max_body_bytes` | 1 to 65536, default 65536. The largest body that is inspected (see below). |

Unknown fields are `invalid_middleware`: a setting is never ignored.

## The operator's rule sets

`WAF_RULESETS_FILE` is a JSON object of at most 64 entries, read once at startup.

```json
{ "crs": { "conf": "/etc/podgate/waf/crs/main.conf", "tenants": ["team-7"] } }
```

| Key | Meaning |
|---|---|
| name | 1 to 64 of `a-z`, `0-9`, `_` and `-`. |
| `conf` | A ModSecurity configuration file. Its `Include` lines are followed. |
| `tenants` | 1 to 1024 tenant ids that may name the rule set. |

A file that is not valid, an entry with a bad name or tenant list, and a `conf` that does not load stop startup. The error names the variable and the entry.

The `conf` is the operator's alone. The engine switch (`SecRuleEngine On`), request body access, the paranoia level, the anomaly threshold and every rule exclusion live there. A tenant cannot load rules of its own or remove one. A snapshot that names a rule set the file does not declare is refused with `unknown_waf_ruleset`. One that names a rule set that does not list the tenant is refused with `waf_ruleset_forbidden`.

A minimal `conf` for the OWASP Core Rule Set:

```
SecRuleEngine On
SecRequestBodyAccess On
Include /etc/podgate/waf/crs/crs-setup.conf
Include /etc/podgate/waf/crs/rules/*.conf
```

## What the engine sees

- The request line as the client wrote it, and the method.
- Every header. A value that is not UTF-8 reaches the engine as the bytes it is, so a rule sees it and it is never skipped. A request that has no `Host` header gets one from its authority.
- The client address, as podgate resolved it (`docs/ref/client-ip.md`).
- With `inspect_body`, the body.

The body is held whole before the upstream is chosen or dialled, in Pingora's request replay buffer, so the upstream gets exactly the bytes the client sent. The stage charges the tenant's `max_buffer_bytes` for the held body, the engine's copy and its working space (three times the body plus 16 KiB) before it reads a byte.

A request with no body and a `CONNECT` are inspected by head only. An `Upgrade` header does not exempt a body: a body the request declares is inspected like any other (`tests/mw_waf.rs` `waf_an_upgrade_header_does_not_exempt_a_body_from_inspection`).

The engine always runs the request body phase, because the rules for the query arguments run in it.

Responses are not inspected.

## Verdict

| Mode | A rule intervenes | A rule only matches |
|---|---|---|
| `block` | The client gets the rule's status (`403` if it is outside `400` to `599`) and `{"error":"request blocked"}`. The request never reaches the upstream. | The request goes on. |
| `detect` | The request goes on. | The request goes on. |

The body of a refusal names no rule and no match. The access log `reason` is `waf_blocked`.

Matched rule ids go to the access log field `waf_rules` (comma separated, at most 32). The field is optional, like `query` and `user_agent`, and is logged when the policy names it:

```json
"observability": { "access_log": { "fields": { "names": { "waf_rules": "keep" } } } }
```

In OTLP it is the attribute `podgate.waf.rules`. The matched data is never logged.

## A body that is too large

| Case | `block` | `detect` |
|---|---|---|
| The request declares a length over `max_body_bytes` | `413 {"error":"request body too large for inspection"}` | The request goes on, uninspected, and `podgate_waf_uninspected_total` counts it. |
| A chunked body grows past `max_body_bytes` | `413` | `413`, because what was read cannot be put back. |

A `413` from this stage has the access log reason `waf_body_too_large`.

## Capacity

Rule evaluation runs on the blocking pool under the WAF's own permits, so a flood of it cannot starve password hashing (`BASIC_AUTH_MAX_CONCURRENT`) or the WASM filters.

- `WAF_MAX_CONCURRENT` is 1 to 256 and defaults to the number of cores.
- One tenant may hold at most half of the permits.
- A request waits at most one second for a permit, then gets `503 {"error":"request inspection unavailable"}` with `retry-after: 1` (reason `waf_busy`). Auto-revert does not count it.
- A deploy whose tenant `max_buffer_bytes` is below the charge of one held body is refused with `invalid_middleware`. A body that could never fit answers `503` with reason `waf_over_budget`.

If the rule engine itself fails on a request, `block` answers `500` (the cause is logged, never sent), and `detect` lets the request go on and counts it as uninspected.

## Metrics

|Series|Meaning|
|---|---|
|`podgate_waf_blocked_total{tenant,app}`|Requests a `block` stage answered with a rule's status.|
|`podgate_waf_detected_total{tenant,app}`|Requests a `detect` stage let through that a rule matched.|
|`podgate_waf_uninspected_total{tenant,app}`|Requests whose body was not inspected: over `max_body_bytes` in `detect`, or an engine failure in `detect`.|

No rule id, path or client value is a label, so an app has three series however many rules match. The counters survive a snapshot push that leaves the middleware's declaration as it was.

## Posture

`POST /v1/snapshot/plan` lists these under `posture_changes`:

| Kind | When |
|---|---|
| `waf_removed` | The stage is gone. |
| `waf_detect_only` | A `block` stage became `detect`. |
| `waf_body_inspection_off` | `inspect_body` went from `true` to `false`. |
| `waf_ruleset_changed` | The stage names another rule set. |

## Compatibility

The engine runs the OWASP Core Rule Set at its default paranoia level: a plain request passes and an SQL injection is blocked. How much of the CRS regression corpus it passes is the engine's to say (the README of `zentinel-modsec`); a rule it cannot evaluate is a rule that does not match, so test the rule set you deploy. The ignored test `waf_the_real_core_rule_set_passes_a_plain_request_and_blocks_an_injection` (set `CRS_DIR`) checks the default case against a real checkout.

## Not covered

Response inspection, a rule set that reloads without a restart, audit logging in the ModSecurity format, and request bodies over 64 KiB.
