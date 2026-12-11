# Middleware `ai_gateway`

Reference for the kind in `src/middleware/ai_gateway.rs` (with the operator's keys in `src/middleware/ai_gateway/credentials.rs` and the JSON key scanner it shares with `ai_token_limit` in `src/middleware/ai_json.rs`). The model it plugs into is in `docs/architecture.md` (`### Middlewares`, rule 4).

Turns one router into a unified OpenAI chat completions endpoint for one provider. A client speaks the OpenAI chat completions API to podgate, and podgate sends the request to the provider's own OpenAI-compatible endpoint with the operator's key and the model it decides on. Traefik Hub's AI Gateway does the same job; Caddy has none.

The gateway rewrites three things and nothing else: the path, the authorization header and the `model` value. It never translates a body or an answer. What the client sends is what the provider's compatible endpoint receives, and what the provider answers is what the client gets. A setup with several providers is several routers, matched by path or by header.

```json
{
  "name": "llm",
  "type": "ai_gateway",
  "provider": "anthropic",
  "credential": "anthropic-prod",
  "model": "claude-sonnet-4-5",
  "allow_model_override": false,
  "allowed_models": []
}
```

| Field | Meaning |
|---|---|
| `provider` | Required. One of the providers below. |
| `credential` | A name of the operator's `AI_CREDENTIALS_FILE` that lists the app's tenant. Required for every provider except `ollama`, which takes none. Optional for `openai_compatible`. |
| `model` | The model every request asks the provider for, 1 to 256 bytes. Required unless `allow_model_override` is set. |
| `allow_model_override` | Default `false`. Lets the client name the model, within `allowed_models`. |
| `allowed_models` | At most 64 names. Empty allows any. Needs `allow_model_override`. |
| `azure` | `{"deployment", "api_version"}`, letters, digits, `.`, `_` and `-`. Required for `azure_openai` and refused for every other provider. |

Unknown fields are `invalid_middleware`: a setting is never ignored.

## Providers

| `provider` | Path sent | Header with the key | `gen_ai.system` |
|---|---|---|---|
| `openai` | `/v1/chat/completions` | `Authorization: Bearer <key>` | `openai` |
| `azure_openai` | `/openai/deployments/<deployment>/chat/completions?api-version=<api_version>` | `api-key: <key>` | `az.ai.openai` |
| `anthropic` | `/v1/chat/completions` | `Authorization: Bearer <key>` | `anthropic` |
| `gemini` | `/v1beta/openai/chat/completions` | `Authorization: Bearer <key>` | `gemini` |
| `mistral` | `/v1/chat/completions` | `Authorization: Bearer <key>` | `mistral` |
| `bedrock` | `/openai/v1/chat/completions` | `Authorization: Bearer <Bedrock API key>` | `aws.bedrock` |
| `ollama` | `/v1/chat/completions` | none | `ollama` |
| `openai_compatible` | `/v1/chat/completions` | `Authorization: Bearer <key>` when a credential is named | `openai_compatible` |

The upstream of the router is the provider's host: the service the router sends to names it (`https://api.openai.com`, `https://bedrock-runtime.us-east-1.amazonaws.com`, and so on, with a transport for TLS). The gateway does not choose the host.

Two rows were checked against the provider's own documentation when the kind was written:

- **`anthropic`.** The Claude API documents an OpenAI SDK compatibility layer at the base URL `https://api.anthropic.com/v1/`, so the chat completions path is `/v1/chat/completions`, and the OpenAI SDK sends the key as a Bearer token. The layer is meant for testing and comparing models and Anthropic says it is not a long-term production surface; the native Messages API has more features. A key scoped to an organization needs the `anthropic-workspace-id` header, which this kind does not set.
- **`bedrock`.** The Amazon Bedrock User Guide documents the `bedrock-runtime` endpoint `https://bedrock-runtime.{region}.amazonaws.com/openai/v1/chat/completions` with an Amazon Bedrock API key as a Bearer token. The `bedrock-mantle` endpoint uses `/v1/chat/completions` on another host, and some models there use `/openai/v1`; use `openai_compatible` for it.

## What is served

`POST /v1/chat/completions`. Any other method or path answers `404 {"error":"not found"}` and never reaches the provider.

The body must be one JSON object of at most 64 KiB, held whole before the provider is dialled. An over-limit body is `413` (`417` for an `Expect: 100-continue`). A body that is not one JSON object, or that names `model` twice, is `400 {"error":"bad request"}`: the gateway's reading of the body must be the provider's.

## The model

| Case | Result |
|---|---|
| `allow_model_override` is off | The configured `model`, whatever the client sent. |
| The client names a model, override is on, and it is in `allowed_models` (or the list is empty) | The client's. |
| The client names a model, override is on, and it is not allowed | `400 {"error":"model not allowed"}`, access log reason `ai_model_refused`. |
| The client names none, override is on | The configured `model`, or `400 {"error":"model not allowed"}` when there is none. |

A `model` that is not a string counts as none.

The edit replaces the byte range of the `model` value, or adds `"model":<name>,` after the opening brace when the body has none. Every other byte reaches the provider as the client wrote it, key order and number text included, and the `Content-Length` follows the edit.

## The key

- The client's `Authorization`, `api-key` and `x-api-key` never reach the provider. They are removed from the request that goes upstream, so a stage earlier in the chain (a `jwt_auth` reading `Authorization`) still sees them.
- The operator's key goes in the header the provider expects, and `Accept-Encoding: identity` is set so the answer can be read.
- The key is in `AI_CREDENTIALS_FILE`, read once at startup:

```json
{ "anthropic-prod": { "key_file": "/run/secrets/anthropic", "tenants": ["team-7"] } }
```

| Key | Meaning |
|---|---|
| name | 1 to 64 of `a-z`, `0-9`, `_` and `-`. At most 1024 entries. |
| `key_file` | A file holding the key. One trailing newline is not part of it. 1 to 4096 bytes of visible ASCII. |
| `tenants` | 1 to 4096 tenant ids that may name the credential. |

A file that is not valid, an entry with a bad name or tenant list, and a key file that cannot be read or holds no usable key stop startup. The error names the variable and the entry, never the key. A snapshot never holds a key: it names a credential. An unknown name is refused with `unknown_ai_credential`, and a credential that does not list the app's tenant with `ai_credential_forbidden`.

## Together with `ai_token_limit`

The chunk hooks of a chain run in chain order. `ai_token_limit` hands its rewritten body (with `stream_options.include_usage`) on, and `ai_gateway` edits that body, so the provider sees both edits and the length follows both. The other order would have the token limit put its own copy of the body over the gateway's edit, so the compiler refuses it: an `ai_gateway` before an `ai_token_limit` in one chain is `invalid_middleware`, and so are two `ai_gateway` stages in one chain.

The token limit counts the tokens of the answer as before (`docs/ref/mw-ai-token-limit.md`), and the gateway adds the model to the trace.

## Trace

An `ai_gateway` request puts these attributes on its server span (`docs/ref/tracing.md`), in the names of the OpenTelemetry GenAI semantic conventions:

|Attribute|Value|
|---|---|
|`gen_ai.system`|The provider (table above).|
|`gen_ai.request.model`|The model the provider is asked for: the gateway's decision, not the client's text.|
|`gen_ai.response.model`|The `model` the answer names, cut at 128 bytes. Set by `ai_token_limit` when it is in the chain.|
|`gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`|The prompt and completion tokens the provider reported. Absent when the provider reported none or `ai_token_limit` is not in the chain; an estimate is not a report.|

No metric carries a model, a key or a credential as a label.

## Posture

`POST /v1/snapshot/plan` lists these under `posture_changes`:

| Kind | When |
|---|---|
| `ai_gateway_removed` | The stage is gone: the model is no longer pinned and the key no longer injected. |
| `ai_gateway_model_override_enabled` | A client may now choose the model. |
| `ai_gateway_models_widened` | The models a client may choose grew, or the list became empty. |

## Not covered

No translation of bodies or answers between provider formats, no embeddings or Responses API, no key rotation without a restart, no per-key model budgets (`ai_token_limit` counts tokens), and no failover between providers.
