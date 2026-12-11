# Crypto provider, post-quantum key exchange and the FIPS build

One crypto library backs every TLS path of the daemon: aws-lc-rs, through rustls. Code: `src/crypto.rs`, which every rustls configuration in `src/` takes its provider from. Design: `docs/spec/POST_QUANTUM_TLS_SPEC.md`.

## `TLS_PQ_MODE`

A process-wide setting of the daemon's environment, never part of a snapshot: the key exchange group is chosen in the handshake, before the request names an app.

|Value|Key exchange|
|---|---|
|`off`|Conventional groups only.|
|`prefer` (default)|The hybrid group `X25519MLKEM768` first, conventional groups as the fallback. TLS 1.2 stays available if `TLS_MIN_VERSION` allows it, and a TLS 1.2 session has no post-quantum key exchange.|
|`require`|The hybrid group on TLS 1.3 only. A peer or backend that cannot negotiate it fails the handshake. A TLS 1.2 suite needs a conventional group, which `require` does not offer, so TLS 1.2 fails as well. Session resumption cannot bring back a conventional exchange: a resumed TLS 1.3 handshake runs its own key exchange from the same group list (`tests/pq_tls.rs`).|

An unknown value stops startup. So does a mode the build cannot enforce. The hybrid group is the standardized `X25519MLKEM768` (ML-KEM-768 with X25519); podgate writes no cryptography of its own. Roll back with `TLS_PQ_MODE=off`.

What it protects: the handshakes podgate takes part in, as the server (HTTPS entry points, HTTP/3, terminating TCP routers) and as the client (HTTPS upstreams, the OTLP, rate limit store and SPIFFE connections). It does not protect plain HTTP, h2c or TLS passthrough, where the endpoints negotiate. **Certificates and their signatures stay classical** (ACME, internal CA, mTLS, SPIFFE): a recorded session stays confidential, but a future attacker could forge a classical signature in a new session. Post-quantum certificate signatures are a separate piece of work.

Where podgate is the client (HTTPS upstreams, OTLP, rate limit stores, SPIFFE), the conventional groups go out in podgate's own order, X25519, P-256, P-384, whatever the rustls default is (rustls 0.23.48 moved P-384 ahead of X25519 in its own list). As the server podgate takes the client's order, as rustls does by default, so a client that puts P-384 first gets P-384. Key pairs podgate generates (ACME account keys, TLS-ALPN-01 challenge certificates, the internal CA) name their algorithm, ECDSA P-256, and do not follow the `rcgen` default, which changed to P-384 in 0.14.12.

The `provider` and `federation` programs use the aws-lc-rs provider's defaults, which put the hybrid group first (`prefer`). They have no `TLS_PQ_MODE`.

## What an operator sees

- The startup log line `TLS key exchange policy` with `tls_pq_mode` and `hybrid_available`.
- `GET /v1/overview?section=summary`: `summary.tls_pq_mode`.
- `podgate_tls_pq_mode{mode}` and `podgate_tls_handshakes_total{path,group}` (`docs/ref/metrics.md`). `group` is what the handshake **negotiated**: `X25519MLKEM768`, `classical` (a conventional group on TLS 1.3) or `tls12`. `path` is `inbound` (HTTPS entry points) or `l4` (terminating TCP routes). A handshake that `require` refuses is not counted: it never finishes.
- Not reported: HTTP/3 (quinn does not expose the negotiated group) and the connections to upstreams (Pingora's rustls connector has no handshake hook). `require` still holds on both paths; `tests/h3.rs` proves it with a classical client.

## One provider

`crypto::install` runs first in `run`. It builds the aws-lc-rs provider for the mode, installs it as rustls' process default and fails startup if another provider got there first. That matters because Pingora's `install_default_crypto_provider` installs ring when nothing else did, and a rustls with both the `ring` and `aws_lc_rs` features cannot pick a default by itself. Code that builds a configuration without going through `crypto::provider()` (the `provider` crate, tests) passes its provider explicitly for the same reason.

Remaining ring: `pingora-rustls` 0.9.1 depends on rustls with its `ring` feature and on the `ring` crate, so `ring` is still compiled. Nothing selects it as a provider. `cargo tree -i ring -e normal` lists only `pingora-rustls`, `rustls` and `rustls-webpki`, all pulled in by it.

## FIPS build

`cargo build --features fips` (root, `podgate-provider` and `podgate-federation` each have the feature) builds AWS-LC's FIPS module (`aws-lc-fips-sys`: needs Go, CMake and libclang, all in the devenv shell). The default Docker image does not use it. In a FIPS build:

- `run` stops with `built with the fips feature, but the crypto provider is not in FIPS mode` unless the provider reports FIPS.
- The provider has no X25519, so the classical TLS 1.3 group is P-256. The hybrid group is offered only if rustls reports it as FIPS-approved. If it is not, `prefer` logs a warning and uses conventional groups, and `require` stops startup with `require is not available in a FIPS build: X25519MLKEM768 is not FIPS-approved by this rustls`.
- FIPS covers TLS through rustls and the code that calls aws-lc-rs directly (JWT and OIDC verification, the portal pin, the SigV4 signer of the provider, ACME through `instant-acme` and certificate generation through `rcgen`). It does **not** cover crates that implement their own primitives: `argon2` and `bcrypt` (htpasswd), `md-5` (digest auth), `sha1` and `sha2` and `hmac` from RustCrypto (cache and sticky keys, cluster keys, SPIFFE and OCSP hashing), `getrandom`, and the `ring` that Pingora's rustls glue links.

The gate checks that the FIPS build compiles for every crate and runs the TLS policy tests in it (`scripts/check.sh`).

## Handshake cost

Measured with a throwaway in-memory client and server of rustls 0.23.46 and aws-lc-rs 1.19.0 on one core of an AMD Ryzen 7 9850X3D (release build, TLS 1.3, ECDSA P-256 certificate, resumption off, 3000 handshakes per row, the two rows run twice with the same result). No network, no Pingora, no QUIC:

|Groups offered|ClientHello|Server first flight|p50 per handshake, both sides|p99|Handshakes per second|
|---|---|---|---|---|---|
|`X25519`, P-256, P-384|298 B|818 B|453 us|512 us|2178|
|`X25519MLKEM768` only|1413 B|1841 B|336 us|392 us|2942|

The hybrid handshake carries about 1.1 KB more in each direction. It was not slower in CPU on this machine; why the plain X25519 path is slower here was not investigated, so read the CPU column as "no regression seen", not as a property of ML-KEM. Steady-state throughput does not depend on the group. Not measured: handshakes through the daemon, HTTP/3 first-request latency and QUIC Initial behaviour (HTTP/3 handshakes with the hybrid group complete in `h3_obeys_tls_pq_mode`, and no limit was raised), and other architectures.

## Not done

- Post-quantum certificate signatures, mTLS and SPIFFE identities.
- Handshake counts for HTTP/3 and upstream connections (see above).
