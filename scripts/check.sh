#!/usr/bin/env bash
# The one gate: `check` (devenv) runs this. Done means this exits 0.
set -euo pipefail

cd "$(dirname "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")")"

# Concurrent runs queue here instead of running several full gates at once (RAM thrash).
# -o: the lock is not inherited, so a test process that outlives the gate cannot hold it.
if [ -z "${VJ_GATE_LOCKED:-}" ]; then
  mkdir -p "${XDG_CACHE_HOME:-$HOME/.cache}"
  VJ_GATE_LOCKED=1 exec flock -o "${XDG_CACHE_HOME:-$HOME/.cache}/vj-gate.lock" "$0" "$@"
fi

# Every optional feature except `fips`: `--all-features` would turn the FIPS module on, and the
# gate would then test only that build while the shipped one (aws-lc-rs without it) went unrun.
features=fuzzing,h3-stats

cargo fmt --all --check
cargo clippy --workspace --all-targets --features "$features" --locked -- -D warnings
cargo nextest run --workspace --features "$features" --locked
cargo test --workspace --features "$features" --locked --doc
# The FIPS build: it must compile everywhere, and its handshakes must still pass the TLS policy
# tests (the FIPS provider has no X25519, so the classical group there is P-256).
cargo check --workspace --all-targets --features fips --locked
cargo nextest run -p podgate --features fips --locked -E 'test(/^crypto::|^pq_tls::|l4_termination_obeys_tls_pq_mode|h3_obeys_tls_pq_mode/)'
# The Yaegi host's Go module; its modules are vendored, so this never downloads. Go is
# in the devenv shell, so a missing go fails the gate instead of skipping these checks.
(cd plugins/yaegi-host && export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local && go vet ./... && go test ./...)
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --features "$features" --locked
cargo deny check
shellcheck scripts/*.sh
# The charts in docs/benchmarks/ must match the newest bench/results/ run.
scripts/bench-charts.sh --check
typos
