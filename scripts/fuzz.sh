#!/usr/bin/env bash
# Fuzz one parser with cargo-fuzz (libFuzzer). A measurement outside `check`: run it by hand.
#
# Usage: scripts/fuzz.sh <target> [seconds, default 60]
#   target: a file in fuzz/fuzz_targets/ without `.rs` (proxy_protocol, resp, fastcgi, cel,
#           strict_json, grpc_web, sse, content_guard_json, rule)
#
# cargo-fuzz passes sanitizer flags that need nightly; RUSTC_BOOTSTRAP=1 lets the pinned stable
# rustc take them, and `--sanitizer none` keeps the build free of them. A crash leaves its input in
# fuzz/artifacts/<target>/: turn it into a regression test in that module's `mod test`.
set -euo pipefail

target=${1:?usage: scripts/fuzz.sh <target> [seconds]}
seconds=${2:-60}

cd "$(dirname "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")")/fuzz"
RUSTC_BOOTSTRAP=1 cargo fuzz run --sanitizer none "$target" -- "-max_total_time=$seconds"
