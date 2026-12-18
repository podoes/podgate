#!/usr/bin/env bash
# Build the release binaries the prova VM lab runs (e2e/lab/vm.nix reads them from target/e2e-bin).
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
cargo build --release --locked -p podgate -p podgate-provider --bins
mkdir -p target/e2e-bin
cp target/release/podgate target/release/podgate-provider target/e2e-bin/
