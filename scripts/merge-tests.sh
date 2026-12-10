#!/usr/bin/env bash
# One-shot migration, kept for the record: merge a crate's `tests/*.rs` into the single
# `tests/integration.rs` binary, so the daemon links once instead of once per file.
#
#   scripts/merge-tests.sh <crate dir> <excluded stem>...
#
# The excluded stems keep their own test binary (a `#[global_allocator]`, a process-global
# subscriber). Every other file becomes `mod <stem>;` of `integration.rs`: its `mod common;`
# turns into `use crate::common;`, and its `#[path = "fixtures/..."] mod signer|fake;` pairs
# turn into `use crate::signer|fake;` (`integration.rs` declares those once).
set -euo pipefail

dir=${1:?crate dir}
shift
excluded=" $* "
tests="$dir/tests"
mods=()
fixture_mods=()

for file in "$tests"/*.rs; do
  stem=$(basename "$file" .rs)
  [ "$stem" = integration ] && continue
  case "$excluded" in *" $stem "*) continue ;; esac
  mods+=("$stem")
  sed -i \
    -e 's|^mod common;$|use crate::common;|' \
    -e '/^#\[path = "fixtures\/jwt\/signer.rs"\]$/d' \
    -e 's|^mod signer;$|use crate::signer;|' \
    -e '/^#\[path = "fixtures\/mcp\/fake.rs"\]$/d' \
    -e 's|^mod fake;$|use crate::fake;|' \
    "$file"
done

[ -f "$tests/fixtures/jwt/signer.rs" ] && fixture_mods+=('#[path = "fixtures/jwt/signer.rs"]' 'mod signer;')
[ -f "$tests/fixtures/mcp/fake.rs" ] && fixture_mods+=('#[path = "fixtures/mcp/fake.rs"]' 'mod fake;')

{
  echo "//! Every integration test of this crate, linked once."
  if [ -n "${*}" ]; then
    echo "//!"
    echo "//! Not here, each with its own binary because it needs process-wide state of its own"
    echo "//! (a \`#[global_allocator]\` or a process-global tracing subscriber): $*."
  fi
  echo
  echo "mod common;"
  [ ${#fixture_mods[@]} -gt 0 ] && printf '%s\n' "${fixture_mods[@]}"
  echo
  printf 'mod %s;\n' "${mods[@]}"
} >"$tests/integration.rs"
