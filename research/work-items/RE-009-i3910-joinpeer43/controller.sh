#!/usr/bin/env bash
# Vary only the inlining attribute of the outer free in_worker.
set -euo pipefail
j=$(cd "$(dirname "$0")" && pwd)
d=$(cd "$1" && pwd)
cd "$d/research/work-items/RE-002-node115-rayon-user-rows/harness"
src=local/rayon-core-1.12.1/src/registry.rs
test "$(grep -Fc '#[inline(always)] pub(super) fn in_worker<' "$src")" = 1
cp "$src" "$d/saved-registry.rs"
trap 'cp "$d/saved-registry.rs" "$src"' EXIT
sed -i 's/\#\[inline(always)\] pub(super) fn in_worker</#[inline(never)] pub(super) fn in_worker</' "$src"
sha256sum "$src"
for n in 4 5 8;do
    bash "$j/compile.sh" "$d" no-bulk-twin "$n" controller
done
