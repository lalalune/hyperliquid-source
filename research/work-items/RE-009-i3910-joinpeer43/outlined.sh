#!/usr/bin/env bash
# Force the otherwise unchanged join controller out of line in private sources.
set -euo pipefail
j=$(cd "$(dirname "$0")" && pwd)
d=$(cd "$1" && pwd)
cd "$d/research/work-items/RE-002-node115-rayon-user-rows/harness"
src=local/rayon-core-1.12.1/src/join/mod.rs
test "$(grep -Fc '#[inline(always)] pub fn join_context<' "$src")" = 1
cp "$src" "$d/saved.rs"
trap 'cp "$d/saved.rs" "$src"' EXIT
sed -i 's/\#\[inline(always)\] pub fn join_context</#[inline(never)] pub fn join_context</' "$src"
sha256sum "$src"
for n in 5 4 2;do
    bash "$j/compile.sh" "$d" no-bulk-twin "$n" outlined
done
