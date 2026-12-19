#!/bin/bash
set -euo pipefail
out=$1
deps=$2
base=research/work-items/RE-001-node115-foundation-content-text-entries
bash "$base/build.sh" "$out" "$deps" 4
# Keep HintKind external so its variant visitor has a separate definition.
h="$out-hint-src"
mkdir "$h" "$h/src"
cp "$out-src/src/main.rs" "$h/src/"
sed 's/keep!(K, ReferenceOracleScalar)/keep!(K, kind::HintKind)/' "$base/src/lib.rs" >"$h/src/lib.rs"
echo 'use serde::Deserialize;' >"$h/src/kind.rs"
sed -n '46,56p' src/node115-alt-trading-action-deserialize/src/outcome.rs >>"$h/src/kind.rs"
grep -q 'pub enum HintKind' "$h/src/kind.rs"
sed -e '/compile "\$p\/src\/lib.rs"/i compile "$p/src/kind.rs" --crate-name kind --crate-type lib --extern "$(library serde)"' \
    -e 's/--crate-name map_rows /--crate-name map_rows --extern kind="$out\/libkind.rlib" /' \
    "$out-src/build.sh" >"$h/build.sh"
bash "$h/build.sh" "$out-hint" "$deps" 4
# Retain both enums, with two fewer text-key map instantiations.
sed -e '/keep!(K, User);/d' -e '/keep!(K, Unvalidated<u64>);/d' \
    -e '/keep!(K, V);/i\    keep!(K, kind::HintKind);' "$base/src/lib.rs" >"$h/src/lib.rs"
bash "$h/build.sh" "$out-both" "$deps" 4
