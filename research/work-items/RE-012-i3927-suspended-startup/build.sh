#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Compile only. No linking and no target input.
set -euo pipefail
out=${1:?fresh output directory}
src=$(dirname "$0")
p04=research/work-items/RE-002-node115-rust-core-p04-drops/harness
mkdir "$out"
sed '/^fn main()/,$d' "$p04/src/bin/cons.rs" >"$out/app.rs"
cat "$src/suspended.rs" >>"$out/app.rs"
cat "$p04/up/src/lib.rs" "$src/owners.rs" >"$out/up.rs"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 --cap-lints allow)
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -Ccodegen-units=1 -o "$out/libup.rlib" "$out/up.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app -Ccodegen-units=16 --emit=obj \
    --cfg "${2:-normal}" --out-dir "$out" --extern up="$out/libup.rlib" "$out/app.rs"
