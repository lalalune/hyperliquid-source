#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Compile object files only. Run at the repository root.
set -euo pipefail
here=$(dirname "$0")
out=${1:?new output directory}
mode=${2:-normal}
items=research/work-items
captures=$items/RE-001-node115-connection-captures
p01=$items/RE-012-node115-node-runtime-p01-probes/harness/src/lib.rs
mkdir "$out"
cat "$captures/shared.rs" "$here/permit.rs" >"$out/up.rs"
{
    sed -n '1,/^}$/p' "$items/RE-012-i3911-greeting-unwind/probe.rs"
    sed -n '20,40p' "$p01"
    sed -n '/^#\[repr(C)\]/,/^\/\/ Separate/{ /^\/\/ Separate/!p; }; /^enum Mode/,/^type Policy/p' "$captures/tasks.rs"
    sed -n '/^    #\[repr(u32)\]/,+1p' "$p01" | grep -B1 '7887'
    cat "$here/connection.rs"
} >"$out/app.rs"
# Keep the nested operation in the same crate with one set of leaf types.
sed -e 's/include!("types.rs");/use super::{black_box, leaf, unw, Unw, Leaf, Z};/' \
    -e '/^fn pin</,$d' "$items/RE-012-i3927-two-await-drop/stage.rs" >"$out/stage.rs"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 --cap-lints allow)
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -Ccodegen-units=1 -o "$out/libup.rlib" "$out/up.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app -Ccodegen-units=16 --emit=obj \
    --cfg "$mode" --out-dir "$out" --extern up="$out/libup.rlib" "$out/app.rs"
