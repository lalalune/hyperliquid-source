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
cat "$captures/shared.rs" >"$out/up.rs"
{
    sed -n '1,/^}$/p' "$items/RE-012-i3911-greeting-unwind/probe.rs"
    sed -n '20,40p' "$p01"
    sed -n '26,40p' "$items/RE-002-node115-rust-core-p04-drops/harness/src/bin/cons.rs"
    cat "$here/cli.rs"
} >"$out/app.rs"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 --cap-lints allow)
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -Ccodegen-units=1 -o "$out/libup.rlib" "$out/up.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app -Ccodegen-units=16 --emit=obj \
    --cfg "$mode" --out-dir "$out" --extern up="$out/libup.rlib" "$out/app.rs"
