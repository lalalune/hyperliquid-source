#!/usr/bin/env bash
# MIT. Compile only, with a no-op linker. Run at the repository root.
set -euo pipefail
out=${1:?fresh output directory}
here=$(dirname "$0")
items=research/work-items
owner=$items/RE-002-node115-perpdex-owner-drop/probe
capture=$items/RE-001-foundation-join-capture-2a9fba0
join=$items/RE-001-foundation-startup-join-2a98740
error=$items/RE-012-node115-gossip-error-ownership/error.rs
mkdir "$out"
# Keep the original types and function bodies. Omit the two address-taking
# users so that the capture and the middle future can be inlined.
cat "$owner/main.rs" >"$out/app.rs"
sed '/^#\[no_mangle\]/,$d' "$capture/capture.rs" >>"$out/app.rs"
sed '/^fn outer_drop/,/^extern "Rust" {/c\extern "Rust" {' "$join/probe.rs" >>"$out/app.rs"
if [[ ${2:-} == shift ]]; then
    sed 's/entry(p, q, black_box(false))/entry(p, q, b)/' "$here/joined.rs" >>"$out/app.rs"
else
    cat "$here/joined.rs" >>"$out/app.rs"
fi
cat "$owner/dep.rs" "$capture/add.rs" "$join/extra.rs" >"$out/dep.rs"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 --cap-lints allow)
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -Ccodegen-units=1 -o "$out/libdep.rlib" "$out/dep.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -o "$out/liberror.rlib" "$error"
rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app --cfg inlined \
    -Ccodegen-units=16 -Clto=thin -Csave-temps -Clinker=true --out-dir "$out" \
    --extern dep="$out/libdep.rlib" --extern error="$out/liberror.rlib" "$out/app.rs"
