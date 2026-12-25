#!/usr/bin/env bash
# Build only. The final linker is a no-op.
set -euo pipefail
out=${1:?fresh work directory}
here=$(dirname "$0")
startup=research/work-items/RE-001-foundation-startup-join-2a98740
base=research/work-items/RE-002-node115-perpdex-owner-drop/probe
capture=research/work-items/RE-001-foundation-join-capture-2a9fba0
error=research/work-items/RE-012-node115-gossip-error-ownership/error.rs
mkdir "$out"
cat "$base/main.rs" "$capture/capture.rs" "$startup/probe.rs" "research/work-items/RE-001-foundation-startup-cycle-2a94e10/cycle.rs" "$here/exchange.rs" >"$out/test.rs"
cat "$base/dep.rs" "$capture/add.rs" "$startup/extra.rs" >"$out/dep.rs"
flags=(--edition=2021 -C opt-level=3 -C overflow-checks=yes -C symbol-mangling-version=v0 --cap-lints allow)
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -C codegen-units=1 -o "$out/libdep.rlib" "$out/dep.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -o "$out/liberror.rlib" "$error"
for mode in outlined omit shift; do
    mkdir "$out/$mode"
    rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app --cfg "$mode" \
        -C codegen-units=16 -C lto=thin -C save-temps -Clinker=true \
        --extern error="$out/liberror.rlib" --extern dep="$out/libdep.rlib" \
        -o "$out/$mode/app" "$out/test.rs"
done
