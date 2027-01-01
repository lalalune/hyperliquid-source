#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
out=${1:?fresh directory}
here=$(dirname "$0")
startup=research/work-items/RE-001-foundation-startup-join-2a98740
cycle=research/work-items/RE-001-foundation-startup-cycle-2a94e10
base=research/work-items/RE-002-node115-perpdex-owner-drop/probe
capture=research/work-items/RE-001-foundation-join-capture-2a9fba0
error=research/work-items/RE-012-node115-gossip-error-ownership/error.rs
mkdir "$out"
# Give the earlier setup layout a non-unit result. Only its destructor is compared.
sed -e '/^async fn setup(/s/) {/) -> Outcome {/' \
    -e '/^    black_box((b, &vec, state));/a\    unsafe { get_outcome() }' \
    "$startup/probe.rs" >"$out/setup.rs"
cat "$base/main.rs" "$capture/capture.rs" "$out/setup.rs" "$cycle/cycle.rs" "$here/parent.rs" >"$out/test.rs"
cat "$base/dep.rs" "$capture/add.rs" "$startup/extra.rs" >"$out/dep.rs"
echo 'retain!(Provider, keep_provider);' >>"$out/dep.rs"
flags=(--edition=2021 -C opt-level=3 -C overflow-checks=yes -C symbol-mangling-version=v0 --cap-lints allow)
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -C codegen-units=1 -o "$out/libdep.rlib" "$out/dep.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -o "$out/liberror.rlib" "$error"
for mode in moved borrow short extra word; do
    mkdir "$out/$mode"
    rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app --cfg "$mode" \
        -C codegen-units=16 -C lto=thin -C save-temps -Clinker=true \
        --extern error="$out/liberror.rlib" --extern dep="$out/libdep.rlib" \
        -o "$out/$mode/app" "$out/test.rs"
done
