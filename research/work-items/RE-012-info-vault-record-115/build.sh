#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh directory under work}
[[ "$d" = work/* && ! -e "$d" ]]
cargo +1.95.0 build --offline --release --locked -j5 --manifest-path src/node115-risk-question-entry/Cargo.toml --target-dir "$d"
deps=$d/release/deps
c=$d/num
CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --offline --release --locked -j5 --manifest-path src/node-runtime/Cargo.toml -p num-traits --target-dir "$c"
# Build the locked runtime date type against the probe's Serde instance.
rustc +1.95.0 --crate-name chrono --edition=2021 -O -C overflow-checks=yes --out-dir "$c" \
    -L dependency="$deps" -L dependency="$c/release/deps" -C codegen-units=16 --crate-type=rlib \
    --extern serde=$(echo "$deps"/libserde-*.rlib) --extern num_traits=$(echo "$c"/release/deps/libnum_traits-*.rlib) \
    --cfg 'feature="serde"' src/node115-base/vendor/chrono-0.4.38/src/lib.rs
top=research/work-items/RE-012-info-margin-rows-115/top.rs
for mode in rows utc; do
 out=$d/$mode
 mkdir "$out"
 src=$p/rows.rs
 flags=(-L dependency="$c/release/deps" -L dependency="$c" --extern chrono="$c/libchrono.rlib" --edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps")
 rustc +1.95.0 "${flags[@]}" --cfg "$mode" -C codegen-units=16 --crate-type=rlib "$src"
 rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" "$top"
 (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {rows,utc}/top.rows*.o >rows.sha256)
