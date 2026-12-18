#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
dir=${1:?fresh work directory}
mkdir "$dir"
deps=$dir/deps
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$here/driver.rs"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 \
    --target-dir "$deps" --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$manifest"
for mode in inline stock; do
out=$dir/$mode
n=16
mkdir "$out"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out")
for lib in serde const_hex byteorder num_traits tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
test "${#f[@]}" = 1
 cfg+=(--extern "$lib=${f[0]}")
done
f=("$deps"/release/deps/libpaste-*.so)
test "${#f[@]}" = 1
cfg+=(--extern "paste=${f[0]}" -Ldependency="$out")
cp -r src/node115-db/vendor/rmp-0.8.14 "$out/rmp"
cp -r src/node-runtime/vendor/rmp-serde-1.3.0 "$out/rmpserde"
if [ "$mode" = inline ]; then sed -i '/^pub fn write_bin</i#[inline(always)]' "$out/rmp/src/encode/bin.rs"; fi
rustc +1.95.0 "${cfg[@]}" --crate-name rmp --crate-type rlib --cfg 'feature="std"' "$out/rmp/src/lib.rs"
cfg+=(--extern rmp="$out/librmp.rlib")
rustc +1.95.0 "${cfg[@]}" --crate-name rmp_serde --crate-type rlib "$out/rmpserde/src/lib.rs"
cfg+=(--extern rmp_serde="$out/librmp_serde.rlib")
rustc +1.95.0 "${cfg[@]}" --crate-name evm_rmp -Clto=thin -Csave-temps -Cllvm-args=-threads=4 -Ccodegen-units=$n "$here/driver.rs"
done
