#!/usr/bin/env bash
# Offline build. Only build scripts and the host compiler run. The final link is skipped.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
orders="$here/../RE-008-node115-order-json-writers/harness"
qty="$here/../RE-004-node115-wire-qty-decimal-string/harness"
mkdir "${1:?fresh directory under work}"
out=$(cd "$1" && pwd)
rustc +1.95.0 -vV
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 cargo +1.95.0 rustc --quiet --release --offline --locked \
  --manifest-path "$orders/Cargo.toml" --bin order_pretty --target-dir "$out/t" \
  --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=["c"]' \
  --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' -- -Clinker=true
cargo +1.95.0 build --quiet --offline --locked --release --manifest-path "$qty/Cargo.toml" \
  --target-dir "$out/qty" --lib -p hl_wq115_l1
cd "$out"
cp -R "$orders/src" src
cp "$qty/l1/src/wire_qty.rs" src/
patch -s -d src -p1 < "$here/order.patch"
deps=()
for lib in serde serde_json tikv_jemallocator rust_decimal; do
  f=(*/release/deps/lib"$lib"-*.rlib)
  [ "${#f[@]}" = 1 ] && [ -f "${f[0]}" ] || exit 1
  deps+=(--extern "$lib=${f[0]}")
done
mkdir objects
rustc +1.95.0 --crate-name order_pretty --edition=2021 -Ldependency=t/release/deps \
  -Ldependency=qty/release/deps "${deps[@]}" -Copt-level=3 -Ccodegen-units=8 -Clto=thin \
  -Coverflow-checks=on -Csave-temps -Clinker=true -Csymbol-mangling-version=v0 -Awarnings \
  --out-dir objects src/bin/order_pretty.rs
