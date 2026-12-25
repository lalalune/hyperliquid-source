#!/usr/bin/env bash
# MIT. RE-011 #3922, Linux x86-64. No program produced here is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
mkdir "$out/probe" "$out/objects"
cp -R "$here"/harness/{Cargo.toml,Cargo.lock,src} "$out/probe/"
cd "$out/probe"
export CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0 RUSTC_BOOTSTRAP=1
export RUSTFLAGS='' CARGO_TERM_COLOR=never
app=evm_rpc_request_fields
rustc +1.95.0 -Vv
cargo +1.95.0 -V
build() {
    cargo +1.95.0 rustc --release --offline --locked --bin "$app" -- \
        -Csave-temps -Clink-arg=-Wl,--emit-relocs -Ccodegen-units=3 -Zinline-mir=no
    cp "$out/target/release/$app" "$out/$1"
}
build request
for file in "$out"/target/release/deps/"$app"-*."$app".*.rcgu.o; do
    if readelf -h "$file" >/dev/null 2>&1; then cp "$file" "$out/objects/"; fi
done
# Recompile the same call with POST and URI initialization removed.
sed -i '/builder = builder.method(http::Method::POST).uri("\/");/d' src/main.rs
! grep -q 'builder.method(' src/main.rs
build control
