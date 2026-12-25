#!/usr/bin/env bash
# RE-011 #3922, #115. Build the response codecs and a drop use-count control. Neither is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
mkdir "$out/probe"
cp -R "$here/harness"/{Cargo.toml,Cargo.lock,src} "$out/probe/"
cd "$out/probe"
export CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0
export RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
for mode in response fewer; do
    if [[ "$mode" == fewer ]]; then sed -i '/from_str::<JsonRpcError>/d' src/main.rs; fi
    cargo +1.95.0 rustc --offline --locked --release --bin h1751380 -- \
        -Clink-arg=-Wl,--emit-relocs -Ccodegen-units=6
    cp "$out/target/release/h1751380" "$out/$mode"
    if [[ "$mode" == response ]]; then
        mkdir "$out/objects"
        cp "$out"/target/release/deps/h1751380-*.h1751380.*.rcgu.o "$out/objects/"
    fi
done
