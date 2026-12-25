#!/usr/bin/env bash
# RE-011 #3922. Both probes use the real UrlQuery implementation. No program is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
mkdir "$out/probe"
cp -R "$here"/harness/{Cargo.toml,Cargo.lock,src} "$out/probe/"
cd "$out/probe"
export CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0
for mode in separate joint; do
    if [[ $mode == joint ]]; then
        python3 "$here/unit.py"
    fi
    cargo +1.95.0 rustc --offline --locked --release --bin forward_query -- \
        -Clink-arg=-Wl,--emit-relocs -Csave-temps
    cp "$out/target/release/forward_query" "$out/$mode"
done
mkdir "$out/objects"
cp "$out"/target/release/deps/forward_query-*.forward_query.*.rcgu.o "$out/objects/"
