#!/usr/bin/env bash
set -euo pipefail
base=$PWD/research/work-items/RE-002-node115-elf-json-struct-readers
named=$PWD/research/work-items/RE-011-i3922-named-readers
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
for group in named hash; do
    out="$1/$group"
    mkdir -p "$out/src"
    cp "$base"/src/*.rs "$out/src/"
    if [[ $group == named ]]; then
        sed -i '/^mod stand_ins;/d' "$out/src/main.rs"
        cp "$named/readers.rs" "$out/src/first.rs"
        cp "$named/tests.rs" "$out/src/tests.rs"
    fi
    sed -e "s|path = \"\.\./|path = \"$base/../|g" \
        -e 's|node-runtime/vendor/serde_json|global-constants/vendor/serde_json|' \
        -e 's/1\.0\.154/1.0.152/g' "$base/Cargo.toml" > "$out/Cargo.toml"
    sed '/^name = "serde_json"/{n;s/1.0.154/1.0.152/;}' "$base/Cargo.lock" > "$out/Cargo.lock"
    cargo +1.95.0 rustc --manifest-path "$out/Cargo.toml" --offline --locked --release --quiet \
        -j2 --target-dir "$1/target" -- -Csave-temps -Clinker=true
    mkdir -p "$out/objects"
    for obj in "$1"/target/release/deps/json_struct_readers-*.rcgu.o; do
        if [[ $obj != *no-opt* ]]; then cp "$obj" "$out/objects/"; fi
    done
done
