#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base="$here/../RE-002-node115-elf-json-struct-readers"
out=$(mkdir -p "$1" && cd "$1" && pwd)
mkdir -p "$out/src"
cp "$base"/src/{main,capture}.rs "$out/src/"
sed -i "/^mod stand_ins;/d" "$out/src/main.rs"
cp "$base/Cargo.lock" "$out/"
sed "s|path = \"\.\./|path = \"$base/../|g" "$base/Cargo.toml" > "$out/Cargo.toml"
cp "$here/readers.rs" "$out/src/first.rs"
cp "$here/tests.rs" "$out/src/tests.rs"
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc -j 4 --manifest-path "$out/Cargo.toml" --offline --locked --release --quiet \
    --target-dir "$out/target" -- -Csave-temps -Clinker=true
mkdir -p "$out/objects"
for obj in "$out"/target/release/deps/json_struct_readers-*.rcgu.o; do
    if [[ $obj != *no-opt* ]]; then cp "$obj" "$out/objects/"; fi
done
