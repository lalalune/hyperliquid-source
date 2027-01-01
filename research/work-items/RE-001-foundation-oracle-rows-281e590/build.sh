#!/bin/bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
d=$1
src=research/work-items/RE-001-node115-foundation-l1-map-serde-visitors/harness
mkdir "$d"
mkdir -p "$d/l/src"
cp -r "$src"/{Cargo.toml,Cargo.lock,m,b,u} "$d/"
cp "$src/l/Cargo.toml" "$d/l/"
sed -i "s|../../../../src/|$PWD/src/|g" "$d/Cargo.toml"
cp "$(dirname "$0")/rows.rs" "$d/l/src/lib.rs"
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --manifest-path "$d/b/Cargo.toml" --target x86_64-unknown-linux-gnu --target-dir "$d/out" --offline --locked -j 2 --release -- -Csave-temps -Clinker=true
