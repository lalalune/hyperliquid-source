#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-smallmap-content-wave5
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
d="$PWD/work/$1"
mkdir "$d"
cp -r "$p"/{Cargo.toml,Cargo.lock,models.rs,pairs,small_map} "$d/"
mkdir "$d/src"
sed -i "s|../../../src/|$PWD/src/|g" "$d/Cargo.toml"
cp "$(dirname "$0")/probe.rs" "$d/src/main.rs"
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --offline --locked --release -j2 --manifest-path "$d/Cargo.toml" --target-dir "$d/out" -- -Clink-arg=-Wl,--emit-relocs
