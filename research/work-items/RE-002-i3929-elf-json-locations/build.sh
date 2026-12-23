#!/usr/bin/env bash
set -eu
p=research/work-items/RE-005-i3912-action-wire-ownership-id-reader/probe
[[ "$1" =~ ^[a-zA-Z0-9_-]+$ ]]
d="$PWD/work/$1"
mkdir "$d"
cp "$p/Cargo.lock" "$d/"
sed -e "s|../../../../src/|$PWD/src/|g" -e "s|../../RE-002-node115-elf-json-small-map|$PWD/research/work-items/RE-002-node115-elf-json-small-map|" -e 's|../../RE-002-node115-elf-json-struct-readers/src/main.rs|probe.rs|' "$p/Cargo.toml" > "$d/Cargo.toml"
cp "$(dirname "$0")/probe.rs" "$d/"
export RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --offline --locked --release --features compile-reader -j2 --manifest-path "$d/Cargo.toml" --target-dir "$d/out" -- -Clink-arg=-Wl,--emit-relocs
cp "$d/out/release/delayed_id_probe" "$d/locations"
CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --offline --locked --release --features compile-reader -j2 --manifest-path "$d/Cargo.toml" --target-dir "$d/out" -- -Ccodegen-units=1 -Clink-arg=-Wl,--emit-relocs
cp "$d/out/release/delayed_id_probe" "$d/duration"
sha256sum "$d/locations" "$d/duration"
CARGO_PROFILE_RELEASE_OPT_LEVEL=1 CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --offline --locked --release --features compile-reader -j2 --manifest-path "$d/Cargo.toml" --target-dir "$d/out" -- -Clink-arg=-Wl,--emit-relocs
cp "$d/out/release/delayed_id_probe" "$d/bounds"
sha256sum "$d/bounds"
