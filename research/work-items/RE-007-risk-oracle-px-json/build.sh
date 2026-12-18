#!/usr/bin/env bash
# Run from the repository root. Only compile the reader harness. Run synthetic tests separately.
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-002-node115-elf-json-struct-readers
out=$1
[[ "$out" =~ ^work/[a-zA-Z0-9_-]+$ ]]
mkdir "$out"
mkdir "$out/reader"
cp -r "$base"/{Cargo.lock,Cargo.toml,src} "$out/reader/"
sed -i 's|../RE-002-node115-elf-json-small-map|../../../research/work-items/RE-002-node115-elf-json-small-map|' "$out/reader/Cargo.toml"
cp "$packet/probe.rs" "$out/"
sed '/pub fn exercise/,$d' src/node115-risk-state-codecs/l/src/qty.rs > "$out/quantity.rs"
sed -i '/at_40c0970::ScaledAndRawVlm;/i\    at_40be8a0::OraclePx;' "$out/reader/src/second.rs"
echo 'include!("../../probe.rs");' >> "$out/reader/src/second.rs"
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
opts=(--manifest-path "$out/reader/Cargo.toml" --offline --locked --features second -j5 --target-dir "$out/second")
cargo +1.95.0 rustc "${opts[@]}" --release --quiet -- -Csave-temps -Clinker=true
mkdir "$out/second/objects"
for object in "$out"/second/release/deps/json_struct_readers-*.rcgu.o; do
    if [[ $object != *no-opt* ]]; then cp "$object" "$out/second/objects/"; fi
done
cargo +1.95.0 test "${opts[@]}" --quiet -- oracle_checks
