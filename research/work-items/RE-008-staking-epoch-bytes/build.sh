#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
items=$PWD/research/work-items
base=$items/RE-002-node115-elf-rmp-action-readers
out=$PWD/$1
mkdir "$out"
mkdir -p "$out/src" "$out/types/src" "$out/objects"
cp "$base/Cargo.lock" "$out/"
cp "$base/src/main.rs" "$out/src/"
sed "s|../../../src/|$PWD/src/|g" "$base/Cargo.toml" > "$out/Cargo.toml"
sed "s|../../RE-002|$items/RE-002|" "$base/types/Cargo.toml" > "$out/types/Cargo.toml"
sed '/^#\[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)\]/,$d' \
    "$items/RE-008-alt-staking-decoders/harness/l/src/lib.rs" > "$out/types/src/lib.rs"
cat "$here/epoch.rs" >> "$out/types/src/lib.rs"
flags=()
if [[ ${2:-} != control ]]; then flags+=(-Cllvm-args=-import-instr-evolution-factor=0.4); fi
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc -j2 --manifest-path "$out/Cargo.toml" --offline --locked --release --quiet \
    --target-dir "$out/build" -- -Csave-temps -Clinker=true "${flags[@]}"
for object in "$out"/build/release/deps/rmp_action_readers-*.rcgu.o; do
    if [[ $object != *no-opt* ]]; then cp "$object" "$out/objects/"; fi
done
