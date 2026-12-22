#!/bin/bash
# Compile the probe crate with cargo (ThinLTO, 16 codegen units, tikv-jemallocator, path dependency src/node115-alt-trading-action-deserialize); it is never run.
# Usage: build.sh OUTPUT_DIRECTORY. OUT/objects receives the probe crate objects after ThinLTO.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out/objects" "$out/target"; mkdir -p "$out/objects"
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked \
    --manifest-path "$packet/Cargo.toml" --target-dir "$out/target"
for object in "$out"/target/release/deps/p08_vote_entry-*.p08_vote_entry.*-cgu.*.rcgu.o; do
    case "$(basename "$object")" in *.rcgu.o.rcgu.o) continue ;; esac
    cp "$object" "$out/objects/"
done
ls "$out/objects" | wc -l
