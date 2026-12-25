#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-ssthash45
j=research/work-items/RE-009-i3910-sstprops44
db=src/node115-db
s=$db/src/block_reader
out=$(realpath -m "$1")
mkdir -p "$out"
export TMPDIR="$out" PYTHONDONTWRITEBYTECODE=1
uname -sm
grep Cpus_allowed_list /proc/self/status || true
rustc --version
python3 -B "$j/stage.py" "${HASH_ROOT:-.}" "$out"
printf 'pub mod data_entries;\n' >> "$out/block_reader.rs"
cp "$s/data_entries.rs" "$out/block_reader/"
cp "$s/hash_index.rs" "$out/data_block_hash_index.rs"
cp "${HASH_ROOT:-.}/$s/block_contents/hash.rs" "$out/block_reader/block_contents/"
cp "$p/probe.rs" "$out/block_reader/block_contents.rs"
printf '#![forbid(unsafe_code)]\n#[allow(dead_code)] mod block_reader;\n#[allow(dead_code)] mod data_block_hash_index;\n' > "$out/main.rs"
(cd "$out" && sha256sum block_reader.rs data_block_hash_index.rs main.rs block_reader/*.rs block_reader/block_contents/*.rs)
rustc --edition 2024 --crate-name node115_block_handle_codec --crate-type rlib src/node115-block-handle-codec/src/lib.rs -o "$out/libhandle.rlib"
rustc --edition 2021 --crate-name twox_hash --crate-type rlib --cfg 'feature="xxhash64"' \
    --cfg 'feature="xxhash32"' --cfg 'feature="xxhash3_64"' "$db/vendor/twox-hash-2.1.5/src/lib.rs" -o "$out/libtwox_hash.rlib"
rustc --edition 2024 --test --deny warnings -C overflow-checks=yes \
   --extern "node115_block_handle_codec=$out/libhandle.rlib" \
   --extern "twox_hash=$out/libtwox_hash.rlib" "$out/main.rs" -o "$out/probe"
cd "$p"
"$out/probe" --test-threads=1 --nocapture | sed -E 's/finished in [0-9.]+s$/finished/'
