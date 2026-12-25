#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-sstprops44
db=src/node115-db
out=$(realpath -m "$1")
mkdir -p "$out"
export TMPDIR="$out" PYTHONDONTWRITEBYTECODE=1
uname -sm
grep Cpus_allowed_list /proc/self/status
rustc --version
python3 --version
python3 -B "$p/stage.py" "${PROP_ROOT:-.}" "$out"
sha256sum "$p"/{main.rs,adapter.rs,stage.py}
(cd "$out" && sha256sum block_reader.rs block_reader/{footer.rs,index_policy.rs,stored_block.rs,block_contents/properties.rs})
rustc --edition 2024 --crate-name node115_block_handle_codec --crate-type rlib src/node115-block-handle-codec/src/lib.rs -o "$out/libhandle.rlib"
rustc --edition 2021 --crate-name twox_hash --crate-type rlib --cfg 'feature="xxhash64"' \
    --cfg 'feature="xxhash32"' --cfg 'feature="xxhash3_64"' "$db/vendor/twox-hash-2.1.5/src/lib.rs" -o "$out/libtwox_hash.rlib"
args=(--edition 2024 --deny warnings --extern "node115_block_handle_codec=$out/libhandle.rlib" --extern "twox_hash=$out/libtwox_hash.rlib" "$out/main.rs")
rustc "${args[@]}" -O -C overflow-checks=yes -o "$out/reader"
rustc "${args[@]}" --test -o "$out/unit"
"$out/unit" --test-threads=1
