#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-bzip43
a=src/node115-db/src/block_reader/block_contents/bzip2.rs
native=$(realpath "$1")
tmp=$(realpath -m "$2")
mkdir -p "$tmp"
export TMPDIR="$tmp" PYTHONDONTWRITEBYTECODE=1
uname -sm
rustc -V
python3 -V
sha256sum "$a" "$p/harness.rs" "$p/expected.txt" "$p/vectors.py"
rustc --edition 2024 --crate-type rlib --crate-name node115_block_handle_codec src/node115-block-handle-codec/src/lib.rs -o "$tmp/libhandle.rlib"
flags=(--edition 2024 --deny warnings --extern "node115_block_handle_codec=$tmp/libhandle.rlib" "$p/harness.rs")
rustc "${flags[@]}" --test -o "$tmp/unit"
"$tmp/unit"
rustc "${flags[@]}" -O -C overflow-checks=yes -o "$tmp/driver"
python3 -B "$p/vectors.py" "$native/libtestbz.so" "$tmp/driver"
