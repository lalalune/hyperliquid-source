#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "$1")
mkdir "$out"
export TMPDIR="$out" LC_ALL=C
base=src/node115-db/src/block_reader
codec=src/node115-block-handle-codec/src/lib.rs
rustc +1.95.0 -Vv
sha256sum "$codec" "$base"/{index_policy,index_value,restart_encode,block_contents/index}.rs
(cd "$p"; sha256sum probe.rs rust.sh)
mkdir "$out/block_contents"
cp "$base"/{index_policy,index_value,restart_encode}.rs "$out/"
cp "$base/block_contents/index.rs" "$out/block_contents/"
cp "$p/probe.rs" "$out/"
rustc +1.95.0 --edition=2021 --crate-name node115_block_handle_codec --crate-type rlib "$codec" -o "$out/libhandle.rlib"
rustc +1.95.0 --edition=2024 --test -C overflow-checks=yes -D warnings \
  --extern node115_block_handle_codec="$out/libhandle.rlib" "$out/probe.rs" -o "$out/probe"
cd "$p"
"$out/probe" --test-threads=1 --nocapture | sed -E 's/finished in [0-9.]+s$/finished/'
