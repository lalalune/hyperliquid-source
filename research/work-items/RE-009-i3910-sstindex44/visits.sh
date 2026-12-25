#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "$1")
bash "$p/rust.sh" "$out"
export TMPDIR="$out" LC_ALL=C
(cd "$p"; sha256sum visits.rs visits.sh visitor.patch skip.txt)
cp "$p/visits.rs" "$out/"
patch --batch --silent --reverse -o "$out/original.rs" "$out/block_contents/index.rs" < "$p/visitor.patch"
(cd "$out"; sha256sum original.rs)
# Reproduce the previous test log, including the previous source digest, in an
# isolated temporary root. The production tree is untouched.
base=src/node115-db/src/block_reader
codec=src/node115-block-handle-codec/src
mkdir -p "$out/initial/$base/block_contents" "$out/initial/$codec"
cp "$codec/lib.rs" "$out/initial/$codec/"
cp "$base"/{index_policy,index_value,restart_encode}.rs "$out/initial/$base/"
cp "$out/original.rs" "$out/initial/$base/block_contents/index.rs"
(cd "$out/initial"; bash "$p/rust.sh" "$out/previous" > "$out/initial.log")
cmp "$out/initial.log" "$p/rust.log"
echo "original rust.log reproduced"
rustc +1.95.0 --edition=2024 --test -C overflow-checks=yes -D warnings \
  --extern node115_block_handle_codec="$out/libhandle.rlib" "$out/visits.rs" -o "$out/visits"
cd "$p"
"$out/visits" --test-threads=1 --nocapture | sed -E 's/finished in [0-9.]+s$/finished/'
