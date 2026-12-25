#!/usr/bin/env bash
# Reproduce both intentionally failing comparisons as well as the corrected run.
set -euo pipefail
p=research/work-items/RE-009-i3910-modern43
out=$(realpath "$1")
export TMPDIR="$out" PYTHONDONTWRITEBYTECODE=1
src=${CODEC_ROOT:-.}/src/node115-db/src/block_reader/block_contents
function expected_failure() {
    local log=$1
    shift
    local rc=0
    "$@" > "$out/$log" 2>&1 || rc=$?
    test "$rc" = 1
    cmp "$p/$log" "$out/$log"
}
earlier="$out/earlier"
mkdir -p "$earlier/zstd" "$out/fallback-run"
patch -s -R -o "$earlier/zstd.rs" "$src/zstd.rs" < "$p/probe.patch"
patch -s -R -o "$earlier/zstd/sequences.rs" "$src/zstd/sequences.rs" < "$p/probe-sequences.patch"
cp "$src"/zstd/{literals,fse}.rs "$earlier/zstd"
echo "e0076007a190257b531d23284387bc6d09f4e68c1b618042891ad3378a253aba  $earlier/zstd.rs" | sha256sum --status -c -
echo "64683ea9bbd58810d7765a4e7fa75d33d282fff34a23192f0c79227ea1dcfb71  $earlier/zstd/sequences.rs" | sha256sum --status -c -
cp "$p/harness.rs" "$earlier"
rustc --edition 2024 --deny warnings --extern "node115_block_handle_codec=$out/libhandle.rlib" \
    --extern "twox_hash=$out/libtwox_hash.rlib" "$earlier/harness.rs" -O -C overflow-checks=yes -o "$earlier/driver"
ln -sfn "$out/original" "$earlier/original"
ln -sfn "$out/current" "$earlier/current"
ln -sfn "$out/current" "$out/fallback-run/current"
ln -sfn "$out/fallback" "$out/fallback-run/original"
ln -sfn "$out/driver" "$out/fallback-run/driver"
expected_failure probe.log python3 -B "$p/test.py" "$earlier"
python3 -B "$p/test.py" "$out" > "$out/post.log" 2>&1
cmp "$p/post.log" "$out/post.log"
expected_failure fast-initial.log python3 -B "$p/more.py" "$out"
python3 -B "$p/more.py" "$out/fallback-run" > "$out/scalar-initial.log" 2>&1
cmp "$p/scalar-initial.log" "$out/scalar-initial.log"
python3 -B "$p/gaps.py" "$out" > "$out/gaps.tsv"
cmp "$p/tables.tsv" "$out/tables.tsv"
cmp "$p/gaps.tsv" "$out/gaps.tsv"
for name in probe post fast-initial scalar-initial; do
    grep '^count' "$out/$name.log"
done
sha256sum "$out/gaps.tsv" | sed 's,  .*/,  ,'
