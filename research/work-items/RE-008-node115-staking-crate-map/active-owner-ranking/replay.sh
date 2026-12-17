#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
s=src/node115-staking
p=$(dirname "$0")
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf" "$s"/src/{snapshot,validator_lifecycle,delegation}.rs "$s"/src/snapshot/rank.rs "$s"/tests/ranking.rs "$s"/Cargo.lock
rustc -Vv; cargo -V; python3 -V; objdump --version|head -1
readelf -SW "$elf"|grep ' .text '
out=${1:?output dir}
mkdir -p "$out"
readelf -rW "$elf"|grep -E '^0+(64dfb50|64e9100) '
readelf -wf "$elf"|grep -E 'pc=0+(4224b30|3d70a50|37c2ef0|42258d0|4362d10|36ea3e0|3e1cc70)\.\.'
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 4224b30 42258c8 |awk '$1<"4224b52:" || ($1>="4224bb6:" && $1<"4224bc2:") || ($1>="4224c8b:" && $1<"4224d29:") || ($1>="4225774:" && $1<"42257b0:") || ($1>="4225847:" && $1<"422585d:")'
dump 42258d0 4225a2c |tail -25
dump 37c2ef0 37c3118 |grep '37c30[cde]'
dump 3d70a50 3d70db0 |grep -E '3d70(a[789a-f]|b9|c[016789a])'
dump 4362d10 43632a3
dump 36ea3e0 36ea4ec |grep '36ea48'
dump 3e1cc70 3e1e10e |awk '$1>="3e1ce00:" && $1<"3e1d160:"'
tmp=$(mktemp -d work/ranking.XXXXXX)
for mode in off thin thin_repeat; do
    rustc --edition 2024 -O -Clto="${mode%_repeat}" -Cllvm-args=-inline-threshold=500 --crate-type lib --emit obj "$s/src/snapshot/rank.rs" -o "$tmp/$mode.o"
done
cargo build --offline --locked --release --manifest-path "$s/Cargo.toml"
rustc --edition 2024 -O "$p/driver.rs" --extern node115_staking="$s/target/release/libnode115_staking.rlib" -L dependency="$s/target/release/deps" -o "$tmp/driver"
python3 "$p/check.py" "$elf" "$tmp/driver" "$out" "$tmp"/{off,thin,thin_repeat}.o
cargo test --offline --locked --manifest-path "$s/Cargo.toml" -- --test-threads=1 2>&1|grep -E '^test (result|capped_epoch)'
python3 -B -m unittest tests.test_node115_staking_jailing tests.test_staking_closure_115 tests.test_node115_staking_crate_map 2>&1
