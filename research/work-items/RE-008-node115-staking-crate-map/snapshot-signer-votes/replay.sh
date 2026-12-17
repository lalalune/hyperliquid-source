#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
s=src/node115-staking
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
p=$(dirname "$0")
out=${1:?supply output directory}
mkdir -p "$out"
sha256sum "$elf" "$s"/src/{validator_lifecycle,snapshot,jailing}.rs "$s"/tests/snapshot_jailing.rs "$s"/Cargo.lock
rustc -Vv; cargo -V; python3 -V; objdump --version|head -1
readelf -wf "$elf" | grep -E 'pc=0+(3c3c260|4224b30|3bcb9a0|3dbfff0|3d99000|436ca80|36f4e20)\.\.'
readelf -rW "$elf" | grep -E '^0+(64e8d08|64e92c8) '
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3c3c260 3c3cfb1 |awk '($1>="3c3c552:" && $1<="3c3c585:") || /3c3c741:|3c3c767:|3c3c70e:/'
dump 4224b30 42258c8|grep -E '4224b4|422549|42254a'
dump 3bcb9a0 3bcbb02|grep -E '3bcb9[e-f]|3bcba0|3bcbaa|3bcbab|3bcba79'
dump 3dbfff0 3dc0732 |grep -E '3dc00[a-c]|3dc0169:|3dc01[a-e]|3dc025|3dc026|3dc030|3dc039|3dc05[c-d]'
dump 436ca80 436cb81 |grep -E '436cb0|436cb1|436cb6|436cb7'
dump 3d99000 3d99138
tmp=$(mktemp -d work/signer-votes.XXXXXX)
objs=()
for mode in unwind abort abort_repeat; do
    dir="$tmp/$mode"
    cargo rustc --manifest-path "$s/Cargo.toml" --target-dir "$dir" --release --locked --offline --lib -- -Ccodegen-units=1 -Cpanic="${mode%_repeat}" --emit=obj
    objs+=("$dir"/release/deps/node115_staking-*.o)
done
python3 "$p/compare.py" "$elf" "$out" "${objs[@]}"
cmp "$out"/abort{,_repeat}.hex
rm "$out/abort_repeat.hex"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" -- --test-threads=1 2>&1 |grep -E '^test (result|protected_additions|floor_changes|fallback_collision)'
python3 -B -m unittest tests.test_node115_staking_jailing tests.test_staking_closure_115 tests.test_node115_staking_crate_map 2>&1
