#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=${1:?output}
mkdir -p "$out"
s=src/node115-staking
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf" "$s"/src/snapshot{.rs,/history.rs} "$s"/tests/history_lookup.rs "$s"/Cargo.lock
rustc -Vv; cargo -V; python3 -V; objdump --version|head -1
readelf -SW "$elf"|grep -E ' \.(text|rodata) '
readelf -wf "$elf"|grep -E 'pc=0+(3be6f50|35c1a40|3c34fd0|3c3c260)\.\.'
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3be6f50 3be71fc
dump 35c1a40 35c1c18
objdump -s --start-address=0x797cec --stop-address=0x797cfc "$elf"
dump 3c3513a 3c35163
dump 3c3c552 3c3c58b
for mode in shared repeat inline; do
    args=()
    if [[ $mode == inline ]]; then args=(-Cllvm-args=-inline-threshold=300); fi
    rustc --edition 2024 -O --crate-type lib --emit obj "${args[@]}" "$p/body.rs" -o "$out/$mode.o"
    nm -CS "$out/$mode.o" |grep -E ' [Tt] '
    objdump -r "$out/$mode.o" |sed -n '/RELOCATION RECORDS FOR \[.text.lookup\]/,/^$/p' |sed 's/ *$//'
done
rustc --edition 2024 -O "$p/driver.rs" -o "$out/driver"
python3 "$p/check.py" "$elf" "$out"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" 2>&1|grep -E '^test (result|activation_includes|saturated_transition)'
python3 -B -m unittest tests.test_node115_staking_jailing tests.test_staking_closure_115 tests.test_node115_staking_crate_map 2>&1
