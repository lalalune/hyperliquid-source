#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=${1:?output}
mkdir -p "$out"
s=src/node115-staking
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf" "$s"/src/snapshot{.rs,/history.rs} "$s"/src/snapshot/membership.rs "$s"/src/{validator_lifecycle,jailing,delegation}.rs "$s"/tests/history_membership.rs "$s"/Cargo.lock
rustc -Vv; cargo -V; python3 -V; objdump --version|head -1
readelf -SW "$elf"|grep -E ' \.(text|rodata) '
readelf -wf "$elf"|grep -E 'pc=0+(420b9c0|3cdba10|3ceb5a0|4555c40|3920a30|457f2f0|3c3f780)\.\.'
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3c12910 3c12928
dump 3c3fc5f 3c3fc9e
dump 420b9c0 420bb9c
dump 3920b20 3920c31
dump 457f2f0 457f688
dump 3cdba10 3cdbf0f
dump 4555c40 4555d77
dump 3ceb5a0 3ceb874
for build in first repeat; do
    cargo build -q --locked --offline --release --manifest-path "$s/Cargo.toml" --target-dir "$out/$build"
done
rustc --edition 2024 -O "$p/driver.rs" --extern node115_staking="$out/first/release/libnode115_staking.rlib" -L dependency="$out/first/release/deps" -o "$out/driver"
python3 "$p/check.py" "$elf" "$out"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" 2>&1|grep -E '^test (result|captured_minima|fallback_admits|historical_limit|allowlist_names)'
python3 -B -m unittest tests.test_node115_staking_jailing tests.test_staking_closure_115 tests.test_node115_staking_crate_map 2>&1
