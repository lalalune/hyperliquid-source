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
readelf -wf "$elf"|grep -E 'pc=0+(3be6f50|35c1a40|3c3b2b0|3c38550|2b70940|4224b30|4553fd0|3c3c260)\.\.'
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
readelf -rW "$elf"|grep -E '^0+(64e7738|64e7740|64e8d08|64dfb50) '
objdump -s --start-address=0x7b9fc3 --stop-address=0x7b9fef "$elf"
dump 3c3860e 3c38657
dump 2b70940 2b70a37
dump 3c3b2b0 3c3b783
dump 4553fd0 455419b
dump 4224b30 4224b52
dump 4224bb6 4224bc2
dump 4224d17 4224d7f
dump 3c3c28d 3c3c2c1
dump 3c3c401 3c3c434
dump 3c3c552 3c3c58b
dump 3c3cbd4 3c3cbef
for build in first repeat; do
    cargo build -q --locked --offline --release --manifest-path "$s/Cargo.toml" --target-dir "$out/$build"
done
rustc --edition 2024 -O "$p/driver.rs" --extern node115_staking="$out/first/release/libnode115_staking.rlib" -L dependency="$out/first/release/deps" -o "$out/driver"
python3 "$p/check.py" "$elf" "$out"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" 2>&1|grep -E '^test (result|fallback_admits|historical_limit|allowlist_names)'
python3 -B -m unittest tests.test_node115_staking_jailing tests.test_staking_closure_115 tests.test_node115_staking_crate_map 2>&1
