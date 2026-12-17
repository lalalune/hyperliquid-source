#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
s=src/node115-staking
p=$(dirname "$0")
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf" "$s"/src/{snapshot,validator_lifecycle,delegation}.rs "$s"/tests/eligibility.rs "$s"/Cargo.lock
rustc -Vv; cargo -V; python3 -V; objdump --version|head -1
readelf -SW "$elf"|grep ' .text '
readelf -rW "$elf"|grep -E '^0+64dfb50 '
readelf -wf "$elf"|grep -E 'pc=0+(4224b30|3bcc5b0|3d5d540|4554cb0|4551930|45523a0|35bdfb0)\.\.'
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 4224d03 4224d8a
dump 3bcc5b0 3bcc614
dump 3d5d540 3d5daa8
tmp=$(mktemp -d work/prefix.XXXXXX)
cargo build --offline --locked --release --manifest-path "$s/Cargo.toml"
rustc --edition 2024 -O "$p/driver.rs" --extern node115_staking="$s/target/release/libnode115_staking.rlib" -L dependency="$s/target/release/deps" -o "$tmp/driver"
python3 "$p/check.py" "$elf" "$tmp/driver"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" -- --test-threads=1 2>&1|grep -E '^test (result|protected_missing)'
python3 -B -m unittest tests.test_node115_staking_jailing tests.test_staking_closure_115 tests.test_node115_staking_crate_map 2>&1
