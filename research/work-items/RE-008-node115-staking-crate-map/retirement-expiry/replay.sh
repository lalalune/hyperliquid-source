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
readelf -wf "$elf"|grep -E 'pc=0+(3c36ba0|3c3f780|3d6c410|3902890|39038f0|3be6f50|420b9c0)\.\.'
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3c3e76e 3c3e780
dump 3c3ea2c 3c3ea4e
dump 3c36ba0 3c36d01
dump 3c36e72 3c36ea0
dump 3c37150 3c37170
dump 3c373a2 3c37403
dump 3c3f780 3c3f7b4
dump 3c3fa2f 3c3fa4b
dump 3c3fb1f 3c4020d
dump 3d6c410 3d6c78d
dump 3902890 3902ac1
dump 39038f0 3903a69
for build in first repeat; do
    cargo build -q --locked --offline --release --manifest-path "$s/Cargo.toml" --target-dir "$out/$build"
done
rustc --edition 2024 -O "$p/driver.rs" --extern node115_staking="$out/first/release/libnode115_staking.rlib" -L dependency="$out/first/release/deps" -o "$out/driver"
python3 "$p/check.py" "$elf" "$out"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" 2>&1|grep -E '^test (result|rotation_and_unregister|captured_minima|fallback_admits|historical_limit|allowlist_names)'
python3 -B -m unittest tests.test_node115_staking_jailing tests.test_staking_closure_115 tests.test_node115_staking_crate_map 2>&1
