#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=${1:?output}
mkdir -p "$out"
s=src/node115-staking
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf" "$s"/src/snapshot{.rs,/history.rs} "$s"/src/snapshot/membership.rs "$s"/src/{validator_lifecycle,jailing,delegation}.rs "$s"/tests/live_membership.rs "$s"/Cargo.lock
rustc -Vv; cargo -V; python3 -V; objdump --version|head -1
readelf -SW "$elf"|grep -E ' \.(text|rodata) '
readelf -wf "$elf"|grep -E 'pc=0+(2c77640|2c68bb0|3be6f50|4221f40|4221510|2c6bad0|3c34fd0|3c3b8e0)\.\.'
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
readelf -rW "$elf"|grep -E "^00000000064e7(f10|f08|e70) "
dump 2c68cdc 2c68ce2
dump 2c77af1 2c77afc
dump 2c6bb5c 2c6bb7b
dump 3be6f50 3be6f91
dump 3c3511d 3c3518f
dump 3c3527f 3c35377
dump 3c35892 3c35995
dump 4221556 4221576
dump 4221976 42219cd
dump 4221fb5 4221fc1
dump 4222565 4222592
for build in first repeat; do
    cargo build -q --locked --offline --release --manifest-path "$s/Cargo.toml" --target-dir "$out/$build"
done
rustc --edition 2024 -O "$p/driver.rs" --extern node115_staking="$out/first/release/libnode115_staking.rlib" -L dependency="$out/first/release/deps" -o "$out/driver"
python3 "$p/check.py" "$elf" "$out"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" 2>&1|grep -E '^test (result|registration_resolves_history|registration_publishes|live_total_precedes_profile|rotation_and_unregister|captured_minima|fallback_admits|historical_limit|allowlist_names)'
python3 -B -m unittest tests.test_node115_staking_delegation tests.test_node115_staking_jailing tests.test_staking_closure_115 tests.test_node115_staking_crate_map 2>&1
