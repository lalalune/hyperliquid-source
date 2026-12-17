#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$elf" | grep -E "pc=0+(3c3c260|3c3d480|3d66200|15ed960|162a9a0|16290d0)\.\."
readelf -rW "$elf" | grep -E "^0+(64e7e88|64e0f70|64e0f78|64e0aa0) "
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3c3eb24 3c3ec67
dump 3c3ce45 3c3ce90
dump 3d66200 3d6631e
dump 162a9a0 162aaa2
objdump -s --start-address=0x458f40 --stop-address=0x458f48 "$elf" | sed 's/ *$//'
s=src/node115-staking
d=$(dirname "$0")
tmp=$(mktemp -d work/leap.XXXXXX)
source "$d/chrono.sh"
sha256sum "$s"/{src/{validator_lifecycle,jailing}.rs,tests/supplied_cooldown.rs,Cargo.lock}
{
    sed -n '/^#\[derive.*Ord.*\]$/,/^}/p' "$s/src/jailing.rs" | head -6
    sed -n '/^impl JailingTime {/,/^}/p' "$s/src/jailing.rs"
    echo 'mod delegation { use super::JailingTime;'
    sed -n '/^pub fn add_secs_saturating/,/^}/p' "$s/src/delegation.rs"
    echo '}'
    cat "$d/differential.rs"
} >"$tmp/check.rs"
compare() {
    rustc --edition=2024 -O -L "$tmp" --extern chrono="$tmp/libchrono.rlib" "$tmp/check.rs" -o "$tmp/check"
    "$tmp/check"
}
compare
sed -i 's/nanos < 2 \* BILLION/nanos <= 2 * BILLION/' "$tmp/check.rs"
if compare >"$tmp/control" 2>&1; then exit 1; fi
grep -A2 'assertion .* failed' "$tmp/control"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" | sed -e 's/ *$//' -e '${/^$/d;}'
