#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$b" | grep -E 'pc=0*(446af70|446b070|2c47660)'
readelf -Wr "$b" | grep -E '^0*64df9f8| (446af70|446b070)$'
objdump -d -Mintel --start-address=0x2c47660 --stop-address=0x2c4d2e9 "$b" | grep -E '# 64e(6a68|6c18)'
objdump -d -Mintel --start-address=0x446af70 --stop-address=0x446b16e "$b" | sed 's/ <.*//'
base=7b1575460db65981f2b7b7b0c2d31c869e8ca31c
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
cat "$dir/base.log"
grep -qF "left: Some(Pdi(1))" "$dir/base.log"
grep -qF "right: None" "$dir/base.log"
echo 'Current registry'
test_registry . green
