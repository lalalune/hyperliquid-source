#!/usr/bin/env bash
# Run from the repository root after make fde-index.
set -euo pipefail
export LC_ALL=C
node=artifacts/node/115/hl-node
echo 'RE-010 #3919 paired reply, Linux x86-64 #115'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $node" | sha256sum -c -
sha256sum "$node" src/exchange/{Cargo.lock,src/outcome_orders.rs,src/outcome_orders/spot_paired_check.rs,tests/spot_orders.rs}
rustc -V
cargo -V
objdump --version | sed -n '1p'
readelf -rW "$node" | grep -E '^0+64e(7ad8|4ee8|4ea8) '
grep -E '^0x(3c090e0|469f430|3c06980)\b' work/index/node-115-fde.tsv
window() {
    objdump -dw -Mintel --start-address="0x$1" --stop-address="0x$2" "$node" |
        sed -nE '/^ +[a-f0-9]+:/{s/ <.*$//;p;}'
}
window 2c24870 2c24878
window 555778b 5557793
window 555a2cb 555a2d3
window 3c090f4 3c09126
window 3c09191 3c091bd
window 3c091d0 3c091f1
window 3c09205 3c09212
window 3c09228 3c09280
window 3c09285 3c09295
window 3c09339 3c0936a
window 3c0937c 3c09390
window 469f45d 469f465
window 469f4d8 469f4e3
window 469f72a 469f73f
window 469f744 469f7a5
window 469f7db 469f7f5
window 3c06a3b 3c06a4d
window 3c06a9f 3c06ad8
window 3c06af0 3c06afc
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml \
    --target-dir work/paired-check/build --test spot_orders -- --test-threads=1 | sed '${ /^$/d; }'
