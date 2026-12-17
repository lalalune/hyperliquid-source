#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
p=$(dirname "$0")
bin=artifacts/node/115/hl-node
echo "RE-012 #3927 Linux x86-64 node #115, bash $0"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $bin" | sha256sum -c -
sha256sum "$bin" src/hl-node/{Cargo.lock,src/gossip.rs,tests/gossip_batch.rs} "$p/../cases.tsv"
rustc -V
cargo -V
objdump --version | sed -n '1p'
readelf -rW "$bin" | grep -E '064e(64c0|86f0|8738|64b0) '
# Decode from each unwind start, retaining only the reviewed instructions.
window() {
    local end
    end=$(awk -v start="0x$1" '$1==start {print $2}' work/index/node-115-fde.tsv)
    test -n "$end"
    echo "0x$1..$end"
    objdump -d -Mintel --start-address="0x$1" --stop-address="$end" "$bin" |
        grep -E "^ ($2):"
}
window 4fadcc0 4faddcf
window 57e8970 57e8bbd
window 59d6b80 '59d6(c12|c1b|c1e|c21|c41|c43)'
window 595cb30 '595c(b41|b44|b47|b61|b64|b67|b6d|b72|b74|baf|bb2|bb5|bbb|bc0|bc2|bfd)'
window 595c3a0 '595c(3aa|3d0|3df|3f1|401|413|421|424|428|42b|435|53c|553|565|573|576|57f|5de)'
window 595e5c0 '595e(5ca|5f0|5f4|5fb|629|637|63e|641|645|648|652|77c|78a|78d|796|7f5)'
export CARGO_TARGET_DIR="$PWD/work/i3927/target"
mkdir -p work/i3927
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test gossip_batch \
    -- --exact batch_schedule_uses_execution_history_in_lookup_order \
    retained_batch_requires_the_local_stake_set_and_authentic_signature \
    --test-threads=1 --nocapture >work/i3927/tests.log 2>&1 || { tail -30 work/i3927/tests.log >&2; exit 1; }
d=work/i3927/target/debug/deps
echo 'Standalone ProposerScheduleHistory control'
rustc --edition=2024 -L dependency="$d" --extern node115_consensus="$(echo "$d"/libnode115_consensus-*.rlib)" \
    --extern node_runtime="$(echo "$d"/libnode_runtime-*.rlib)" "$p/before.rs" -o work/i3927/before
work/i3927/before
echo 'Batch callback and provider checks'
sed -n '/^running /,/^test result:/p' work/i3927/tests.log
grep -q '^test result: ok. 2 passed; 0 failed' work/i3927/tests.log
