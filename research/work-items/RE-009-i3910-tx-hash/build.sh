#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?provide a fresh directory under work/}"
out=$(cd "$1" && pwd)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
if [[ -z ${PAIR_DEPS:-} ]]; then
    cargo +1.95.0 build --offline --locked --release -j1 --target-dir "$out/target" \
        --manifest-path research/work-items/RE-009-i3910-archive-pair-drop/Cargo.toml
    PAIR_DEPS=$out/target/release/deps
fi
d=$(cd "$PAIR_DEPS" && pwd)
args=()
for name in node115_archive_block alloy_consensus alloy_primitives; do
    lib=("$d"/lib"$name"-*.rlib)
    [[ ${#lib[@]} == 1 && -f ${lib[0]} ]]
    args+=(--extern "$name=${lib[0]}")
done
rustc +1.95.0 -Vv
rustc +1.95.0 --edition=2024 --crate-name tx_probe --crate-type lib \
    -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 -L "dependency=$d" \
    "${args[@]}" --emit=obj,llvm-ir --out-dir "$out" "$p/probe.rs"
