#!/usr/bin/env bash
# Run at the repository root on Linux x86-64. Compiler probes only.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?supply a fresh directory in work/}"
out=$(cd "$1" && pwd)
p=research/work-items
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
: "${POINT_DEPS:?Supply the native-target, tokio and lib outputs from point-placement}"
rustc +1.95.0 -Vv

if [[ -z ${PAIR_DEPS:-} ]]; then
    cargo +1.95.0 build -j1 --release --locked --offline \
        --manifest-path "$p/RE-009-i3910-archive-pair-drop/Cargo.toml" --target-dir "$out/target"
    PAIR_DEPS=$out/target/release/deps
fi
d=$(cd "$PAIR_DEPS" && pwd)
args=()
for lib in tikv_jemallocator node115_archive_block alloy_primitives; do
    files=("$d"/lib"$lib"-*.rlib)
    [[ ${#files[@]} == 1 && -f ${files[0]} ]]
    args+=(--extern "$lib=${files[0]}")
done
for units in 3 8; do
    mkdir "$out/$units"
    rustc +1.95.0 --edition=2024 --crate-name archive_proj -Copt-level=3 \
        -Coverflow-checks=yes -Ccodegen-units="$units" -L "dependency=$d" \
        "${args[@]}" --emit=obj --out-dir "$out/$units" "$packet/probe.rs"
done

# Same independent writer and transaction models as the original row-release probe.
mkdir "$out/writer"
cp -r "$p/RE-011-node115-evm-block-node-176cc20/harness" "$out/writer/model"
cp "$p/RE-011-evm-tx-collect-1768fe0/transactions.rs" "$out/writer/model/rethp/src/lib.rs"
cp "$p/RE-011-evm-archive-row-drop-230e6e0/roots.rs" "$out/writer/model/src/main.rs"
cargo +1.95.0 rustc --offline --release --locked -j1 --manifest-path "$out/writer/model/Cargo.toml" \
    --target-dir "$out/writer/target" -- -Csave-temps -Ccodegen-units=8 \
    -Cllvm-args=-inline-cold-callsite-threshold=80

# The 431-byte specialization is also emitted by the point-placement probe.
bash "$packet/system.sh" "$out/system"
python3 -B "$packet/extract.py" "$out"
python3 -B "$packet/verify.py"
