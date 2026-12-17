#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
w=$1
mkdir -p "$w"
base=research/work-items/RE-009-node115-checkpoint-scan-errors
cp "$base"/diagnostic-construct/Cargo.lock "$base"/paths.rs "$w"
sed 's|../../../src|../../src|;s|../RE-009|../../research/work-items/RE-009|' "$base/Cargo.toml" > "$w/Cargo.toml"
sed 's|../../../src|../../src|' "$base/scan.rs" > "$w/scan.rs"
cargo +1.95.0 build --quiet --offline --locked --release --lib --manifest-path "$w/Cargo.toml" --target-dir "$w/deps"
d=$w/deps/release/deps
rustc +1.95.0 -Vv
for build in a b; do
    mkdir -p "$w/$build"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 \
        --emit=obj -L dependency="$d" --extern node115_checkpoint_discovery="$(ls "$d"/libnode115_checkpoint_discovery-*.rlib)" \
        --extern tikv_jemallocator="$(ls "$d"/libtikv_jemallocator-*.rlib)" -Cllvm-args=-hoist-common-insts=false \
        -Ccodegen-units=4 -Clto=thin -Cllvm-args=-inline-threshold=400 -Cllvm-args=-import-instr-limit=70 \
        research/work-items/RE-009-node115-retention-row-count/skip-fold/probe.rs --out-dir "$w/$build"
done
python3 -B "$q/check.py" "$w"
cargo +1.95.0 test --quiet --locked --offline --release --manifest-path src/node115-db/Cargo.toml --target-dir "$w/tests" --test checkpoint_allocation --test checkpoint_maintenance --test checkpoint_tail -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/' | sed '${/^$/d;}'
cargo +1.95.0 test --quiet --locked --offline --manifest-path src/node115-db/Cargo.toml --target-dir "$w/tests" --test checkpoint_allocation --test checkpoint_maintenance --test checkpoint_tail -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/' | sed '${/^$/d;}'
