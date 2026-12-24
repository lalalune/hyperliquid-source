#!/usr/bin/env bash
# Run from the repository root. Use an empty directory for the two captures.
set -euo pipefail
out=${1:?provide an output directory under work/}
packet=$(dirname "$0")
target=x86_64-unknown-linux-gnu
export CARGO_BUILD_JOBS=1
CARGO_TARGET_DIR="$out/linux" cargo +1.95.0 build --offline --locked --release --lib \
    --target "$target" --manifest-path research/work-items/RE-001-node115-foundation-supervision/Cargo.toml
deps=$out/linux/$target/release/deps
tokio=("$deps"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
for run in a b; do
    dir=$out/$run
    mkdir "$dir"
    cp "$packet/probe.rs" src/node115-base/src/{production,scheduled}.rs "$dir"
    rustc +1.95.0 --edition=2021 --target "$target" --crate-type lib --crate-name monitor \
        -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 --emit=obj \
        --remap-path-prefix "$dir=monitor" -L "dependency=$out/linux/release/deps" -L "dependency=$deps" --extern "tokio=${tokio[0]}" \
        "$dir/probe.rs" -o "$dir/monitor.o"
done
cmp "$out/a/monitor.o" "$out/b/monitor.o"
