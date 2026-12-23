#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-spot-pair-115
dep=src/node115-risk-spot-hold-reserve
mkdir -p work
out=$(mktemp -d work/spot-pair.XXXXXXXX)
rustc +1.95.0 --version
cargo +1.95.0 build -j 4 --locked --offline --release --manifest-path "$dep/Cargo.toml" --target-dir work/spot-pair-deps
d=work/spot-pair-deps/release/deps
libs=("$d"/libindexmap-*.rlib)
test "${#libs[@]}" = 1
flags=(--remap-path-prefix "$p/=" --edition 2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 -L "dependency=$d" --extern "indexmap=${libs[0]}" -A dead_code)
for build in first second; do
    mkdir "$out/$build"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$out/$build" "$p/projection.rs"
    python3 "$p/census.py" "$out/$build" "$@"
done
rustc +1.95.0 "${flags[@]}" --test -o "$out/test" "$p/projection.rs"
"$out/test" --test-threads=1
