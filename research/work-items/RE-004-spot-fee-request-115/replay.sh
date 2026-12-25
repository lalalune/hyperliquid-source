#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
idx=src/node115-risk-spot-hold-reserve
mkdir -p work
out=$(mktemp -d work/spot-fee.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, capstone, elftools; print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum "$p/spot.rs" "$p/controls.rs" src/node115-base/src/l1_map.rs "$idx/Cargo.lock"
RUSTFLAGS=-Cembed-bitcode=yes cargo +1.95.0 build --release --locked --offline -j4 --manifest-path "$idx/Cargo.toml" --target-dir work/pair-totals-deps
d=work/pair-totals-deps/release/deps
maps=("$d"/libindexmap-*.rlib)
test "${#maps[@]}" = 1
flags=(--remap-path-prefix "$p/=" --edition 2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 --crate-name spot
       -L "dependency=$d" --extern "indexmap=${maps[0]}")
for pass in first second; do
    mkdir "$out/$pass"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$out/$pass" "$p/spot.rs"
done
rustc +1.95.0 "${flags[@]}" --test "$p/spot.rs" -o "$out/tests"
"$out/tests" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
