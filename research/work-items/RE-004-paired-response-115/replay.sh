#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-paired-response-115
dep=src/node115-risk-spot-hold-reserve
mkdir -p work
out=$(mktemp -d work/paired-response.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, elftools, capstone;print(sys.version.split()[0],elftools.__version__,capstone.__version__)'
sha256sum "$p/paired.rs" "$dep/Cargo.lock" src/node115-base/src/l1_map.rs
cargo +1.95.0 build -j 4 --locked --offline --release --manifest-path "$dep/Cargo.toml" --target-dir work/spot-pair-deps
d=work/spot-pair-deps/release/deps
libs=("$d"/libindexmap-*.rlib)
test "${#libs[@]}" = 1
flags=(--remap-path-prefix "$p/=" --edition 2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 -L "dependency=$d" --extern "indexmap=${libs[0]}" -A dead_code)
for b in first second; do
    mkdir "$out/$b"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$out/$b" "$p/paired.rs"
    python3 "$p/census.py" "$out/$b" "$@"
    set --
done
rustc +1.95.0 "${flags[@]}" --test "$p/paired.rs" -o "$out/tests"
"$out/tests" --test-threads=1
