#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-aggregate-update-115
base=research/work-items/RE-004-node115-schedule-request
mkdir -p work
o=$(mktemp -d work/aggregate.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
sha256sum "$p/update.rs" "$base/Cargo.lock"
cargo +1.95.0 build --offline --locked --release -j 4 --manifest-path "$base/Cargo.toml" --target-dir work/ann12
d=work/ann12/release/deps
lib=("$d"/libindexmap-*.rlib)
test "${#lib[@]}" = 1
flags=(--remap-path-prefix "$p/l1=l1" --edition 2024 -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes -L "dependency=$d" --extern "indexmap=${lib[0]}")
rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj "$p/update.rs" -o "$o/default.o"
nm -S "$o/default.o" | grep ' update$'
flags+=(-Cllvm-args=-jump-is-expensive)
rustc +1.95.0 "${flags[@]}" --test "$p/update.rs" -o "$o/tests"
"$o/tests" --test-threads=1
for b in first second; do
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj "$p/update.rs" -o "$o/$b.o"
    python3 -B "$p/check.py" "$o/$b.o" "$@"
    set --
done
