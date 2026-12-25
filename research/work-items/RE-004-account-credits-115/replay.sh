#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
base=src/node115-risk-spot-keyed-refresh
mkdir -p work
o=$(mktemp -d work/credits.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
(cd "$p" && sha256sum credit.rs)
sha256sum "$base/Cargo.lock"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$base/Cargo.toml" --target-dir work/rayon28t
d=work/rayon28t/release/deps
idx=("$d"/libindexmap-*.rlib)
test "${#idx[@]}" = 1
flags=(--remap-path-prefix "$p/l1=l1" --edition 2021 -Copt-level=3 -Clto=off -Coverflow-checks=yes -Ccodegen-units=1
       -L "dependency=$d" --extern "indexmap=${idx[0]}")
rustc +1.95.0 "${flags[@]}" --test "$p/credit.rs" -o "$o/tests"
"$o/tests" --test-threads=1
for b in first second; do
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj "$p/credit.rs" -o "$o/$b.o"
    python3 -B "$p/check_credits.py" "$o/$b.o" "$@"
    set --
done
