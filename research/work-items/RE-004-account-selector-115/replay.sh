#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
base=src/node115-risk-spot-keyed-refresh
mkdir -p work
o=$(mktemp -d work/selector.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
(cd "$p" && sha256sum selector.rs)
sha256sum "$base/Cargo.lock"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$base/Cargo.toml" --target-dir work/rayon28t
d=work/rayon28t/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
flags=(--edition 2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 -Clto=thin
       -Cllvm-args=-inline-threshold=100 -L "dependency=$d" --extern "tikv_jemallocator=${libs[0]}")
rustc +1.95.0 "${flags[@]}" --test "$p/selector.rs" -o "$o/tests"
"$o/tests" --test-threads=1
for b in first second; do
    mkdir "$o/$b"
    rustc +1.95.0 "${flags[@]}" --crate-type cdylib -Csave-temps "$p/selector.rs" --out-dir "$o/$b"
    python3 -B "$p/check_selector.py" "$o/$b"/selector.selector.*.rcgu.o "$@"
    set --
done
