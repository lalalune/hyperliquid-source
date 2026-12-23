#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
out=$(mktemp -d work/first-spot.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, capstone, elftools; print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum "$p/register.rs" "$p/controls.rs" src/node115-base/src/l1_map.rs
opts=(--remap-path-prefix "$p/=" --edition 2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 --crate-name reg)
for pass in first second; do
    mkdir -p "$out/$pass/stock"
    rustc +1.95.0 "${opts[@]}" --crate-type lib --emit=obj --out-dir "$out/$pass" "$p/register.rs" -Cllvm-args=-enable-newgvn
    rustc +1.95.0 "${opts[@]}" --crate-type lib --emit=obj --out-dir "$out/$pass/stock" "$p/register.rs"
done
rustc +1.95.0 "${opts[@]}" -Cllvm-args=-enable-newgvn --test "$p/register.rs" -o "$out/tests"
"$out/tests" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
