#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
out=$(mktemp -d work/gas-restart.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, capstone, elftools; print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum "$p/gas.rs" "$p/controls.rs" src/node115-packed-millis/lib.rs
flags=(--remap-path-prefix "$p/=" --edition 2024 -Copt-level=3 -Coverflow-checks=no -Ccodegen-units=16 --crate-name gas)
for pass in first second; do
    mkdir "$out/$pass"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$out/$pass" "$p/gas.rs"
done
rustc +1.95.0 "${flags[@]}" --test "$p/gas.rs" -o "$out/tests"
"$out/tests" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
