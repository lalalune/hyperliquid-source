#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
out=$(mktemp -d work/bole-halves.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, capstone, elftools; print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum "$p/halves.rs" "$p/controls.rs" src/node115-base/src/l1_map.rs
flags=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 --crate-name halves)
for pass in first second; do
    for limit in 30 90; do
        dir="$out/$pass/$limit"
        mkdir -p "$dir"
        rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$dir" \
            -Cllvm-args=-import-instr-limit="$limit" "$p/halves.rs"
    done
done
rustc +1.95.0 "${flags[@]}" --test "$p/halves.rs" -o "$out/tests"
"$out/tests" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
