#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=$(mktemp -d work/perp-price.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, capstone, elftools; print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum "$p/"{price,controls}.rs "$p/../RE-004-i3908-b5-prices-at-precision/harness/l1/src/"{err,meta}.rs "$p/../l1-shared-amount-wrappers-115/wrapper-samples.tsv"
flags=(--remap-path-prefix "$p/l1=l1" --edition 2024 --crate-name price -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16)
for pass in first second; do
    for threshold in 0 6; do
        dir="$out/$pass/$threshold"
        mkdir -p "$dir"
        rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$dir" \
            -Cllvm-args=-jump-threading-threshold="$threshold" "$p/price.rs"
    done
done
rustc +1.95.0 "${flags[@]}" --test "$p/price.rs" -o "$out/tests"
"$out/tests" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
