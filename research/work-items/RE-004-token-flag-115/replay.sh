#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-token-flag-115
mkdir -p work
out=$(mktemp -d work/token-flag.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, elftools; print(sys.version.split()[0], elftools.__version__)'
sha256sum "$p/flag.rs" src/node115-base/src/l1_map.rs
flags=(--edition 2024 -C codegen-units=16 -C opt-level=3 -C overflow-checks=yes)
for build in first second; do
    mkdir "$out/$build"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$out/$build" "$p/flag.rs"
    python3 "$p/census.py" "$out/$build" "$@"
done
rustc +1.95.0 "${flags[@]}" --test -o "$out/test" "$p/flag.rs"
"$out/test" --test-threads=1
