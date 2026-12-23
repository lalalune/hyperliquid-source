#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
child=src/node115-priority-three/cursor-search
out=work/nested-orderbook-030
mkdir -p "$out"
python3 "$packet/verify.py"
rustc +1.95.0 --edition=2024 --crate-type=lib --crate-name node115_cursor_search \
    "$child/src/lib.rs" -o "$out/libnode115_cursor_search.rlib"
rustc +1.95.0 --edition=2024 --test "$packet/scan.rs" \
    --extern node115_cursor_search="$out/libnode115_cursor_search.rlib" -o "$out/scan"
"$out/scan" --test-threads=1
