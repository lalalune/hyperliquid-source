#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
rustc +1.95.0 -Vv
python3 -V
python3 -B "$p/compare.py" "$@"
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes --test "$p/store.rs" -o work/netting-writeback-tests
work/netting-writeback-tests --test-threads=1 checks:: | sed -E '/^$/d;s/finished in [0-9.]+s/finished/'
python3 -B "$p/typed.py" "$@"
