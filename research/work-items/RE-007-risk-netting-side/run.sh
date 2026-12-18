#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
rustc +1.95.0 -Vv
python3 -V
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --test "$p"/side.rs -o work/netting-side-tests
work/netting-side-tests --test-threads=1
python3 -B "$p"/verify_side.py "$@"
