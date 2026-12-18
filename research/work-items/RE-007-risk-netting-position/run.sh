#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
rustc +1.95.0 -Vv
python3 -V
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --test "$p/look.rs" -o work/position-reader-tests
work/position-reader-tests --test-threads=1
python3 -B "$p/replay.py"
