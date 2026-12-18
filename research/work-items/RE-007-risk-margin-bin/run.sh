#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
rustc +1.95.0 -Vv
python3 -c 'import sys, elftools; print(sys.version.split()[0], "pyelftools", elftools.__version__)'
for i in a b; do
    bash "$p/build.sh" "work/mt-deps-$i" "work/mt-$i"
done
python3 -B "$p/check.py" work/mt-a work/mt-b "$@"
