#!/usr/bin/env bash
# From the repository root. No network or captured code execution.
set -euo pipefail
here="$(dirname "$0")"
objdir="${1:?supply a scratch directory}"
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 PYTHONDONTWRITEBYTECODE=1
mkdir -p "$objdir"
rustc +1.95.0 -vV
python3 -B -c 'import sys,capstone; print(sys.version, "capstone", capstone.__version__)'
src=research/work-items/RE-002-node115-elf-root-visitors/visitors.rs
for run in 1 2; do
    file="$objdir/visitors-$run.o"
    rustc +1.95.0 --edition=2024 --crate-type=lib -Copt-level=3 -Coverflow-checks=true \
        -Ccodegen-units=1 --emit=obj -o "$file" "$src"
    python3 -B "$here/capture.py" "$file"
done
cmp "$objdir/visitors-1.o" "$objdir/visitors-2.o"
python3 -B "$here/predict.py"
python3 -B "$here/verify.py"
