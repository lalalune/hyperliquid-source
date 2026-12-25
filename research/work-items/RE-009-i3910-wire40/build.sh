#!/usr/bin/env bash
set -euo pipefail
o=${1:?private output directory}
p=$(dirname "$0")
mkdir -p "$o"
h=research/work-items/RE-009-node115-abci-evm-filter-identity
rustc +1.95.0 -vV
rustc +1.95.0 --edition=2024 --crate-type bin -Csave-temps -Copt-level=3 \
  -Clto=thin -Ccodegen-units=1 -Coverflow-checks=yes "$h/values.rs" --out-dir "$o"
python3 -B "$p/extract.py" "$o"
