#!/bin/bash
# pdi-refresh.sh OUT: save-temps build of RE-007-i3920-pdi-refresh/harness (flags of its README), for collect.py.
# Its objects give the compiled record of 0x2a88380, whose body the dcopies 0x55883a0 and 0x5588670 share.
set -euo pipefail
out=$(realpath -m "${1:?build directory}")
mkdir -p "$out"
cd research/work-items/RE-007-i3920-pdi-refresh/harness
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/t" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=50" cargo +1.95.0 build --release --offline --locked --quiet
cd ..
python3 -B build.py --verify --rebuild "$out/t/release/deps"
