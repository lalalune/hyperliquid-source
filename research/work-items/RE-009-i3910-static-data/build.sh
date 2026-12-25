#!/usr/bin/env bash
# From the repository root with the Linux x86-64 Rust 1.95.0 toolchain.
set -euo pipefail
p=research/work-items/RE-009-i3910-static-data
mkdir -p work
out=$(mktemp -d work/slot-hex.XXXXXX)
echo "output $out"
rustc +1.95.0 -Vv
(
    cd "$out"
    rustc +1.95.0 --edition 2024 -Cllvm-args=-import-instr-limit=100 -O -Clto=thin \
        -Coverflow-checks=yes --emit=link -Csave-temps --crate-type=cdylib -Ccodegen-units=4 \
        "../../$p/cells.rs"
    sha256sum cells.cells.*.rcgu.o
)
python3 -B "$p/extract.py" "$out" | cmp - "$p/objects.json"
python3 -B "$p/check.py" --objects "$out"
