#!/usr/bin/env bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
out=$(realpath -m "$1")
mkdir "$out"
cd "$out"
mkdir -p node/src/consensus
cp "$src/alloc.rs" node/src/consensus/
cp "$src/model.rs" .
# Position the three calls using only whitespace, as in RE-008 batch 8.
python3 - "$src/batch.rs" <<'PY'
from pathlib import Path
import sys
lines = Path(sys.argv[1]).read_text().splitlines()
for token, line, col in [("get::<true>",129,14), ("find(",139,51), ("get::<false>",155,18)]:
    i, = [i for i, text in enumerate(lines) if text.strip().startswith(token)]
    if i >= line:
        raise ValueError("call position")
    lines[i] = " " * (col-1) + lines[i].lstrip()
    at = i-1 if line == 139 else i
    lines[at:at] = [""] * (line-1-i)
Path("node/src/consensus/rpc.rs").write_text("\n".join(lines) + "\n")
PY
rustc +1.95.0 -Vv
for mode in base simple_add short_key wrong_limit wrong_count wrong_flag; do
    mkdir "$mode"
    cfg=()
    if [[ "$mode" != base ]]; then cfg=(--cfg "$mode"); fi
    rustc +1.95.0 --edition=2021 --crate-type=rlib -Copt-level=3 "${cfg[@]}" model.rs --out-dir "$mode"
    rustc +1.95.0 --edition=2021 --crate-name batch --crate-type=cdylib --emit=obj \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Cllvm-args=-threads=4 \
        --extern model="$mode"/libmodel.rlib "${cfg[@]}" node/src/consensus/rpc.rs --out-dir "$mode"
done
