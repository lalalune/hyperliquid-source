#!/bin/bash
# tsw.sh NAME PYTHON-EDIT: rebuild the order-record writers of RE-004-node115-order-record-writers with one edit to
# harness/l/src/lib.rs (a Python statement on the string `s`), then print `writers.py --near` for that build.
# Run from the repository root with RE-004-node115-order-record-writers and RE-008-alt-state-decoders checked out.
# v0: tsw.sh v0 pass
# v1: a, b, p and s skipped with Option::is_none instead of is_default (the edit is in v1.edit)
set -euo pipefail
n=$1; src=research/work-items/RE-004-node115-order-record-writers; d=work/tsw/$n
rm -rf "$d"; mkdir -p "$d"; cp -r "$src/harness" "$d/"
python3 - "$d/harness/l/src/lib.rs" "$2" <<'PY'
import sys; p, e = sys.argv[1:3]; s = open(p).read(); exec(e); open(p, 'w').write(s)
PY
export CARGO_TARGET_DIR=$PWD/work/tsw/target-$n RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd "$d/harness" && cargo +1.95.0 build --release --offline --locked -j "${JOBS:-3}" >"$PWD/../build.log" 2>&1)
dd=$CARGO_TARGET_DIR/release/deps; find "$dd" \( -name '*.bc' -o -name '*no-opt*' \) -delete
python3 "$src/writers.py" --near "$dd"
