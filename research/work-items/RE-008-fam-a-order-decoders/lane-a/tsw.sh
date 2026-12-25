#!/bin/bash
# tsw.sh NAME PYTHON-EDIT: rebuild the order-record writers of RE-004-node115-order-record-writers with one edit to
# harness/l/src/lib.rs (a Python statement on the string `s`; `c` is harness/Cargo.toml), then print `writers.py --near`.
# Run from the repository root with RE-004-node115-order-record-writers, RE-008-alt-state-decoders and
# RE-001-node115-alt-indexmap-dupkey-visitors checked out. The copy sits next to them (its patch paths are relative).
# v0: tsw.sh v0 pass
# v1: a, b, p and s skipped with Option::is_none instead of is_default (the edit is in v1.edit)
set -euo pipefail
n=$1; src=research/work-items/RE-004-node115-order-record-writers; d=research/work-items/zz-tsw-$n
L=$PWD/work/tsw/$n.build.log; mkdir -p work/tsw; rm -rf "$d"; mkdir -p "$d"; cp -r "$src/harness" "$d/"
python3 - "$d/harness" "$2" <<'PY'
import sys; h, e = sys.argv[1:3]; s = open(h + '/l/src/lib.rs').read(); c = open(h + '/Cargo.toml').read(); exec(e)
open(h + '/l/src/lib.rs', 'w').write(s); open(h + '/Cargo.toml', 'w').write(c)
PY
export CARGO_TARGET_DIR=$PWD/work/tsw/target-$n RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd "$d/harness" && cargo +1.95.0 build --release --offline --locked -j "${JOBS:-3}" >"$L" 2>&1)
dd=$CARGO_TARGET_DIR/release/deps; find "$dd" \( -name '*.bc' -o -name '*no-opt*' \) -delete
python3 "$src/writers.py" --near "$dd"
rm -rf "$CARGO_TARGET_DIR" "$d"
