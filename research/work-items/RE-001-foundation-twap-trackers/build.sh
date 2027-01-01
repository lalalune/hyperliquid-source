#!/usr/bin/env bash
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
d=$1
python3 -B research/work-items/RE-001-foundation-kind-json/stage.py "$d/h"
python3 - "$d/h/l/src/lib.rs" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
lines=[]
for line in p.read_text().splitlines():
    if 'Balances' in line or 'walk::<Token, Wei>' in line:
        for name,ty in [('PerpStates','TwapState<book::PerpMarket>'),('SpotStates','TwapState<book::SpotMarket>'),('SpotWaiting','WaitingTwap<book::SpotMarket>'),('PerpWaiting','WaitingTwap<book::PerpMarket>')]:
            lines.append(line.replace('Token, Wei',f'TwapId, book::{ty}').replace('Balances',name))
    else:
        lines.append(line)
p.write_text('\n'.join(lines)+'\n')
PY
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5
export RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0'
taskset -c 0-4 cargo +1.95.0 rustc --offline --locked --release --target x86_64-unknown-linux-gnu     --target-dir "$d/out" --manifest-path "$d/h/b/Cargo.toml" -- -Cllvm-args=-import-instr-limit=60
