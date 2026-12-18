#!/usr/bin/env bash
set -euo pipefail
out=$1
base=research/work-items/RE-008-staking-delegation-json
bash "$base/build.sh" "$out" first
if [[ ${2:-} == control ]]; then exit 0; fi
python3 - "$out/l/src/lib.rs" <<'PY'
from pathlib import Path
import sys
src = Path(sys.argv[1])
s = src.read_text()
assert s.count("last_epoch_round: Round") == 1
src.write_text(s.replace("last_epoch_round: Round", "last_epoch_round: u64"))
PY
RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j3 --manifest-path "$out/Cargo.toml" \
    --offline --locked --release --target x86_64-unknown-linux-gnu
