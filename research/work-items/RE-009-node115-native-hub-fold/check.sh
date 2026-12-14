#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-native-hub-fold
t=${1:-$(mktemp -d "$PWD/work/hub115.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --locked --offline --release --manifest-path "$p/Cargo.toml"
python3 -B - "$t/release" <<'PY'
from pathlib import Path
import subprocess
import sys
import tempfile

for binary in ("local-hub-fold", "native-hub-fold"):
    with tempfile.TemporaryDirectory(prefix="hub115-") as d:
        print(binary, flush=True)
        subprocess.run([Path(sys.argv[1])/binary, d+"/fixture"], check=True)
PY
python3 -B "$p/verify_fold.py" "$t"
