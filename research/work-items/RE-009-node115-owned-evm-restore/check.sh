#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-owned-evm-restore
t=${1:-$(mktemp -d "$PWD/work/hash115.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
for s in src/node115-db src/node115-db/rocksdb-checkpoint; do
    for flag in "" --release; do
        cargo +1.95.0 test --locked --offline $flag --manifest-path "$s/Cargo.toml"
    done
done
cargo +1.95.0 build --locked --offline --release --manifest-path "$p/Cargo.toml"
python3 -B - "$t/release/owned-evm-restore" <<'PY'
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="hash115-") as root:
    subprocess.run([sys.argv[1], root+"/fixture"], check=True)
PY
python3 -B "$p/verify_restore_chain.py" "$t"
