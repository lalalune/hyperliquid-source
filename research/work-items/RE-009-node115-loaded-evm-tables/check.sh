#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-loaded-evm-tables
: "${ROCKSDB_LIB_DIR:?directory containing librocksdb.a}"
: "${SNAPPY_LIB_DIR:?directory containing libsnappy.a}"
export ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/load115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
for units in 16 1; do
    cargo +1.95.0 rustc --locked --offline --release --manifest-path "$p/Cargo.toml" \
        --bin evm-load -- -Ccodegen-units=$units
    binary="$CARGO_TARGET_DIR/release/evm-load"
    if [[ $units == 16 ]]; then
        many=$(find "$CARGO_TARGET_DIR/release/deps" -maxdepth 1 -samefile "$binary")
    fi
    python3 -B - "$binary" <<'PY'
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="load115-") as d:
    subprocess.run([sys.argv[1], d+"/data"], check=True)
PY
done
python3 -B "$p/verify_load.py" "$many" "$binary"
