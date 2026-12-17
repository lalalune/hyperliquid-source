#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-archive-index
lib=src/node115-db/archive-block
: "${ROCKSDB_LIB_DIR:?directory containing librocksdb.a}"
: "${SNAPPY_LIB_DIR:?directory containing libsnappy.a}"
export ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/hash115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
for crate in "$lib" "$p"; do
    cargo +1.95.0 fmt --manifest-path "$crate/Cargo.toml" --check
done
for flag in '' --release; do
    cargo +1.95.0 test --offline --locked --features archive-index $flag --manifest-path "$lib/Cargo.toml"
done
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$p/Cargo.toml" -- -Ccodegen-units=1
python3 -B - "$CARGO_TARGET_DIR/release/archive-index" <<'PY'
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="hash115-") as d:
    subprocess.run([sys.argv[1], d+"/data"], check=True)
PY
python3 -B "$p/verify_hash.py" "$CARGO_TARGET_DIR"
