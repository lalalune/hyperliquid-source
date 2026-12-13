#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-route-writer-release
: "${ROCKSDB_LIB_DIR:?directory containing librocksdb.a}"
: "${SNAPPY_LIB_DIR:?directory containing libsnappy.a}"
export ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/route115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
for name in release-buffer route-writer; do
    cargo +1.95.0 rustc --locked --offline --release --manifest-path "$p/Cargo.toml" \
        --bin "$name" -- -Ccodegen-units=16
    binary="$CARGO_TARGET_DIR/release/$name"
    sha256sum "$binary"
    python3 -B - "$binary" <<'PY'
import os
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="release115-") as d:
    subprocess.run([sys.argv[1], d+"/test"], check=True,
                   env={**os.environ, "LINER_FLUSH_PERIOD": "60"})
PY
done
python3 -B "$p/verify_writer.py" "$CARGO_TARGET_DIR/release"
