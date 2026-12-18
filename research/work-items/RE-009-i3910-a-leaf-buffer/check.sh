#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
export CARGO_HOME="$PWD/work/storage-a/empty"
p=research/work-items/RE-009-i3910-a-leaf-buffer
python3 -B "$p/verify.py" --build
python3 -B -m unittest discover -s tests -p test_storage_a_leaf_buffer_115.py -v
CARGO_TARGET_DIR="$PWD/work/storage-a/build" cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/Cargo.toml -j4
python3 tools/byte_window_overlaps.py
