#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-pinned-block-value
target=${1:-$(mktemp -d "$PWD/work/pin115.XXXXXXXX")}
: "${ROCKSDB_LIB_DIR:?directory containing static librocksdb.a}"
: "${SNAPPY_LIB_DIR:?directory containing static libsnappy.a}"
export ROCKSDB_STATIC=1 SNAPPY_STATIC=1
archive=${2:-$(echo "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/librocksdb-sys-0.11.0+8.1.1.crate)}
bash research/work-items/RE-009-node115-archive-admission/check.sh "$target"
bash "$p/rebuild-slice.sh" "$target" "$archive"
python3 -B "$p/verify_pin.py" "$target"
