#!/bin/bash
set -euo pipefail
d=research/work-items/RE-006-node115-m-orderbook-a
mkdir -p work
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test -j2 --offline --locked --lib --manifest-path "$d/Cargo.toml" --target-dir work/m-orderbook-a-tests
python3 -B "$d/replay.py" | diff -u "$d/offline.log" -
