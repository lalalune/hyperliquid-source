#!/usr/bin/env bash
set -euo pipefail
packet=$(dirname "$0")
build=$(mktemp -d work/ready-probe.XXXXXX)
for run in one two; do
    cargo +1.95.0 rustc --offline --locked -j2 --release --manifest-path "$packet/Cargo.toml" \
        --target-dir "$build/$run" -- --emit=obj
done
cmp "$build"/one/release/deps/ready_probe-*.o "$build"/two/release/deps/ready_probe-*.o
rustc +1.95.0 -Vv
python3 "$packet/verify.py" "$build"/one/release/deps/ready_probe-*.o work/fu{30,,32}.crate
