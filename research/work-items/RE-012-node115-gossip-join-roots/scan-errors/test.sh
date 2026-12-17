#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-012-node115-gossip-join-roots/scan-errors
t=$(mktemp -d work/scan-test.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
echo "RE-012 #3927 bash $d/test.sh"
sha256sum artifacts/node/115/hl-node src/node115-checkpoint-discovery/src/lib.rs
rustc +1.95.0 -V
python3 -B "$d/../trace.py" | diff -u "$d/../edges.txt" -
echo "parent trace identical"
cargo +1.95.0 build --quiet --locked --offline --target-dir "$t" \
    --manifest-path src/node115-checkpoint-discovery/Cargo.toml
rustc +1.95.0 --edition=2024 -D warnings "$d/check.rs" -L dependency="$t/debug/deps" \
    --extern node115_checkpoint_discovery="$t/debug/libnode115_checkpoint_discovery.rlib" -o "$t/check"
(ulimit -Sn 32 && exec "$t/check" "$t/home")
