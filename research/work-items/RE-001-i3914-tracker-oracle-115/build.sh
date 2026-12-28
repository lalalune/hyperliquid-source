#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
h=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --target-dir "$1" --release --locked --offline -j3
cargo +1.95.0 build --manifest-path src/action-wire/Cargo.toml --target-dir "$1/wire" --release --locked --offline -j3
d=$1/release/deps
w=$1/wire/release/deps
args=()
for lib in serde serde_json rmp_serde; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -L "dependency=$d" -L "dependency=$w" \
  --extern "action_wire=$1/wire/release/libaction_wire.rlib" "${args[@]}" -o "$1/oracle" "$p/oracle.rs"
"$1/oracle" >"$1/oracle.txt"
python3 -B "$p/replay.py" "$1/oracle.txt"
