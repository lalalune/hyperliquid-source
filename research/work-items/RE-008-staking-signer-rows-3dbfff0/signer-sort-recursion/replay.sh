#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
base=$(dirname "$q")
bash "$base/signer-sort-dispatch/replay.sh" "$q/recursive.py"
d=$(mktemp -d work/signer-recursive.XXXXXX)
s=src/node115-staking
sha256sum "$s"/{Cargo.lock,src/validator_lifecycle.rs,src/snapshot.rs}
cargo build --quiet --offline --locked --release --lib --manifest-path "$s/Cargo.toml" --target-dir "$d"
cat "$base/bridge.rs" >"$d/cases.rs"
sed -n '/^#\[unsafe(no_mangle)\]/,/^}$/p' "$base/probe.rs" | sed '/^pub fn other/,$d' | sed '$d' >> "$d/cases.rs"
cat "$q/collisions.rs" >>"$d/cases.rs"
rustc --edition=2024 -O -Coverflow-checks=yes "$d/cases.rs" -L dependency="$d/release/deps" --extern node115_staking="$d/release/libnode115_staking.rlib" -o "$d/cases"
"$d/cases"
