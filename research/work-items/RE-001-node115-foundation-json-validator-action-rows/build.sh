#!/usr/bin/env bash
set -eu
root=$(dirname "$0")
mkdir -p "$1"
export ORDERED_VOTES="$(cd "$1" && pwd)/ordered.rs"
# Keep the existing serde tags and declaration order. The L1Map key needs Ord.
sed -e "1d" -e "/^pub fn run/d" -e "/PartialOrd/!s/derive(De/derive(De, PartialEq, Eq, PartialOrd, Ord/g" \
    "$root/../RE-008-alt-oracle-hip3-template/harness/l/src/votes.rs" > "$ORDERED_VOTES"
export RUSTFLAGS="-Csymbol-mangling-version=v0"
cargo +1.95.0 rustc --bin row_reads --manifest-path "$(dirname "$0")/Cargo.toml" \
    --release --offline --locked -j5 --target x86_64-unknown-linux-gnu --target-dir "$1" -- -Csave-temps -Ccodegen-units=16
