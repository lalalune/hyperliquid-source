#!/usr/bin/env bash
# Negative control: build.sh on the same main.rs without the two IntoIter<u64, B256> users (other::d, other::e).
# Usage: control.sh TARGET_DIR
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: control.sh TARGET_DIR}
mkdir -p "$out/crate/src"
out=$(cd "$out" && pwd)
cp "$here/crate/Cargo.toml" "$here/crate/Cargo.lock" "$out/crate/"
grep -v -E "pub fn (d|e)\(" "$here/crate/src/main.rs" | sed "s/ std::hint::black_box((other::d(std::hint::black_box(Default::default())), other::e(std::hint::black_box(Default::default()))));//" > "$out/crate/src/main.rs"
! grep -n -E "other::(d|e)" "$out/crate/src/main.rs"
cd "$out/crate"
sysroot=$(rustc +1.95.0 --print sysroot)
cargo +1.95.0 fetch --locked
CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps --remap-path-prefix=$out/crate=/home/ubuntu/hl/code_Mainnet --remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860" \
    cargo +1.95.0 build --release --offline --locked --target-dir "$out/target"
