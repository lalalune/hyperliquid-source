#!/bin/bash
set -eu
base=$1
d=$(dirname "$0")
test ! -e "$base"
mkdir -p "$base"/{home,limited,default,swapped,two,wide}
triple=x86_64-unknown-linux-gnu
manifest=research/work-items/RE-010-i3912-direct-action-serializers/harness/Cargo.toml
sha256sum "$d/beat7.rs" "${manifest%/*}/Cargo.lock"
CARGO_HOME="$base/home" CARGO_TARGET_DIR="$base/out" RUSTFLAGS=-Csave-temps \
  cargo +1.95.0 build --offline --locked --release -j5 --target "$triple" \
  --manifest-path "$manifest" -p tikv-jemallocator
dep="$base/out/$triple/release/deps"
libs=("$dep"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
flags=(--edition=2021 -C opt-level=3 -C overflow-checks=off -C lto=thin -C save-temps
       -L dependency="$dep" --extern tikv_jemallocator="${libs[0]}")
rustc +1.95.0 "${flags[@]}" -C codegen-units=16 -Cllvm-args=-import-instr-limit=60 \
    --out-dir "$base/limited" "$d/beat7.rs"
rustc +1.95.0 "${flags[@]}" -C codegen-units=16 --out-dir "$base/default" "$d/beat7.rs"
# Keep the overall size and field offsets but exchange the two plain-row strides.
sed 's/Heartbeat(A, B, C, D/Heartbeat(A, C, B, D/' "$d/beat7.rs" > "$base/beat7.rs"
rustc +1.95.0 "${flags[@]}" -C codegen-units=16 -Cllvm-args=-import-instr-limit=60 \
    --out-dir "$base/swapped" "$base/beat7.rs"
rustc +1.95.0 "${flags[@]}" -C codegen-units=2 --out-dir "$base/two" "$d/beat7.rs"
# Same pair sizes with a 16-byte key instead of a 20-byte key.
sed -e 's/\[u8; 20\], \[u64; 13\]/[u64; 2], [u64; 14]/g' \
    -e 's/\[u8; 20\], \[u64; 3\]/[u64; 2], [u64; 4]/g' "$d/beat7.rs" > "$base/wide/beat7.rs"
rustc +1.95.0 "${flags[@]}" -C codegen-units=2 --out-dir "$base/wide" "$base/wide/beat7.rs"
