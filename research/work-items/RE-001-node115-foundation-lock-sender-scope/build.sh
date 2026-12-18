#!/usr/bin/env bash
# Compile the probe into OUT. Run from the repository root with rustc 1.95.0; no network access.
# Usage: bash research/work-items/RE-001-node115-foundation-lock-sender-scope/build.sh OUT
set -euo pipefail
out=$(mkdir -p "$1" && cd "$1" && pwd)
here=research/work-items/RE-001-node115-foundation-lock-sender-scope
base=research/work-items/RE-001-node115-foundation
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
for pair in rate:occurrences rayon:pool; do
    CARGO_TARGET_DIR="$out/${pair%:*}" cargo +1.95.0 build --release --locked --offline -q \
        --manifest-path "$base-${pair#*:}/Cargo.toml"
done
CARGO_TARGET_DIR="$out/tokio" cargo +1.95.0 build --release --locked --offline -q --manifest-path "$here/tokio/Cargo.toml"
d=$out/rate/release/deps
r=$out/rayon/release/deps
t=$out/tokio/release/deps
mkdir -p "$out/chanbase"
rustc +1.95.0 --edition=2024 --crate-name chanbase --crate-type rlib -C opt-level=3 -C overflow-checks=yes \
    -C codegen-units=16 -C embed-bitcode=yes -C relocation-model=pic -L "dependency=$t" \
    --extern "tokio=$(echo "$t"/libtokio-*.rlib)" --out-dir "$out/chanbase" "$here/chanbase.rs"
s=$out/scope
python3 -B "$here/sources.py" "$s"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C save-temps --out-dir "$s"
       -L "dependency=$d" -L "dependency=$r")
rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C codegen-units=16 \
    --remap-path-prefix "$s=lock-snapshot" -C embed-bitcode=yes -C relocation-model=pic \
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
    --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$s/lib.rs"
rustc +1.95.0 --crate-name driver --remap-path-prefix "$s=lock-snapshot" "${flags[@]}" -C codegen-units=2 -C lto=thin \
    --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" --extern "rate=$s/librate.rlib" \
    --extern "chanbase=$out/chanbase/libchanbase.rlib" -L "dependency=$t" \
    --extern "tokio=$(echo "$t"/libtokio-*.rlib)" "$s/driver.rs"
