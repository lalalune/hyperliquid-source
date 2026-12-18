#!/usr/bin/env bash
# Reuse the pinned lock-sender probe. Keep only the driver's two objects per run.
set -euo pipefail
here=$(dirname "$0")
out=$(mkdir -p "$1" && cd "$1" && pwd)
base=research/work-items/RE-001-node115-foundation
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
for pair in rate:occurrences rayon:pool; do
    CARGO_TARGET_DIR="$out/${pair%:*}" cargo +1.95.0 build -q --release --locked --offline -j 3 \
        --manifest-path "$base-${pair#*:}/Cargo.toml"
done
d=$out/rate/release/deps
r=$out/rayon/release/deps
s=$out/scope
for mode in first repeat half larger; do
    python3 -B "$base-lock-sender-scope/sources.py" "$s"
    # Replace the owned string scope with the RPC environment. Retain all
    # other instances for the ThinLTO inlining decisions of the scope family.
    sed -i '/^\/\/\/ One scope/,$d; /    let owned =/,/^    ));/d; /^pub fn drive(/s/, s: String, v: /, _s: String, v: /' "$s/driver.rs"
    cat "$here/scope.rs" >> "$s/driver.rs"
    case "$mode" in
        half) sed -i 's/STRIDE: usize = 32/STRIDE: usize = 16/' "$s/driver.rs" ;;
        larger) sed -i 's/WORDS: usize = 44/WORDS: usize = 45/' "$s/driver.rs" ;;
    esac
    flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C save-temps --out-dir "$s"
           -L "dependency=$d" -L "dependency=$r")
    rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C codegen-units=16 \
        --remap-path-prefix "$s=lock-snapshot" -C embed-bitcode=yes -C relocation-model=pic \
        --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
        --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$s/lib.rs"
    rustc +1.95.0 --crate-name driver --remap-path-prefix "$s=lock-snapshot" "${flags[@]}" -C codegen-units=2 -C lto=thin \
        --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" --extern "rate=$s/librate.rlib" \
        "$s/driver.rs"
    mkdir -p "$out/$mode/scope"
    cp "$s"/driver.driver.*-cgu.*.rcgu.o "$out/$mode/scope/"
done
