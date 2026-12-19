#!/usr/bin/env bash
# RE-001 #3906: compile the Vec-owning LockId::track probe (static, never run).
# Usage, from the repository root: build.sh OUT
# Reuses the pinned lock-sender-scope sources and the dependency lockfiles of
# foundation-occurrences and foundation-pool, as the rpc-store-lock packet does.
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
for mode in first repeat arc; do
    probe=scope.rs; [ "$mode" = arc ] && probe=scope-4f18bd0.rs
    s=$out/$mode/src
    python3 -B "$base-lock-sender-scope/sources.py" "$s"
    sed -i '/^\/\/\/ One scope/,$d; /    let owned =/,/^    ));/d; /^pub fn drive(/s/, s: String, v: /, _s: String, v: /' "$s/driver.rs"
    cat "$here/$probe" >> "$s/driver.rs"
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
