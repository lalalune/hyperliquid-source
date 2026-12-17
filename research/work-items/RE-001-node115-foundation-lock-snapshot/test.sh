#!/usr/bin/env bash
set -eu
out=$1
d=$2
rustc +1.95.0 --edition=2024 --test --crate-name rate -C overflow-checks=yes \
    -L "dependency=$d" --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
    --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    -o "$out/check" "$out/lib.rs"
"$out/check" --test-threads=1
rustc +1.95.0 --edition=2024 -L "dependency=$d" --extern "rate=$out/librate.rlib" \
    -o "$out/snapshot" "$(dirname "$0")/snapshot.rs"
"$out/snapshot" 2>"$out/diagnostics"
for message in "recursive lock" "unexpected rayon thread index"; do
    grep -F "$message" "$out/diagnostics"
done
