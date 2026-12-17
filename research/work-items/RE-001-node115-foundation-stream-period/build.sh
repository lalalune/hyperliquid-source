#!/usr/bin/env bash
set -eu
out=$1
d=$2
mkdir -p "$out"
rustc +1.95.0 --crate-name driver --edition=2021 -C opt-level=3 -C overflow-checks=yes \
    -C codegen-units=1 -C lto=thin -C save-temps --out-dir "$out" -L "dependency=$d" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    "$(dirname "$0")/main.rs"
# Independent behavioral comparison with the operational module's private cell.
sed 's/^static PERIOD:/pub static PERIOD:/' src/node115-base/src/cadence.rs > "$out/lib.rs"
rustc +1.95.0 --edition=2021 --crate-type rlib --crate-name production -A dead_code \
    --out-dir "$out" -L "dependency=$d" --extern "chrono=$(echo "$d"/libchrono-*.rlib)" "$out/lib.rs"
rustc +1.95.0 --edition=2021 --test --crate-name checks --out-dir "$out" \
    -L "dependency=$d" --extern "production=$out/libproduction.rlib" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$(dirname "$0")/main.rs"
env -u NODE115_PERIOD_EXPECT "$out/checks" --nocapture
