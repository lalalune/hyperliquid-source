#!/usr/bin/env bash
set -eu
out=$1
d=$2
h=$3
mkdir -p "$out"
cp "$(dirname "$0")/driver.rs" "$out/driver.rs"
# Use the observed Fx hash and keep record inside the outer operation.
sed -e 's/std::collections::HashMap/rustc_hash::FxHashMap as HashMap/' \
    -e 's/pub fn record/#[inline(always)] pub fn record/' \
    src/node115-base/src/crit_msg.rs > "$out/crit_msg.rs"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes
    --remap-path-prefix "$out=critical-counts" -L "dependency=$d" -L "dependency=$h"
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)"
    --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)"
    --extern "chrono=$(echo "$h"/libchrono-*.rlib)"
    --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)")
rustc +1.95.0 --crate-name driver "${flags[@]}" -Ccodegen-units=1 --crate-type rlib -Csave-temps --out-dir "$out" "$out/driver.rs"
rustc +1.95.0 --crate-name checks "${flags[@]}" --test "$out/driver.rs" -o "$out/checks"
"$out/checks" --test-threads=1
