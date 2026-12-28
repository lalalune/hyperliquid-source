#!/usr/bin/env bash
# RE-001 #3906 and RE-002 #11364. Compile the critical-message and lazy lock probes.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
mkdir -p work
out=$(mktemp -d "$PWD/work/critical-locks.XXXXXXXX")
echo "$out"
export CARGO_INCREMENTAL=0
stem=research/work-items/RE-001-node115-foundation
for pair in rate:occurrences rayon:pool; do
    cargo +1.95.0 build --release --offline --locked -j3 --manifest-path "$stem-${pair#*:}/Cargo.toml" \
        --target-dir "$out/${pair%:*}"
done
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --release --offline --locked --lib -j3 \
    --manifest-path src/node115-base/Cargo.toml --target-dir "$out/maps"
d=$out/rate/release/deps
r=$out/rayon/release/deps
h=$out/maps/release/deps
bash "$stem-lock-worker/build.sh" "$out/worker" "$d" "$r"
for name in lazy-count lazy-scope; do
    bash "$stem-$name/build.sh" "$out/$name" "$d" "$r"
done
for name in critical-operation message-init; do
    bash "$stem-$name/build.sh" "$out/$name" "$d" "$h"
done
bash "$stem-message-init/critical/build.sh" "$out/builder" "$d" "$h"

# Keep the original state builder, operation and counter in the same crate.
# Include the cadence module used by the current crit_msg.rs.
dir=$out/combined
mkdir -p "$dir/counter"
cp "$stem-critical-operation/driver.rs" "$dir/operation.rs"
sed "s/use node115_base::{lock_id, time}/use node115_base::lock_id/" "$stem-critical-counts/driver.rs" > "$dir/counter.rs"
sed -e 's/std::collections::HashMap/rustc_hash::FxHashMap as HashMap/' \
    -e 's/pub fn record/#[inline(always)] pub fn record/' \
    src/node115-base/src/crit_msg.rs > "$dir/counter/crit_msg.rs"
sed -e '/^fn main()/a\    counter::retain();\n    black_box(operation::invoke as *const ());\n    black_box(operation::retain as *const ());' \
    "$stem-message-init/critical/driver.rs" >"$dir/driver.rs"
cat >>"$dir/driver.rs" <<'RS'
pub mod operation;
pub mod counter;
use node115_base::{lock_id, cadence, time};
RS
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d" -L "dependency=$h")
for lib in tikv_jemallocator parking_lot rustc_hash; do
    flags+=(--extern "$lib=$(echo "$d"/lib"$lib"-*.rlib)")
done
for lib in node115_base anyhow chrono; do
    flags+=(--extern "$lib=$(echo "$h"/lib"$lib"-*.rlib)")
done
rustc +1.95.0 "${flags[@]}" -Ccodegen-units=4 -Clto=thin -Cllvm-args=-threads=2 \
    --remap-path-prefix="$dir=critical-locks" --emit=obj --out-dir "$dir" "$dir/driver.rs"
python3 -B research/work-items/RE-002-i11364-unwind-sweep-foundation-critical-locks/replay.py --objects "$out" "$@"
