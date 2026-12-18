#!/usr/bin/env bash
# Negative control. Compile the same quote with the locked allocator harness.
set -euo pipefail
d=work/spot-quote/allocator
base=research/work-items/RE-004-node115-set-referrer
mkdir -p "$d/src/bin"
cp "$base/Cargo.toml" "$base/Cargo.lock" "$d"
cp work/spot-quote/a/quote.rs "$d/src/lib.rs"
cp work/spot-quote/a/{discounts,referral_volume,volume_fold}.rs "$d/src"
cat >"$d/src/bin/roots.rs" <<'RS'
use set_referrer::StakeTracker;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    for f in [StakeTracker::spot_quote as *const (), StakeTracker::incremental_discount as _,
              StakeTracker::referrer_fraction as _, StakeTracker::active_discount as _] {
        std::hint::black_box(f);
    }
}
RS
out=work/spot-quote/linked
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --bin roots \
    --manifest-path "$d/Cargo.toml" -j3 --target-dir "$out"
nm -S "$out/release/roots" | grep '12StakeTracker.*10spot_quote17h'
