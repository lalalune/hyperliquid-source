#!/bin/bash
set -euo pipefail
if [ "$#" -ne 0 ]; then
    echo "usage: $0 " >&2
    exit 2
fi
D=$(dirname "$0")
tmp=$(mktemp -d work/expiry-sweep.XXXXXXXX)
echo "$tmp"
mkdir -p "$tmp/slot/probe/src"
p="$tmp/slot/probe"
cp research/work-items/RE-001-node115-l1shared-low-pending-prune/probe/Cargo.toml "$p/"
cp research/work-items/RE-001-agent-tree-inserts/allocator.lock "$p/Cargo.lock"
cp "$D/main.rs" "$D/lib.rs" src/node115-base/src/cadence.rs "$p/src/"
sed -i -e 's/\["inline-more"\]/["inline-more", "allocator-api2"]/' \
    -e '/^\[patch.crates-io\]/aallocator-api2 = { path = "../../../../research/work-items/RE-008-node115-serde-json-newtype-variant/harness/vendor/allocator-api2-0.2.18" }' "$p/Cargo.toml"
printf "\n[profile.release.package.pending_prune]\nopt-level=3\ncodegen-units=2\n" >>"$p/Cargo.toml"
for side in first second; do
    for units in 5 6; do
        cargo +1.95.0 rustc --bin pending_prune --offline --locked --release -j5 \
            --features tikv-jemallocator/stats,tikv-jemallocator/profiling \
            --manifest-path "$p/Cargo.toml" --target-dir "$tmp/$side" \
            -- -Ccodegen-units="$units" -Clink-arg=-Wl,--emit-relocs >"$tmp/$side.$units.log" 2>&1 ||
            { tail -20 "$tmp/$side.$units.log" >&2; exit 1; }
        cp "$tmp/$side/release/pending_prune" "$tmp/$side/$units"
    done
done
sed '/^fn main() {$/a\    black_box(admit as *const ());' "$D/main.rs" >"$p/src/main.rs"
cat "$D/lookup.rs" >>"$p/src/main.rs"
for side in first second; do
    cargo +1.95.0 rustc --bin pending_prune --offline --locked --release -j5 \
        --features tikv-jemallocator/stats,tikv-jemallocator/profiling \
        --manifest-path "$p/Cargo.toml" --target-dir "$tmp/$side" \
        -- -Ccodegen-units=6 -Clink-arg=-Wl,--emit-relocs >"$tmp/$side.admit.log" 2>&1 ||
        { tail -20 "$tmp/$side.admit.log" >&2; exit 1; }
    cp "$tmp/$side/release/pending_prune" "$tmp/$side/admit"
done
