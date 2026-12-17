#!/usr/bin/env bash
# Run from the root of an integrated checkout. No captured code executes.
set -euo pipefail
source_root=$PWD
baseline=128c835e710944c49e3994d1874222be8bc056ec
base=research/work-items/RE-001-node115-foundation
proof="$base-lock-snapshot/integration"
scratch=$(mktemp -d)
echo "Comparison output in $scratch"
git archive "$baseline" -- tools src/node115-base/src provenance/artifacts.json \
    "$base"-{occurrences,pool} 'research/work-items/RE-001-node115-foundation-*/verify.py' \
    research/work-items/RE-002-node115-std-census/census.py \
    research/work-items/RE-002-node115-json-expected-literals-link/promotions.py \
    "$base"-lock-{acquire,edges,names,order,release,worker,scopes} |tar -xf - -C "$scratch"
for group in snapshot results owned shared info; do
    cp -R "$base-lock-$group" "$scratch/research/work-items/"
done
mkdir -p "$scratch"/{artifacts/node/115,work}
cp "$proof/inputs/lock_id.rs" "$scratch/src/node115-base/src/lock_id.rs"
cp "$source_root/artifacts/node/115/hl-node" "$scratch/artifacts/node/115/"
cd "$scratch"
export CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
rustc +1.95.0 -Vv
for pair in rate:occurrences rayon:pool; do
    CARGO_TARGET_DIR="$PWD/work/${pair%:*}" cargo +1.95.0 build --release --locked \
        --offline -j2 --manifest-path "$base-${pair#*:}/Cargo.toml"
done
for group in snapshot results owned shared info; do
    dir="$base-lock-$group"
    bash "$dir/build.sh" "work/$group" work/rate/release/deps work/rayon/release/deps
    if test -f "$dir/test.sh"; then
        bash "$dir/test.sh" "work/$group" work/rate/release/deps
    fi
done
python3 -B "$proof/compare.py"
