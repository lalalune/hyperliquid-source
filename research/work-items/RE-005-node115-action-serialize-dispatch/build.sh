#!/usr/bin/env bash
# RE-005 / issue #3912: offline rebuild of the node #115 Action::serialize comparison source.
# Usage (repository root): build.sh [BUILD_DIR]   default work/re005-action-serialize/build
set -euo pipefail

d="research/work-items/RE-005-node115-action-serialize-dispatch"
harness="research/work-items/RE-005-node115-wave20-rmp-serde-a-census/harness"
build="${1:-work/re005-action-serialize/build}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/work/re005-action-serialize/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"

rustc +1.95.0 --version
cargo +1.95.0 --version
mkdir -p "$build"
python3 "$d/gen_source.py" "$d/arms.tsv" "$build/action_serialize.rs"
cmp "$build/action_serialize.rs" "$d/action_serialize.rs"

# serde 1.0.229, rmp-serde 1.3.0 and tikv-jemallocator 0.6.0 from the pinned Wave-20 lockfile.
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" \
    --release --offline --locked
deps="$CARGO_TARGET_DIR/release/deps"
args=()
for name in serde rmp_serde tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done

for rep in 1 2; do
    rm -rf "$build/$rep"
    mkdir -p "$build/$rep"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 \
        -Csave-temps --target x86_64-unknown-linux-gnu --crate-type bin \
        --crate-name re005_action_serialize "${args[@]}" -L "dependency=$deps" \
        --out-dir "$build/$rep" "$d/action_serialize.rs"
    "$build/$rep/re005_action_serialize"
done
echo "Both offline builds and encoding checks passed under $build/{1,2}."
