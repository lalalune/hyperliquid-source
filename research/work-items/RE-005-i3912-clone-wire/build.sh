#!/bin/bash
# Offline x86-64 #115 Hip3 clone and its nested drop. Run from repository root.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$PWD/work/${1:?new build name under work/}
[[ "$1" =~ ^[a-z0-9_-]+$ ]] && [[ ! -e "$out" ]] || exit 2
test "$(rustc +1.95.0 --version --verbose | awk '/^commit-hash:/ {print $2}')" = 59807616e1fa2540724bfbac14d7976d7e4a3860
items=$PWD/research/work-items
model=$items/RE-005-i3912-action-clone/harness
mkdir -p "$out/h/harness"
probe=$out/h/harness
cp -R "$model"/{Cargo.toml,Cargo.lock,src,action_traits_crate} "$probe/"
ln -s "$items/RE-012-node115-tuple-line-writers" "$out/RE-012-node115-tuple-line-writers"
patch --batch --fuzz=0 -p1 -d "$probe" < "$here/hip3.patch"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$out/build"
export RUSTFLAGS="-Csave-temps -Cllvm-args=-threads=1"
cargo +1.95.0 rustc --release --offline --locked -j1 --bin wave7-action-traits \
    --manifest-path "$probe/Cargo.toml" -- \
    --remap-path-prefix="$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
# Use the pinned six-unit R configuration of RE-005-node115-action-drop-partitions.
# Its locked dependencies except alt_u256 are already in the traits build.
d=$CARGO_TARGET_DIR/release/deps
rustc +1.95.0 --edition=2021 -O -Cembed-bitcode=yes --crate-type=rlib --crate-name=alt_u256 \
    -o "$d/libalt_u256-model.rlib" src/node115-alt-trading-action-deserialize/u256/src/lib.rs
sed -e 's@d=\$deps/x86_64-unknown-linux-gnu/release/deps@d=$deps/release/deps@' \
    -e 's/-threads=4/-threads=1/' "$items/RE-005-node115-action-drop-partitions/build.sh" \
    | bash -s -- "$out/drop" "$CARGO_TARGET_DIR" 6 R
bash "$here/order.sh" "$1"
