#!/usr/bin/env bash
# Offline Linux fixture, no process or node execution in the measured path.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=${REPO_ROOT:-$(cd "$here/../../../.." && pwd)}
out=$(realpath "${1:?choose a new output directory under work/}")
mkdir -p "$out/input/base/src"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$out/target"}
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
rustc +1.95.0 -vV
cargo +1.95.0 rustc --config "profile.release.package.node115-base.codegen-units=16" \
    --bin error-probe --manifest-path "$repo/research/work-items/RE-001-node115-foundation-time-errors/Cargo.toml" \
    --release --offline --locked -- --emit=obj,link -C save-temps
cargo +1.95.0 build --target-dir "$out/vendor" --release --offline --locked -p shlex@1.3.0 \
    --manifest-path "$repo/research/work-items/RE-009-node115-file-utils/Cargo.toml"
d="$CARGO_TARGET_DIR/release/deps"
vendor="$out/vendor/release/deps"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C embed-bitcode=yes -L "dependency=$d")
for dep in anyhow tikv_jemallocator node115_base; do
    libs=("$d"/lib"$dep"-*.rlib)
    test "${#libs[@]}" -eq 1 && test -f "${libs[0]}" || exit 1
    flags+=(--extern "$dep=${libs[0]}")
done
libs=("$vendor"/libshlex-*.rlib)
test "${#libs[@]}" -eq 1 && test -f "${libs[0]}" || exit 1
flags+=(--extern "shlex=${libs[0]}")
cp "$here"/*.rs "$here"/../{lib,roots,tests}.rs "$out/input/"
cp "$repo"/src/node115-base/src/{listing,numeric_paths,build_mode,file_age}.rs "$out/input/base/src/"
cd "$out/input"
rustc +1.95.0 "${flags[@]}" --crate-type=rlib -C codegen-units=16 -C relocation-model=pic roots.rs
flags+=(-L "dependency=$vendor" --extern "roots=$PWD/libroots.rlib" -C codegen-units=256
        -L "dependency=$PWD" -L "dependency=$out" -C llvm-args=-threads=1 --out-dir "$out")
rustc +1.95.0 --crate-name base --crate-type=rlib "${flags[@]}" \
    -C linker-plugin-lto -C relocation-model=pic lib.rs
rustc +1.95.0 --crate-name faprobe "${flags[@]}" --extern "base=$out/libbase.rlib" \
    -C lto=thin -C save-temps -C linker=true main.rs
# Build tests with a regular rlib so the test runner needs no external LTO plugin.
rustc +1.95.0 --crate-name base "${flags[@]}" --crate-type=rlib -C extra-filename=_test lib.rs
rustc +1.95.0 --crate-name listing_tests "${flags[@]}" --extern "base=$out/libbase_test.rlib" --test tests.rs
mkdir "$out/synthetic"
LIST_TEST_DIR="$out/synthetic" "$out/listing_tests" --test-threads=1
# Compile the existing borrowed predicate with the original one-partition setting.
mkdir "$out/predicate"
rustc +1.95.0 --crate-name faprobe --edition=2024 -C opt-level=3 -C overflow-checks=yes \
    -C relocation-model=pie -C codegen-units=1 -C lto=thin -C save-temps -C llvm-args=-threads=1 \
    --out-dir "$out/predicate" -L "dependency=$d" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    predicate.rs
