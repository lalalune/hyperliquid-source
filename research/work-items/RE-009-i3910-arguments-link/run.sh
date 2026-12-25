#!/usr/bin/env bash
# Compile source-only Rust fixtures. Only the repository tests execute.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-$here/../../..}" && pwd)
mkdir -p "${1:?new output directory}"
out=$(cd "$1" && pwd)
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 RUST_TEST_THREADS=1
export CARGO_NET_OFFLINE=true CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
export CARGO_ENCODED_RUSTFLAGS="--cap-lints=allow"
unset RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
rustc -vV
cargo -V
python3 -B "$here/stage.py" "$root" "$out"
cd "$out"
prefix=research/work-items/RE-009-i3910
cmp -n "$(wc -c <historical/$prefix-arguments-force/active.rs)" historical/$prefix-arguments-force/active.rs "$here/driver.rs"
export CARGO_TARGET_DIR="$out/tests"
trial() {
    local tree=$1
    shift
    cargo test --locked --offline --quiet -j1 --manifest-path "$out/$tree/src/node115-db/Cargo.toml" "$@"
}
echo '=== Historical graph with only the new tests ==='
if trial historical --features shared-arguments --test shared_registration >old.log 2>&1;then
    echo 'Unexpected historical success'; exit 1
fi
cat old.log
grep -q '0 passed; 4 failed' old.log
for tree in behavior layout; do
    echo "=== $tree ==="
    trial "$tree" --features shared-arguments --test shared_registration --test owned_directory
    trial "$tree" --test owned_directory
done
cargo test --locked --offline --quiet -j1 --manifest-path "$out/layout/src/node115-base/Cargo.toml" --test build_mode
trial layout --features shared-arguments --test shell_runner discard_wrapping_follows_the_three_branches
trial layout --features shared-arguments --test shell_runner_capture redirection_and_parenthesis_checks_precede_the_tag

flags="-Cembed-bitcode=yes"$'\x1f'"-Coverflow-checks=yes"$'\x1f'"--cap-lints=allow"
export CARGO_ENCODED_RUSTFLAGS="$flags" CARGO_TARGET_DIR="$out/allocator"
# Only build the allocator from the prior locked manifest.
cargo build --locked --offline --quiet -j1 --release -p tikv-jemallocator \
    --manifest-path "$out/historical/$prefix-storage-owned-dir-arc-drop/harness/Cargo.toml"
jem=("$out"/allocator/release/deps/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
for tree in historical behavior layout; do
    echo "=== $tree locked component link ==="
    export CARGO_TARGET_DIR="$out/build-$tree"
    export CARGO_ENCODED_RUSTFLAGS="$flags"$'\x1f'"--remap-path-prefix=$out/$tree/src/node115-base=base"$'\x1f'"--remap-path-prefix=src/owned_db_home/directory.rs=db/src/owned_db_home.rs"
    cargo build --locked --offline --quiet --release -j1 --lib --features shared-arguments \
        --config profile.release.package.node115-base.codegen-units=2 \
        --manifest-path "$out/$tree/src/node115-db/Cargo.toml"
    deps="$CARGO_TARGET_DIR/release/deps"
    options=(--edition 2024 --cfg integrated --cfg jem --cfg publish --cfg construct
             --crate-type=cdylib --crate-name entry -Copt-level=3 -Coverflow-checks=yes
             -Cllvm-args=-threads=1 -Clto=thin -Ccodegen-units=1 -Csymbol-mangling-version=v0
             -L "dependency=$deps" -Clink-arg=-Wl,--emit-relocs --extern "tikv_jemallocator=${jem[0]}"
             -L "dependency=$out/allocator/release/deps" -Cllvm-args=-import-instr-limit=190)
    for package in node115_base node115_db node115_checkpoint_discovery; do
        archive=("$deps"/lib"$package"-*.rlib)
        test "${#archive[@]}" = 1
        options+=(--extern "$package=${archive[0]}")
    done
    profile=(-Cllvm-args=-funcspec-min-codesize-savings=0 -Cllvm-args=-funcspec-min-latency-savings=0
             -Cllvm-args=-funcspec-min-function-size=250)
    rustc "${options[@]}" "${profile[@]}" "$here/driver.rs" -o "$tree.so"
    sha256sum "$tree.so"
    if [[ "$tree" == layout ]]; then
        rustc "${options[@]}" "$here/driver.rs" -o standard.so
        sha256sum standard.so
    fi
done
