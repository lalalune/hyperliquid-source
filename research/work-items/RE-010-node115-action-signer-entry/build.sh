#!/usr/bin/env bash
set -eu
d=research/work-items/RE-010-node115-action-signer-entry
base=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
work="$PWD/work/action-wire-115"
build="$work/entry-proof"
target=x86_64-unknown-linux-gnu
t="$work/domain-proof/target"
u="$work/curve-locked/target"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
rustc +1.95.0 --version
cargo +1.95.0 --version
cargo_args=(--offline --locked --target "$target" --release)
CARGO_TARGET_DIR="$t" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --manifest-path "$base/Cargo.toml" \
    "${cargo_args[@]}" -p ethers-core -p tikv-jemallocator -p anyhow -p serde -p rmp-serde
CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_TARGET_DIR="$u" \
    RUSTFLAGS='-C save-temps' cargo +1.95.0 build --manifest-path src/node115-consensus/Cargo.toml \
    "${cargo_args[@]}" -p secp256k1
args=()
for name in ethers_core tikv_jemallocator anyhow secp256k1 serde rmp_serde; do
    dir=$t
    if test "$name" = secp256k1; then dir=$u; fi
    lib=("$dir/$target/release/deps"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$name=${lib[0]}")
done
for dir in "$t" "$u"; do
    args+=(-L "dependency=$dir/$target/release/deps" -L "dependency=$dir/release/deps")
done
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target")
for i in 1 2; do
    mkdir -p "$build/$i"
    for pair in signing:RE-010-node115-action-public-recovery/signature.rs typed:RE-010-node115-action-signer-entry/typed.rs; do
        "${rust[@]}" -Ccodegen-units=8 -Cembed-bitcode=yes --crate-name "${pair%:*}" --crate-type rlib "${args[@]}" \
            --out-dir "$build/$i" "research/work-items/${pair#*:}"
    done
    "${rust[@]}" -Clto=thin -Csave-temps --crate-name signing "${args[@]}" \
        --extern "recovered=$build/$i/libsigning.rlib" --extern "typed=$build/$i/libtyped.rlib" \
        --out-dir "$build/$i" "$d/driver.rs"
done
