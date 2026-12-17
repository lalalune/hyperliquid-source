#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-005-i3912-signature-rmp-callees
base=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
target=x86_64-unknown-linux-gnu
t="$PWD/work/action-wire-115/domain-proof/target"
out="$PWD/work/action-wire-115/signature-rmp"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
rustc +1.95.0 --version
cargo +1.95.0 --version
CARGO_TARGET_DIR="$t" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --manifest-path "$base/Cargo.toml" \
    --offline --locked --target "$target" --release -p ethers-core -p tikv-jemallocator -p anyhow -p serde -p rmp-serde
deps="$t/$target/release/deps"
args=(-L dependency="$deps" -L dependency="$t/release/deps")
for name in ethers_core serde rmp_serde tikv_jemallocator; do
    lib=("$deps"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$name=${lib[0]}")
done
for build in first second; do
    mkdir -p "$out/$build"
    for kind in collection sequence; do
        if [[ "$kind" == collection ]]; then
            mode=(--cfg collection)
        else
            mode=(-Ccodegen-units=8)
        fi
        rustc +1.95.0 --target "$target" --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
            -Clto=thin -Clink-arg=-Wl,--emit-relocs --crate-name "$kind" "${args[@]}" \
            "${mode[@]}" --out-dir "$out/$build" "$d/signatures.rs"
    done
done
