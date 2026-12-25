#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$out"
export CARGO_TARGET_DIR="$out/local" CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
export CARGO_ENCODED_RUSTFLAGS="-Cembed-bitcode=yes"$'\x1f'"-Coverflow-checks=yes"$'\x1f'"--cap-lints=allow"
for crate in node115-base node115-db; do
    cargo build --quiet --locked --offline --release -j1 --lib --manifest-path "$root/src/$crate/Cargo.toml"
done
for mode in local integrated; do
    if [[ "$mode" == local ]]; then
        variants=(standalone owner shared)
    else
        variants=(integrated)
        export CARGO_TARGET_DIR="$out/integrated"
        cargo build --quiet --locked --offline --release -j1 --lib --features shared-arguments \
            --manifest-path "$root/src/node115-db/Cargo.toml"
    fi
    deps="$CARGO_TARGET_DIR/release/deps"
    flags=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=1 -Clto=thin
           -Ccodegen-units=1 -Csymbol-mangling-version=v0 -L "dependency=$deps" -Clink-arg=-Wl,--emit-relocs)
    for crate in node115_base node115_db node115_checkpoint_discovery; do
        files=("$deps"/lib"$crate"-*.rlib)
        test "${#files[@]}" = 1
        flags+=(--extern "$crate=${files[0]}")
    done
    for cfg in "${variants[@]}"; do
        rustc "${flags[@]}" --cfg "$cfg" --crate-type=cdylib --crate-name entry "$here/active.rs" -o "$cfg.so"
        sha256sum "$cfg.so"
    done
done
