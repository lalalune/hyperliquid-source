#!/usr/bin/env bash
# Build the s3 mv harness: dependency rlibs with cargo, then four crates with rustc 1.95.0.
# Usage: build.sh OUT_DIR   (writes only below OUT_DIR)
set -eu
out=$(mkdir -p "$1" && cd "$1" && pwd)
h=$(cd "$(dirname "$0")/harness" && pwd)
RUSTFLAGS="--cap-lints allow" CARGO_TARGET_DIR="$out/deps-target" cargo +1.95.0 build --release --offline --locked -q --manifest-path "$h/deps/Cargo.toml"
d="$out/deps-target/release/deps"
shlex=$(grep -l "node115-db/vendor/shlex" "$d"/shlex-*.d | head -1)
shlex="$d/lib$(basename "${shlex%.d}").rlib"
flags=(--edition=2021 -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes -Adead_code --cap-lints allow
       --out-dir "$out" -L "dependency=$d" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)")
rustc +1.95.0 --crate-name node115_base --crate-type rlib "${flags[@]}" -Cembed-bitcode=yes \
    --extern "chrono=$(echo "$d"/libchrono-*.rlib)" --extern "shlex=$shlex" "$h/base.rs"
flags+=(-L "dependency=$out" --extern "node115_base=$out/libnode115_base.rlib")
rustc +1.95.0 --crate-name bound --crate-type rlib "${flags[@]}" -Cembed-bitcode=yes "$h/bound.rs"
flags+=(--extern "bound=$out/libbound.rlib")
rustc +1.95.0 --crate-name backend --crate-type rlib "${flags[@]}" -Cembed-bitcode=yes "$h/backend.rs"
rustc +1.95.0 --crate-name driver --crate-type bin "${flags[@]}" -Clto=thin -Clink-arg=-Wl,--emit-relocs \
    --extern "backend=$out/libbackend.rlib" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$h/driver.rs"
