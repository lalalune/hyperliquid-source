#!/usr/bin/env bash
# RE-001 3906: build the 0x2a95040 probe into OUTDIR (rustc 1.95.0, tikv-jemallocator from the RE-008 sender packet).
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh OUTDIR}
mkdir -p "$out/first"
out=$(cd "$out" && pwd)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 RUSTFLAGS="-C link-arg=-Wl,--emit-relocs" \
    cargo +1.95.0 build --offline --locked --release -j"${CARGO_BUILD_JOBS:-4}" \
    --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml \
    --target-dir "$out/dependencies"
lib=$out/dependencies/release/deps
set -- "$lib"/libtikv_jemallocator-*.rlib
test "$#" = 1 && test -f "$1"
cp "$packet/main.rs" "$out/first/"
cd "$out/first"
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=off -Clto=thin -Ccodegen-units=4 -Csave-temps \
    -Ldependency="$lib" --extern tikv_jemallocator="$1" main.rs --out-dir=.
