#!/usr/bin/env bash
# Build the isolated call site with the calendar replay's locked dependencies.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
cd "$packet/../../.."
out="$PWD/work/foundation-tar-marker"
mkdir -p "$out"
export CARGO_TARGET_DIR="$out/deps"
cargo +1.95.0 build --release --offline --locked --manifest-path \
    "$packet/../RE-001-node115-foundation-calendar-parse/Cargo.toml"
deps="$CARGO_TARGET_DIR/release/deps"
build=$(mktemp -d "$out/build.XXXXXX")
cp "$packet"/{main,ensure}.rs src/node115-base/src/fu.rs "$build/"
cd "$build"
anyhow=("$deps"/libanyhow-*.rlib)
jem=("$deps"/libtikv_jemallocator-*.rlib)
[[ ${#anyhow[@]} == 1 && ${#jem[@]} == 1 ]]
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csave-temps
       -Cembed-bitcode=yes -Ldependency="$deps" --extern "anyhow=${anyhow[0]}")
rustc +1.95.0 "${flags[@]}" --crate-type rlib ensure.rs
rustc +1.95.0 "${flags[@]}" -Clto=thin --extern ensure=libensure.rlib \
    --extern "tikv_jemallocator=${jem[0]}" main.rs
python3 -B "$packet/verify.py" main.main*.rcgu.o "$@"
