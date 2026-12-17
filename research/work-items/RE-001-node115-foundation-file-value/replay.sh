#!/usr/bin/env bash
# Compile the production selector and both Display callbacks. No probe execution.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
cd "$packet/../../.."
export CARGO_TARGET_DIR="$PWD/work/pack-replay"
cargo +1.95.0 build --release --offline --locked --manifest-path \
    "$packet/../RE-001-node115-foundation-calendar-parse/Cargo.toml"
deps="$CARGO_TARGET_DIR/release/deps"
anyhow=("$deps"/libanyhow-*.rlib)
jem=("$deps"/libtikv_jemallocator-*.rlib)
[[ ${#anyhow[@]} == 1 && ${#jem[@]} == 1 ]]
out=$(mktemp -d "$CARGO_TARGET_DIR/tracker.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
cp "$packet"/{probe,report}.rs src/node115-base/src/{limited_display,file_value}.rs "$out/"
cd "$out"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csave-temps -Cembed-bitcode=yes)
rustc +1.95.0 "${flags[@]}" --crate-type=rlib report.rs
rustc +1.95.0 "${flags[@]}" -Clto=thin --crate-type=cdylib -Ldependency="$deps" \
    --extern report=libreport.rlib --extern "anyhow=${anyhow[0]}" \
    --extern "tikv_jemallocator=${jem[0]}" probe.rs
python3 -B "$packet/verify.py" probe.probe.*rcgu.o "$@"
