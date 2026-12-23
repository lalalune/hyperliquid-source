#!/usr/bin/env bash
# From the repository root. Compile the existing MIT probes for static inspection.
set -euo pipefail
w="$PWD/work/i3911-pair-b"
src="$PWD/research/work-items/RE-012-i3911"
mkdir -p "$w"
export TMPDIR="$w" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR="$w/deps" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64
wave="$src-net-utils-maybe-block-in-place-wave"
cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "${wave}2/Cargo.toml"
deps="$CARGO_TARGET_DIR/release/deps"
tokio=("$deps"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
for pass in a b; do
  for shape in 1447 1368 1364 1232 typed lock; do
    case "$shape" in
      lock) source_dir="$src-rwlock-maybe-block-in-place"; cfg=() ;;
      typed) source_dir="${wave}2"; cfg=() ;;
      *) source_dir="${wave}3"; cfg=(--cfg "shape_$shape") ;;
    esac
    out="$w/$pass/$shape"
    mkdir -p "$out"
    flags=(--edition=2024 -Copt-level=3 -Ccodegen-units=4 -Coverflow-checks=yes
           -Csave-temps --out-dir "$out" -L "dependency=$deps")
    rustc +1.95.0 --crate-name blocking --crate-type rlib "${cfg[@]}" "${flags[@]}" \
      -Cembed-bitcode=yes -Crelocation-model=pie --extern "tokio=${tokio[0]}" "$source_dir/lib.rs"
    rustc +1.95.0 --crate-name driver "${flags[@]}" -Clto=thin \
      --extern "blocking=$out/libblocking.rlib" "$source_dir/driver.rs"
    echo "compiled pass=$pass shape=$shape"
  done
done
