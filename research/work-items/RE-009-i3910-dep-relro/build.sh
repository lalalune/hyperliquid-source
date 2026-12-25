#!/usr/bin/env bash
# Rust ET_REL only, with vendor paths supplied to rustc at compile time.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-"$here/../../.."}" && pwd)
mkdir "${1:?new scratch directory}"
cd "$1"
vendor="$root/src/node115-db/vendor"
work="$root/research/work-items"
rustc=$(rustup which --toolchain 1.95.0 rustc)
"$rustc" -Vv
args=(--target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
      --remap-path-prefix="$vendor=/home/ubuntu/hl/code_Mainnet/z_vendor")
lib=(--crate-type=rlib --cfg 'feature="std"' --cap-lints=warn)
"$rustc" "${args[@]}" "${lib[@]}" --edition=2015 --crate-name shlex "$vendor/shlex-1.3.0/src/lib.rs"
"$rustc" "${args[@]}" "${lib[@]}" --edition=2021 --crate-name base64 "$vendor/base64-0.20.0/src/lib.rs"
cat "$work/RE-009-node115-abci-round-outcome-map/probe/alloc.rs" "$here/probe.rs" >driver.rs
"$rustc" "${args[@]}" --edition=2021 -Clto=thin -Csave-temps -Clinker=/usr/bin/true \
  --extern shlex=libshlex.rlib --extern base64=libbase64.rlib driver.rs
anyhow="$root/src/node115-base/vendor/anyhow-1.0.86"
"$rustc" "${args[@]}" "${lib[@]}" --edition=2018 --cfg std_backtrace --crate-name anyhow "$anyhow/src/lib.rs"
cat "$work/RE-009-node115-abci-round-outcome-map/probe/alloc.rs" "$here/anyhow.rs" >errors.rs
"$rustc" "${args[@]}" --edition=2021 -Clto=thin -Csave-temps -Clinker=/usr/bin/true \
  --extern shlex=libshlex.rlib --extern anyhow=libanyhow.rlib errors.rs
