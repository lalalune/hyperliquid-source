#!/usr/bin/env bash
# Linux x86-64 ET_REL files only. Never run a probe or the target.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-"$here/../../.."}" && pwd)
mkdir "${1:?pass a new scratch directory and optionally the repository root}"
cd "$1"
work="$root/research/work-items"
export RUSTC="$(rustup which --toolchain 1.95.0 rustc)" CARGO_HOME="$PWD/cache"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
target=x86_64-unknown-linux-gnu
"$RUSTC" -Vv
rustup run 1.95.0 cargo build --offline --locked --target "$target" --release --lib \
    --target-dir "$PWD/deps" --manifest-path "$root/src/node115-base/Cargo.toml"
flags=("$RUSTC" --target "$target" --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16)
save=(-Clto=thin -Clinker=/usr/bin/true -Csave-temps)
shim="$work/RE-009-node115-abci-round-outcome-map/probe/alloc.rs"
cat "$shim" "$here/buffer.rs" >isolated.rs
"${flags[@]}" "${save[@]}" --crate-name buffer isolated.rs
dep="$PWD/deps/$target/release/deps"
base=("$dep"/libnode115_base-*.rlib)
anyhow=("$dep"/libanyhow-*.rlib)
[[ ${#base[@]} -eq 1 && ${#anyhow[@]} -eq 1 ]]
flags+=(-L dependency="$dep" --extern node115_base="${base[0]}" --extern anyhow="${anyhow[0]}")
"${flags[@]}" --crate-name hl_resid_btmap --crate-type rlib \
    "$work/RE-009-i3910-storage-residual-rebuilds/harness/btmap/src/lib.rs" -o libhl_resid_btmap.rlib
flags+=(--extern hl_resid_btmap=libhl_resid_btmap.rlib -L dependency=.)
"${flags[@]}" --crate-name owners --crate-type rlib "$here/owners.rs" -o libowners.rlib
flags+=(--extern owners=libowners.rlib)
"${flags[@]}" --crate-name records --crate-type rlib "$here/records.rs" -o librecords.rlib
cat "$shim" "$here/roots.rs" >driver.rs
"${flags[@]}" "${save[@]}" --crate-name sample --extern records=librecords.rlib driver.rs
