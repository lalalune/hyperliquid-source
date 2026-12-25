#!/bin/bash
# Rebuild the get_pinned and EIP-7702 error objects from the existing locked probe.
# Only Rust objects are consumed. The binding-only RocksDB probe is not linkable.
set -euo pipefail
d=research/work-items/RE-009-node115-db-table-delete
pin=research/work-items/RE-009-i3910-pinned-account-read
error=research/work-items/RE-009-i3910-account-link
out=${1:?fresh folder under work/}
mkdir "$out"
out=$(realpath "$out")
test "$(dirname "$(dirname "$out")")" = "$PWD"
echo "7010a31b79d2089fe6e4e90780ae66a4b87c02304eaf2c2e46960d53e015ecc2  $d/Cargo.lock" | sha256sum -c -
mkdir -p "$out"/{probe/src,contract}
cp -r "$d"/{Cargo.toml,Cargo.lock,rocks-sys} "$out/probe/"
cp "$pin/main.rs" "$out/probe/src/"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$out/target"
export LIBCLANG_PATH=${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}
export RUSTFLAGS="-Csave-temps -Cllvm-args=-threads=1"
cargo +1.95.0 rustc --offline --locked --release -j1 --manifest-path "$out/probe/Cargo.toml" \
    -- -Ccodegen-units=2 -Clinker=true
libs=$CARGO_TARGET_DIR/release/deps
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$libs")
for pkg in revm_bytecode serde rmp_serde tikv_jemallocator; do
    files=("$libs"/lib"$pkg"-*.rlib)
    test "${#files[@]}" -eq 1
    args+=(--extern "$pkg=${files[0]}")
done
rustc +1.95.0 "${args[@]}" -Ccodegen-units=8 -Clto=thin -Csave-temps -Cllvm-args=-threads=1 \
    -Clinker=true "$error/error.rs" -o "$out/contract/error"
