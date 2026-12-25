#!/usr/bin/env bash
# Reproduce ET_REL inputs in an isolated scratch directory. Run from Linux x86-64.
set -euo pipefail
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
src=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
work=$(cd "$1" && pwd)
mkdir -p "$work"/{system,jem}
cp "$src"/{probe.rs,Cargo.lock,Cargo.toml} "$work/jem/"
cp "$src/probe.rs" "$work/system/"
rustc +1.95.0 -vV
cd "$work/jem"
sha256sum Cargo.toml Cargo.lock probe.rs
export CARGO_TARGET_DIR="$work/jem/target"
set -x
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release --jobs=1
cd "$work/system"
rustc +1.95.0 --edition 2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Ccodegen-units=1 probe.rs
set +x
cd "$work"
for key in alloc core; do
    cp jem/target/release/deps/format35-*."$key"-*.rcgu.o "$key.o"
    cp system/probe."$key"-*.rcgu.o "system-$key.o"
done
for file in alloc.o core.o system-alloc.o system-core.o; do
    sha256sum "$file"
    readelf -Ws "$file" | grep -E 'FUNC .* (.*3fmt6format12format_inner|.*3fmtReNtB6_7Display3fmtB8_)$' | grep -v UND
done
