#!/bin/bash
# build.sh OUT HARNESS UNITS: build harness/HARNESS (encode, decode, drops, json or report) offline for Linux with rustc 1.95.0 and leave its objects
# after thin LTO in OUT/objects. UNITS: codegen units of the harness crate. No other flag than v0 symbol names; nothing is linked or
# run (link.sh stands in for the linker). The libraries are the vendored copies of this repository, unedited.
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$here; while [ ! -f "$root/research/byte-windows.json" ]; do root=$(dirname "$root"); done
mkdir -p "$1"; out=$(cd "$1" && pwd); h=$2; u=$3; T=x86_64-unknown-linux-gnu
rm -rf "$out/src" "$out/objects"; cp -R "$here/harness/$h" "$out/src"
sed "s#@ROOT@#$root#" "$out/src/Cargo.toml.in" > "$out/src/Cargo.toml"; rm "$out/src/Cargo.toml.in"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$out/target} CARGO_INCREMENTAL=0 OBJECTS=$out/objects
export RUSTFLAGS="-C symbol-mangling-version=v0" CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$here/link.sh
case $h in encode) p=fees_encode ;; decode) p=fees_decode ;; drops) p=fees_drops ;; json) p=fees_json ;; report) p=transport_report ;; esac
cd "$out/src"
cargo +1.95.0 build --release --offline --locked --target $T --config "profile.release.package.$p.codegen-units=$u"
rm -rf "$out/src"
