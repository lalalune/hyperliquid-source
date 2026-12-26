#!/usr/bin/env bash
# Invoke from the repository root. Only the compiler and its build scripts run.
set -euo pipefail
p=research/work-items/RE-001-i3906-bug-alert-reader
base=research/work-items/RE-008-alt-state-type-decoders/harness/misc
mkdir -p work
out=$(mktemp -d work/alert115.XXXXXXXX)
echo "build directory $out"
cp -r "$base"/{Cargo.toml,l,base,b} "$out/"
cp "$p/Cargo.lock" "$out"
sed -i 's|../../../../../src/|../../src/|g; s|../../../../../research/|../../research/|g; s|node-runtime/vendor/serde_json-1.0.154|global-constants/vendor/serde_json-1.0.152|' "$out/Cargo.toml"
sed -i 's/=1.0.154/=1.0.152/g' "$out/l/Cargo.toml"
patch -s -d "$out" -p1 < "$p/reader.patch"
(
  cd "$out"
  export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4
  export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true --remap-path-prefix=$(realpath ../..)=/reconstruction"
  export CARGO_TARGET_DIR="$PWD/target"
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j2 --features alerts-json,io-drop-value
)
