#!/usr/bin/env bash
# Copies the harness out of the checkout and builds it once, keeping the objects ThinLTO writes.
# The remap makes panic Locations name the sysroot sources /rustc/<commit>/library/..., as node 115 does,
# also when the rust-src component is installed.
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?output directory}")
rm -rf "$out"; mkdir -p "$out"
rustc +1.95.0 -Vv
src="$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust"
mkdir "$out/objects"
for h in harness harness-b harness-c harness-d harness-e harness-f harness-h; do
  cp -r "$p/$h" "$out/$h"
  RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$src=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860" \
    CARGO_TARGET_DIR="$out/target-$h" cargo +1.95.0 build --release --locked --target x86_64-unknown-linux-gnu --manifest-path "$out/$h/Cargo.toml"
  mkdir "$out/objects/$h"
  cp "$out/target-$h"/x86_64-unknown-linux-gnu/release/deps/hl_fca_bin*.o "$out/objects/$h/"
  rm -rf "$out/target-$h"
done
