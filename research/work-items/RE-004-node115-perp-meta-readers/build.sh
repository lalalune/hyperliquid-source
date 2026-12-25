#!/usr/bin/env bash
# build.sh NAME : copy the reader harness of RE-010-i3919-exchange-state-readers to work/perp-meta-readers/NAME/harness,
# apply harness.patch and build it once (16 codegen units). The link step is a no-op (-C linker=true); the post-ThinLTO
# objects are what is compared. Nothing is executed. Prints the object directory.
set -euo pipefail
[ $# = 1 ] || { echo "usage: $0 NAME" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
# The harness names vendored crates as ../../../../src/..., so the copy has to sit four levels below the root.
out="$root/work/perp-meta-readers/$1"
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 2; }
mkdir -p "$out"
cp -R "$here/../RE-010-i3919-exchange-state-readers/harness" "$out/harness"
cd "$out/harness"
patch -s -p1 < "$here/harness.patch"
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/t" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true"
cargo +1.95.0 build --quiet --target x86_64-unknown-linux-gnu --release --offline --locked -j "${JOBS:-5}" \
  -p fam_a_decode_bin --no-default-features \
  --features rmp,json,second,book,exchange,fam_a_decode/sizes,walk-hi,walk-pm 2>&1 | grep -v '^warning' >&2 || true
find "$out/t" \( -name '*.bc' -o -name '*no-opt*' \) -delete
echo "$out/t/x86_64-unknown-linux-gnu/release/deps"
