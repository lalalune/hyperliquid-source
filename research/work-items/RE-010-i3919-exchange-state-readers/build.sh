#!/usr/bin/env bash
# build.sh PREFIX : four configurations of the authored state reader harness, saved as PREFIX-<name>.
# The link step is a no-op (-C linker=true); the post-ThinLTO objects are what is compared. Nothing is executed.
set -euo pipefail
[ $# = 1 ] || { echo "usage: $0 PREFIX" >&2; exit 2; }
mkdir -p "$(dirname "$1")"
out=$(realpath "$(dirname "$1")")/$(basename "$1")
cd "$(dirname "$0")/harness"
export CARGO_INCREMENTAL=0
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -Cllvm-args=-threads=2"
base=rmp,json,book,exchange,fam_a_decode/sizes
one() { # name features codegen-units
  [ ! -e "$out-$1" ] || { echo "$out-$1 exists" >&2; exit 2; }
  CARGO_TARGET_DIR="$out-$1" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$3 cargo +1.95.0 build \
    --target x86_64-unknown-linux-gnu --release --offline --locked -j "${JOBS:-5}" \
    -p fam_a_decode_bin --no-default-features --features "$2"
  find "$out-$1" \( -name '*.bc' -o -name '*no-opt*' \) -delete
}
one lo10 "$base,walk-lo" 10
one hi16 "$base,second,walk-hi" 16
one rh3p "${base/json,/},walk-hi,plain" 3
one rj6p "$base,walk-lo,plain" 6
