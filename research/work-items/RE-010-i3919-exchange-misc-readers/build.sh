#!/usr/bin/env bash
# build.sh OUT : stage the harness in OUT/harness and build it once; the post-ThinLTO objects are in OUT/deps.
# The link step is a no-op (-C linker=true). Nothing is executed.
set -euo pipefail
[ $# = 1 ] && [ ! -e "$1" ] || { echo "usage: $0 NEW_DIRECTORY" >&2; exit 2; }
mkdir -p "$1"; out=$(realpath "$1"); here=$(cd "$(dirname "$0")" && pwd)
python3 -B "$here/stage.py" "$out/harness"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=10
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -Cllvm-args=-threads=2"
CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --manifest-path "$out/harness/Cargo.toml" \
  --target x86_64-unknown-linux-gnu --release --offline --locked -j "${JOBS:-5}" -p fam_a_decode_bin \
  --no-default-features --features rmp,json,book,exchange,fam_a_decode/sizes,walk-lo
mkdir "$out/deps"; mv "$out"/target/x86_64-unknown-linux-gnu/release/deps/fam_a_decode_bin-*.rcgu.o "$out/deps/"
rm -rf "$out/target"
