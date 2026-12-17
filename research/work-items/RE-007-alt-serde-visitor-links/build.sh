#!/bin/sh
# Rebuild the twelve pinned census harnesses and the byte-census library into $1 (about 7 GB).
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
out=${1:?usage: build.sh <output-directory>}
mkdir -p "$out/byte-census"
out=$(cd "$out" && pwd)
for item in serde-wave4/harness serde-wave3/harness_main serde-wave3/harness_aliases serde-wave2/harness \
    serde-thinlto/harness serialize/harness serialize-wave2/harness serialize-wave3/harness \
    serialize-wave4/harness serialize-wave5/harness ws-thinlto-wave1/harness debug-wave2/harness; do
  census=${item%%/*} harness=${item##*/}
  CARGO_TARGET_DIR="$out/$census-$harness" RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked \
    --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$root/research/work-items/RE-001-node115-first-party-$census-census/$harness/Cargo.toml"
done
rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name=node115_first_party_byte_census -C opt-level=3 \
  -C overflow-checks=yes --emit=obj "$root/src/node115-first-party-byte-census/src/lib.rs" \
  -o "$out/byte-census/node115_first_party_byte_census.o"
