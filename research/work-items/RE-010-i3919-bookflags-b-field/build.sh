#!/bin/sh
# Build harness/ into OUT with one probe hint: #[inline(always)] on rmp 0.8.14 write_f64.
# The hint is applied to a scratch copy of the repository vendor; the repository copy is not changed.
set -eu
OUT=$(realpath -m "$1")
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
rm -rf "$OUT/rmp-0.8.14" && mkdir -p "$OUT"
cp -r "$ROOT/src/node115-db/vendor/rmp-0.8.14" "$OUT/rmp-0.8.14"
F="$OUT/rmp-0.8.14/src/encode/dec.rs"
test "$(grep -c '^pub fn write_f64<W: RmpWrite>' "$F")" = 1
sed -i 's/^pub fn write_f64<W: RmpWrite>/#[inline(always)]\npub fn write_f64<W: RmpWrite>/' "$F"
cd "$HERE/harness"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$OUT/target" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  cargo +1.95.0 build --release --offline --locked --config "patch.crates-io.rmp.path=\"$OUT/rmp-0.8.14\""
