#!/bin/bash
# From repository root. Stage only under work, with vendor relative paths intact.
set -eu
packet=$(dirname "$0")
base=$1
test ! -e "$base"
mkdir -p "$base/stage"
cp -R research/work-items/RE-008-node115-consensus-identity-batch-31/harness "$base/stage/"
h=$base/stage/harness
if test "${2:-}" = joint; then
    python3 -B "$packet/compose.py" "$base"
else
    cp "$packet/payload.rs" "$h/src/main.rs"
fi
if test "${2:-}" != control; then
    cp -R src/node-runtime/vendor/rmp-serde-1.3.0 "$h/rmp-local"
    sed -i 's|../../../../src/node-runtime/vendor/rmp-serde-1.3.0|rmp-local|' "$h/Cargo.toml"
    sed -i '/fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(self, name:/i\    #[inline(never)]' "$h/rmp-local/src/encode.rs"
    diff -u src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs "$h/rmp-local/src/encode.rs" || test "$?" = 1
fi
sha256sum "$h/Cargo.toml" "$h/Cargo.lock" "$h/src/main.rs" "$h/src/lib.rs" "$h/base_l1map/src/lib.rs"
CARGO_HOME="$base/home" CARGO_TARGET_DIR="$base/out" RUSTFLAGS=-Csave-temps \
  cargo +1.95.0 build -j5 --offline --release --locked --target x86_64-unknown-linux-gnu \
  --manifest-path "$h/Cargo.toml"
