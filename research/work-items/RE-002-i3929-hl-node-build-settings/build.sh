#!/bin/bash
# Build the unstripped hl-node that measure.py compares. Run from the repository root.
#   build.sh OUTPUT            [profile.release] as committed (no codegen-units line)
#   CGU=16 build.sh OUTPUT     with codegen-units = 16; the manifest is restored afterwards
#   REMAP=FILE build.sh OUTPUT with the rustc flags in FILE, one per line (remap.py prints them)
# TARGET is the build directory (JOBS parallel jobs, 8 by default). It is kept, so that a second build is short.
set -eu
OUT=$1; TARGET=${TARGET:-$PWD/work/build-settings}; M=src/hl-node/Cargo.toml
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=none CARGO_TARGET_DIR=$TARGET
if [ -n "${REMAP:-}" ]; then
  CARGO_ENCODED_RUSTFLAGS=$(python3 -c 'import sys; print("\x1f".join(open(sys.argv[1]).read().splitlines()), end="")' "$REMAP")
  export CARGO_ENCODED_RUSTFLAGS
fi
if [ -n "${CGU:-}" ]; then
  KEEP=$(mktemp); cp "$M" "$KEEP"; trap 'cp "$KEEP" "$M"; rm -f "$KEEP"' EXIT
  sed -i "s/^\[profile.release\]$/&\ncodegen-units = $CGU/" "$M"
fi
nice cargo +1.95.0 build -j"${JOBS:-8}" --manifest-path "$M" --offline --locked --release --bin hl-node
cp "$TARGET/release/hl-node" "$OUT"; sha256sum "$OUT"
