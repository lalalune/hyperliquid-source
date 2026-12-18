#!/usr/bin/env bash
: "Rebuild identity batch 9 twice from clean target dirs, compare with verify.py --rebuild, and hash the objects."
: "Usage from the repository root: bash research/work-items/RE-007-node115-dex-registry-batch9-rebuild/rebuild.sh [WORKDIR]"
set -euo pipefail
p=research/work-items/RE-007-node115-dex-registry-identity-batch-9
work=$(realpath -m "${1:-work/dex9-rebuild}")
export CARGO_INCREMENTAL=0
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"
rustc +1.95.0 -vV
for t in a b; do
  export CARGO_TARGET_DIR=$work/$t
  rm -rf "$CARGO_TARGET_DIR"
  (cd $p/harness && cargo +1.95.0 build --release --offline --locked 2>&1 | tail -1)
  python3 -B $p/verify.py --rebuild "$CARGO_TARGET_DIR/release/deps"
  (cd "$CARGO_TARGET_DIR/release/deps" && sha256sum alt_state_decode-*.rcgu.o | grep -v no-opt | sort -k2) > "$work/$t.sha256"
done
cmp "$work/a.sha256" "$work/b.sha256" && echo "objects identical across the two clean builds"
cat "$work/a.sha256"
