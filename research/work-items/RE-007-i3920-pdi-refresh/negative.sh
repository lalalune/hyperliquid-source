#!/usr/bin/env bash
# Negative controls for 0x2a88380 (705 B): each variant prints the size of pr_dex::refresh.
# usage: bash negative.sh SCRATCH_DIR   (needs rustc 1.95.0; the harness is copied, the packet is not changed)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
S=$1
size() {
  CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$S/t" RUSTFLAGS="$1" cargo +1.95.0 build --release --offline --locked -q --manifest-path "$S/h/Cargo.toml" 2>/dev/null
  nm -S -C "$S/t/release/pr_bin" | awk '$4=="pr_dex::refresh" {print strtonum("0x"$2)}'
}
fresh() {
  rm -rf "$S/h" && cp -r "$HERE/harness" "$S/h"
  sed -i "s|../../../../src|$ROOT/src|" "$S/h/Cargo.toml"
  rm -rf "$S/t/release/deps/"pr_dex* "$S/t/release/deps/"pr_bin* "$S/t/release/pr_bin"
}
F="-C llvm-args=-import-instr-limit=50"
fresh; echo "harness as committed: $(size "$F") B"
fresh; echo "without -import-instr-limit=50: $(size "") B"
fresh; sed -i "s|^fn set(|"#"[inline]\nfn set(|" "$S/h/dex/src/lib.rs"; echo "set helper marked inline: $(size "$F") B"
fresh; sed -i "s|    set(st, user.clone(), id, Kind::C);|    if let Err(e) = apply(st, user.clone(), id, Kind::C, None, Side::Z, Mode::S) { drop(e); }|" "$S/h/dex/src/lib.rs"; echo "first update without the helper: $(size "$F") B"
fresh; sed -i "s|contains_key(&{ id })|contains_key(\&id)|" "$S/h/dex/src/lib.rs"; echo "key borrowed from the id parameter: $(size "$F") B"
