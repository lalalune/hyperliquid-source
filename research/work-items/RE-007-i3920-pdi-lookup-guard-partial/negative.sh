#!/usr/bin/env bash
# Negative controls for 0x2a890d0 (538 B): each variant prints size, raw-equal bytes and bytes differing outside relocations.
# usage: bash negative.sh SCRATCH_DIR   (needs rustc 1.95.0; the harness is copied, the packet is not changed)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
S=$1
L=$S/h/dex/src/lib.rs
probe() {
  rm -rf "$S/t"
  CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$S/t" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 $1" cargo +1.95.0 build --release --offline --locked -q --manifest-path "$S/h/Cargo.toml" 2>/dev/null
  python3 -B "$HERE/build.py" --probe "$S/t/release/deps"
}
fresh() {
  rm -rf "$S/h" && cp -r "$HERE/harness" "$S/h"
  sed -i "s|../../../../src|$ROOT/src|" "$S/h/Cargo.toml"
}
F="-C llvm-args=-import-instr-limit=50"
fresh; echo "harness as committed: $(probe "$F")"
fresh; sed -i "/^        let big = big;$/d" "$L"; echo "without the let big = big rebinding: $(probe "$F")"
fresh; sed -i "s/if !o.map_or(true, |v| v == big.x) || big.flag /if big.flag || o.is_some_and(|v| v != big.x) /" "$L"; echo "flag tested first in the source: $(probe "$F")"
fresh; sed -i "s/let Some(big) = lookup2(&st.sub, &Q /let q = Q /; s/y: None })? else/y: None }; let Some(big) = lookup2(\&st.sub, \&q)? else/" "$L"; echo "query bound to a local: $(probe "$F")"
fresh; sed -i "s/^pub struct Q<.a> { pub id: u64, pub e: E, pub o: Option<u64>,/pub struct Q<'a> { pub o: Option<u64>, pub e: E, pub id: u64,/" "$L"; echo "query declared o, e, id first: $(probe "$F")"
fresh; sed -i "/^.\[inline(never)\]$/{N;/collect_map/d}" "$L"; sed -i "/collect_map/d" "$S/h/b/src/main.rs"; echo "without the second BTreeMap consumer: $(probe "$F")"
fresh; sed -i "/^.\[inline(never)\]$/{N;/hand_over/d}" "$L"; sed -i "/hand_over/d" "$S/h/b/src/main.rs"; echo "g with a single caller: $(probe "$F")"
fresh; echo "without -import-instr-limit=50: $(probe "")"
