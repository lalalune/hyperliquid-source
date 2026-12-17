#!/usr/bin/env bash
# RE-004 0x37bf640: rebuild two documented source variants of the packet harness and compare each.
# Usage (repo root): research/work-items/RE-004-node115-token-amount-fold/variants.sh
# Variant A: Row.extra is a plain u64 (Row becomes Freeze).
# Variant B: decimals divisor read after the amount conversion (inline POW10[..] in the division).
set -euo pipefail
P=research/work-items/RE-004-node115-token-amount-fold
W=$(mktemp -d)
trap "rm -rf $W" EXIT
for v in A B; do
  rm -rf "$W/h"; cp -r "$P/harness" "$W/h"
  f="$W/h/l1/src/tm.rs"
  if [ "$v" = A ]; then
    sed -i "s/pub extra: std::cell::Cell<u64>,/pub extra: u64,/" "$f"
  else
    sed -i "s|{ let d = POW10\[t.unwrap().wei_decimals as usize\]; r.amt as f64 / d }|{ r.amt as f64 / POW10[t.unwrap().wei_decimals as usize] }|" "$f"
  fi
  if cmp -s "$f" "$P/harness/l1/src/tm.rs"; then echo "variant $v: substitution did not apply"; exit 1; fi
  echo "== variant $v"
  CARGO_TARGET_DIR="$W/t" RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked --manifest-path "$W/h/Cargo.toml" 2>&1 | tail -1
  python3 "$P/compare.py" "$W/t/x86_64-unknown-linux-gnu/release/deps" | grep -E "^(== target|relocation_qualified|instructions)"
done
