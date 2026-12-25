#!/bin/bash
# hl-node mutation controls for RE-004-i3908-quote-token-post-enable; run from the repository root
F=src/hl-node/src/quote_tokens.rs
T=post_enable_runs_as_0x2c5315d
cp $F work/i3908_post.orig
run() {
  name="$1"; from="$2"; to="$3"
  python3 - "$F" "$from" "$to" <<'PY'
import sys
p,a,b=sys.argv[1:]
s=open(p).read()
assert s.count(a)==1,(a,s.count(a))
open(p,'w').write(s.replace(a,b))
PY
  if CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib $T >/dev/null 2>&1; then r="NOT DETECTED"; else r="detected (test fails)"; fi
  echo "mutation: $name: $r"
  cp work/i3908_post.orig $F
}
run "listed pair ignored (always register)" 'if listed_pair(rows, spot_quotes, native, quote)?.is_some() {' 'if false {'
run "price 1.0 without a USDC pair" 'pub const NO_USDC_PAIR_PX: f64 = 2.0;' 'pub const NO_USDC_PAIR_PX: f64 = 1.0;'
run "scale from the quote token's sz decimals" '.checked_sub(base_row.sz_decimals)' '.checked_sub(quote_row.sz_decimals)'
run "floor 1.0" 'pub const RESERVE_VALUE_FLOOR: f64 = 10.0;' 'pub const RESERVE_VALUE_FLOOR: f64 = 1.0;'
run "f64::max for maxsd (NaN)" 'if RESERVE_VALUE_FLOOR > from.value_10 { RESERVE_VALUE_FLOOR } else { from.value_10 }' 'RESERVE_VALUE_FLOOR.max(from.value_10)'
run "quantity not rounded to 100" 'let quantity = widened / 100 * 100;' 'let quantity = from.quantity_38;'
run "x * 100 saturating instead of the u64::MAX / 10000 test" 'let widened = if x > u64::MAX / 10_000 { x } else { x * 100 };' 'let widened = x.saturating_mul(100);'
run "+0x40 copied from +0x10" 'value_40: from.value_40,' 'value_40: from.value_10,'
run "stored under the USDC pair" 'reserves.insert(pair as u64, value);' 'reserves.insert(usdc as u64, value);'
run "an existing value kept" 'reserves.insert(pair as u64, value);' 'reserves.entry(pair as u64).or_insert(value);'
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib quote_tokens 2>&1 | rg 'test result'
