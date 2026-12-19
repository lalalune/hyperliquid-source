#!/bin/bash
# hl-node mutation controls for RE-004-i3908-quote-token-enable-arm; run from the repository root
F=src/hl-node/src/quote_tokens.rs
T=enable_arm_checks_as_0x2c52d30
cp $F work/i3908_arm.orig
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
  cp work/i3908_arm.orig $F
}
run "flag ignored" 'if !input.flag {' 'if false {'
run "the sender's set kept with the token" 'let removed = others.remove(&token);' 'let removed = others.contains(&token);'
run "additional always SpotQuoteToken" 'stake((!removed).then_some(StakeRequirement::SpotQuoteToken))' 'stake(Some(StakeRequirement::SpotQuoteToken))'
run "stake refusal ignored" 'if tag != TAG_OK {' 'if false {'
run "side B checked first" 'if side_a == 0 {' 'if side_b == 0 {'
run "band 0.25" 'pub const PRICE_BAND: f64 = 0.2;' 'pub const PRICE_BAND: f64 = 0.25;'
run "lower band 0.3" 'if !(deviation(spot)? >= -PRICE_BAND) {' 'if !(deviation(spot)? >= -0.3) {'
run "scale from the token's wei decimals" '.checked_sub(rows[token].sz_decimals)' '.checked_sub(rows[token].wei_decimals)'
run "second price test dropped" 'if !(deviation(spot)? >= -PRICE_BAND) {' 'if false {'
# Not listed: '>=' -> '>' at the upper bound. p / s - 1.0 is exact for p / s in [0.5, 2), so it is a
# multiple of 2^-53 there and never equals the double 0.2 or -0.2: the two forms cannot differ.
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib quote_tokens 2>&1 | rg 'test result'
