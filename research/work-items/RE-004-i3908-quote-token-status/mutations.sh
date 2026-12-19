#!/bin/bash
# hl-node mutation controls for RE-004-i3908-quote-token-status; run from the repository root
F=src/hl-node/src/quote_tokens.rs
cp $F work/i3908_qt.orig
run() {
  name="$1"; from="$2"; to="$3"
  python3 - "$F" "$from" "$to" <<'PY'
import sys
p,a,b=sys.argv[1:]
s=open(p).read()
assert s.count(a)==1,(a,s.count(a))
open(p,'w').write(s.replace(a,b))
PY
  if CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib quote_tokens >/dev/null 2>&1; then r="NOT DETECTED"; else r="detected (test fails)"; fi
  echo "mutation: $name: $r"
  cp work/i3908_qt.orig $F
}
run "wei decimals 6 accepted instead of 8" 'if row.wei_decimals != 8 {' 'if row.wei_decimals != 6 {'
run "any listed pair is enough" 'if *quote == 0 {' 'if *quote == 0 || true {'
run "override ignored" 'if !allow_disabled && self.status' 'if self.status'
run "first value overwritten" 'self.first_enabled.entry(token).or_insert(sample);' 'self.first_enabled.insert(token, sample);'
run "fee share not checked" 'if row.deployer_trading_fee_share != 0 {' 'if false {'
run "disable refuses only an absent token" '.is_none_or(|&status| status == 1)' '.is_none_or(|&status| status == 2)'
run "disable names the pairs not quoted in the token" 'filter(|&(_, &quote)| quote == token)' 'filter(|&(_, &quote)| quote != token)'
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib quote_tokens 2>&1 | rg 'test result'
