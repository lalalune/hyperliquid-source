#!/bin/bash
# hl-node mutation controls for RE-004-i3908-spot-pair-registration; run from the repository root
F=src/hl-node/src/spot_pairs.rs
T=pairs_register_as_0x2c53850
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target}
cp $F work/i3908_pairs.orig
run() {
  name="$1"; from="$2"; to="$3"
  python3 - "$F" "$from" "$to" <<'PY'
import sys
p,a,b=sys.argv[1:]
s=open(p).read()
assert s.count(a)==1,(a,s.count(a))
open(p,'w').write(s.replace(a,b))
PY
  out=$(cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib $T 2>&1)
  if grep -q "test result: FAILED" <<<"$out"; then r="detected (test fails)"
  elif grep -q "test result: ok. 1 passed" <<<"$out"; then r="NOT DETECTED"; else r="DID NOT BUILD"; fi
  echo "mutation: $name: $r"
  cp work/i3908_pairs.orig $F
}
run "a paid pair needs the deployer" 'let charge = if row.listed.is_empty() {' 'let charge = if true {'
run "a validator lists as its own address" '(!by.validator && !nobody)' '(!nobody)'
run "the zero address pays" '} else if nobody {' '} else if false {'
run "a disabled quote token is enough" 'is_none_or(|&status| status == 1)' 'is_none()'
run "the first pair can be any" 'if base != 1 || spec.name != "PURR" {' 'if false {'
run "the other orientation is a new pair" ' || (p.quote, p.base) == (base, quote)' ''
run "one pair fewer" 'pub const MAX_PAIRS: usize = 99_998;' 'pub const MAX_PAIRS: usize = 99_997;'
run "digits from the base's wei decimals" '.checked_sub(base_row.sz_decimals)' '.checked_sub(base_row.wei_decimals)'
run "any price rounds" 'ScalerMode::Tolerant' 'ScalerMode::RoundHalfEven'
run "a refused price keeps the pair" 'self.pairs.pop();' ''
run "a refused price keeps the listing" 'self.tokens[base].listed.pop();' ''
run "a failed payment takes the book back" 'Err(tag) => return Ok(Err(PairRefusal::Tag(tag))),
                    Ok(event)' 'Err(tag) => { self.books.pop(); return Ok(Err(PairRefusal::Tag(tag))) }
                    Ok(event)'
run "the auction stays open" 'auction.paid = Some(context.price);' ''
run "the balance is not checked first" 'if !spot.spot_hold_fits_total(&payer, auction.token, price) {' 'if false {'
run "the index is checked after USDC" 'if quote >= self.tokens.len() {
            return Ok(Err(PairRefusal::NoToken(quote)));' 'if quote >= self.tokens.len() {
            return Ok(Err(PairRefusal::NoToken(base)));'
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib spot_pairs 2>&1 | grep 'test result'
