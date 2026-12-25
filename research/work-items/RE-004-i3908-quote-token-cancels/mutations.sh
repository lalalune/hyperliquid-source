#!/bin/bash
# hl-node mutation controls for RE-004-i3908-quote-token-cancels; run from the repository root
S=src/hl-node/src
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target}
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
run() {
  name="$1"; file="$S/$2"; cp "$file" work/i3908_cancels.orig
  python3 - "$file" "$3" "$4" <<'PY' || exit 1
import sys
p,a,b=sys.argv[1:]
s=open(p).read()
assert s.count(a)==1,(a,s.count(a))
open(p,'w').write(s.replace(a,b))
PY
  out=$(cargo +1.95.0 test -j 4 --offline --manifest-path src/hl-node/Cargo.toml --lib -- quote_token_cancels token_actions 2>&1)
  if grep -q "test result: FAILED" <<<"$out"; then r="detected (test fails)"
  elif grep -q "test result: ok" <<<"$out"; then r="NOT DETECTED"; else r="DID NOT BUILD"; fi
  echo "mutation: $name: $r"
  cp work/i3908_cancels.orig "$file"
}
run "disabling leaves the orders" block_actions.rs 'Ok(spot_token_actions::cancel_all(ex, state.books, spot, &pairs, state.time_ms)?)' '{ let _ = (ex, spot, pairs); Ok(()) }'
run "only the first pair is swept" spot_token_actions.rs 'sweep(ex, books, accounts, pairs, (None, DISABLE_CANCEL_CODE), time_ms)?;' 'sweep(ex, books, accounts, &pairs[..1], (None, DISABLE_CANCEL_CODE), time_ms)?;'
run "a freeze cancels the orders of everyone" spot_token_actions.rs 'only.is_none_or(|user| order.user == user)' 'only.is_none_or(|_| true)'
run "children are cancelled twice" spot_token_actions.rs 'if books.get(&asset).is_some_and(|book| book.get_order(oid).is_some()) {' '{'
run "the last price goes with the orders" spot_token_actions.rs 'BookKind::Spot, live.last_trade_px(), []' 'BookKind::Spot, None, []'
run "pairs with the token as base are swept too" quote_tokens.rs 'filter(|&(_, &quote)| quote == token)' 'filter(|&(spot, &quote)| quote == token || spot + 1 == token)'
run "TWAPs are ignored" spot_token_actions.rs 'if has_twaps && matches' 'if false && has_twaps && matches'
