#!/bin/bash
# hl-node mutation controls for RE-004-i3908-spot-token-actions-block; run from the repository root
S=src/hl-node/src
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target}
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
run() {
  name="$1"; file="$S/$2"; cp "$file" work/i3908_block.orig
  python3 - "$file" "$3" "$4" <<'PY' || exit 1
import sys
p,a,b=sys.argv[1:]
s=open(p).read()
assert s.count(a)==1,(a,s.count(a))
open(p,'w').write(s.replace(a,b))
PY
  out=$(cargo +1.95.0 test -j 4 --offline --manifest-path src/hl-node/Cargo.toml --lib -- token_actions spot_send 2>&1)
  if grep -q "test result: FAILED" <<<"$out"; then r="detected (test fails)"
  elif grep -q "test result: ok" <<<"$out"; then r="NOT DETECTED"; else r="DID NOT BUILD"; fi
  echo "mutation: $name: $r"
  cp work/i3908_block.orig "$file"
}
run "a frozen user can cancel" block_actions.rs 'pair.is_some_and(|pair| frozen(&pair.base) || frozen(&pair.quote))' 'pair.is_some_and(|_| false)'
run "only the base token of a pair counts" block_actions.rs 'frozen(&pair.base) || frozen(&pair.quote)' 'frozen(&pair.base)'
run "freezing leaves the orders" block_actions.rs 'Ok(spot_token_actions::cancel(&mut state.venue.ex, state.books, spot, cancels, state.time_ms)?)' '{ let _ = (spot, cancels); Ok(()) }'
run "trigger orders are ignored" spot_token_actions.rs '&& has_hidden_orders(&cancels.user)' '&& has_hidden_orders(&cancels.user) && false'
run "the live book keeps its price" spot_token_actions.rs 'books.get_mut(&(10_000 + pair as u32)).expect("read above").set_last_trade_px(Px(*px));' ''
run "a refused genesis keeps the live price" spot_token_actions.rs '*px = registered;' 'let _ = registered;'
run "the freeze set is not kept" spot_token_actions.rs 'market.frozen.extend(frozen.map(|users| (token, users)));' ''
run "vaults may be paid" spot_token_actions.rs 'is_vault(user) || block' 'block'
run "checkpoints lose the freeze sets" perp_deploy/checkpoint.rs 'put(&mut out, &market.frozen);' 'let _ = market;'
run "unknown tokens may have a freeze set" spot_deployment.rs 'token >= spot.tokens.len())' 'token > spot.tokens.len())'
run "the body ignores freeze sets" spot_send.rs 'users.contains(&user) || users.contains(&to)' 'false && users.contains(&to)'
run "the receiver may be frozen" spot_send.rs 'users.contains(&user) || users.contains(&to)' 'users.contains(&user)'
run "the dispatcher ignores freeze sets" spot_send.rs 'market.and_then(|m| m.frozen.get(&token)).cloned()' 'market.and_then(|m| m.frozen.get(&token)).cloned().filter(|_| false)'
run "the switch is ignored" spot_send.rs 'market.is_some_and(|m| m.switched_off)' 'false'
run "outcome links are ignored" spot_send.rs '|| m.outcome_links.contains_key(&token)' ''
run "excluded tokens are found by identifier" spot_send.rs ' && !is_outcome(market, index)' ''
