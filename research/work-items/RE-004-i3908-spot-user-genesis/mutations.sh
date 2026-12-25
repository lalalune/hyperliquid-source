#!/bin/bash
# Mutation controls for RE-004-i3908-spot-user-genesis; run from the repository root
D=src/hl-node/src/spot_deploy.rs
C=src/clearinghouse/src/spot_clearinghouse.rs
T=user_genesis_runs_as_0x2948700
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target}
cp $D work/i3908_usergen_d.orig
cp $C work/i3908_usergen_c.orig
cp src/hl-node/Cargo.lock work/i3908_lock.orig
run() {
  name="$1"; file="$2"; from="$3"; to="$4"
  python3 - "$file" "$from" "$to" <<'PY'
import sys
p,a,b=sys.argv[1:]
s=open(p).read()
assert s.count(a)==1,(a,s.count(a))
open(p,'w').write(s.replace(a,b))
PY
  out=$(cargo +1.95.0 test -j 4 --offline --manifest-path src/hl-node/Cargo.toml --lib $T 2>&1)
  if grep -q "test result: FAILED" <<<"$out"; then r="detected (test fails)"
  elif grep -q "test result: ok. 1 passed" <<<"$out"; then r="NOT DETECTED"; else r="DID NOT BUILD"; fi
  echo "mutation: $name: $r"
  cp work/i3908_usergen_d.orig $D
  cp work/i3908_usergen_c.orig $C
}
run "staged users are not counted" $C 'staged.into_iter().flat_map(|g| g.user_balances.keys().copied()).collect();' 'BTreeSet::new();'
run "staged tokens are not counted" $C 'staged.into_iter().flat_map(|g| g.existing_token_balances.keys().copied()).collect();' 'BTreeSet::new();'
run "Hyperliquidity counts as a user" $C 'all.remove(&HYPERLIQUIDITY_ADDRESS);' ''
run "one more anchor token" $C 'MAX_GENESIS_TOKENS: usize = 2;' 'MAX_GENESIS_TOKENS: usize = 3;'
run "a blacklisted user keeps its balance" $C 'genesis.user_balances.remove(user);' ''
run "nobody leaves the blacklist" $C 'genesis.blacklist_users.remove(user);' ''
run "blacklists everywhere" $D 'blacklist_users.is_some() && chain == 3' 'blacklist_users.is_some() && chain == 4'
run "an empty blacklist is none" $D 'if let Some(blacklist) = blacklist {' 'if let Some(blacklist) = blacklist.filter(|b| !b.is_empty()) {'
run "more rows" $D 'const MAX_GENESIS_ROWS: usize = 10_000;' 'const MAX_GENESIS_ROWS: usize = 10_001;'
run "the zero address is limited" $D 'if by.sender != [0; 20] {' 'if true {'
run "vaults and sub-accounts are allowed" $D 'if users.iter().any(|(user, _)| owned(user)) {' 'if users.iter().any(|(user, _)| owned(user) && false) {'
run "a token without a supply is accepted" $D 'if !spot.token_to_max_supply.contains_key(&id) {' 'if false {'
run "the shares are not tried" $D 'if let Err(error) = spot.genesis_shares(token, id, wei, native, |user| delegated(delegations, user)) {' 'if let (Err(error), true) = (spot.genesis_shares(token, id, wei, native, |user| delegated(delegations, user)), false) {'
run "longer amounts" $D 'const MAX_TEXT: usize = 100;' 'const MAX_TEXT: usize = 101;'
cp work/i3908_lock.orig src/hl-node/Cargo.lock
