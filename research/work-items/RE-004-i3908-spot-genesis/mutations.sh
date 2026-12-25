#!/bin/bash
# Mutation controls for RE-004-i3908-spot-genesis; run from the repository root
D=src/hl-node/src/spot_deploy.rs
C=src/clearinghouse/src/spot_clearinghouse.rs
T=genesis_runs_as_0x2948700
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target}
cp $D work/i3908_genesis_d.orig
cp $C work/i3908_genesis_c.orig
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
  cp work/i3908_genesis_d.orig $D
  cp work/i3908_genesis_c.orig $C
}
run "the staged total is not compared" $C 'max_supply_wei == 0 || total != max_supply_wei' 'max_supply_wei == 0'
run "the minimum overflows to an error" $C '.saturating_mul(MIN_GENESIS_MAX_SUPPLY_LOTS)' '.wrapping_mul(MIN_GENESIS_MAX_SUPPLY_LOTS)'
run "blacklisted users are paid" $C 'paid.retain(|user, _| !genesis.blacklist_users.contains(user));' ''
run "stakers are weighted by balance" $C 'if native == Some(existing) { delegated(user) } else { balance }' '{ let _ = delegated(user); balance }'
run "shares have no minimum" $C 'distribute_to_weighted_holders(token, existing, wei, lot,' 'distribute_to_weighted_holders(token, existing, wei, 0 * lot,'
run "dust counts" $C 'eligible.push((user, wei - dust_wei));' 'eligible.push((user, wei));'
run "chain 0 needs Hyperliquidity too" $D '*no_hyperliquidity, chain != 0)' '*no_hyperliquidity, true)'
run "the price may be 0" $D 'Some(product) => (product / supply).max(1),' 'Some(product) => product / supply,'
run "another starting notional" $D 'u64 = 1_000_000_000_000;' 'u64 = 1_000_000_000_001;'
run "every pair gets the price" $D 'if pair.quote == 0 {' 'if true {'
run "no entry notional" $D 'wei, true, entry)' 'wei, false, entry)'
run "the supply is not stored" $D 'spot.token_to_max_supply.insert(token, supply);' ''
run "credits are not noted" $D 'credited.entry(user).or_default().insert(token);' 'let _ = credited.entry(user);'
run "a too large supply is no digit" $D 'IntErrorKind::PosOverflow => 2,' 'IntErrorKind::PosOverflow => 1,'
cp work/i3908_lock.orig src/hl-node/Cargo.lock
