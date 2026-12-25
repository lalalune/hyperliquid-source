#!/bin/bash
# hl-node mutation controls for RE-004-i3908-spot-token-switches; run from the repository root
F=src/hl-node/src/spot_deploy.rs
G=src/hl-node/src/spot_deployment.rs
T=token_switches_as_0x2948700
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target}
cp $F work/i3908_switch_f.orig
cp $G work/i3908_switch_g.orig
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
  cp work/i3908_switch_f.orig $F
  cp work/i3908_switch_g.orig $G
}
run "text limit one shorter" $F 'const MAX_TEXT: usize = 100;' 'const MAX_TEXT: usize = 99;'
run "full name one longer" $F 'const MAX_FULL_NAME: usize = 50;' 'const MAX_FULL_NAME: usize = 51;'
run "an empty name counts as unset" $F 'if full_name.is_some() {' 'if full_name.as_ref().is_some_and(|n| !n.is_empty()) {'
run "any quote status is enough" $F 'is_some_and(|&status| status != 1)' 'is_some()'
run "USDC is before its genesis" $F '(token == 0 || max_supplies.contains_key(&token))' 'max_supplies.contains_key(&token)'
run "frozen users survive enabling" $F '*frozen = Some(BTreeSet::new());' 'frozen.get_or_insert_with(BTreeSet::new);'
run "one more frozen user" $F 'const MAX_FROZEN: usize = 1_000;' 'const MAX_FROZEN: usize = 1_001;'
run "a user already frozen passes the cap" $F 'frozen.len() >= MAX_FROZEN {' 'frozen.len() >= MAX_FROZEN && !frozen.contains(user) {'
run "freezing cancels nothing" $F 'pairs: listed })));' 'pairs: vec![] })));'
run "revoking ignores frozen users" $F 'is_some_and(|frozen| !frozen.is_empty())' 'is_some_and(|_| false)'
run "revoking keeps the privilege" $F '*frozen = None;' ''
run "a missing book is ignored" $F 'spot >= pairs.books.len()) {' 'false && spot >= pairs.books.len()) {'
run "fee share: chain ignored" $G 'chain == ChainName::Mainnet && token <= 195' 'token <= 195'
run "disable: reserves stay" $G 'self.reserves.remove(&(index as u64));' ''
cp work/i3908_lock.orig src/hl-node/Cargo.lock
