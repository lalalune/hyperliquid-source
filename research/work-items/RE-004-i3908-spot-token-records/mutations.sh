#!/bin/bash
# hl-node mutation controls for RE-004-i3908-spot-token-records; run from the repository root
S=src/hl-node/src
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target}
cp src/hl-node/Cargo.lock work/i3908_lock.orig
run() {
  name="$1"; file="$S/$2"; from="$3"; to="$4"
  cp "$file" work/i3908_records.orig
  python3 - "$file" "$from" "$to" <<'PY'
import sys
p,a,b=sys.argv[1:]
s=open(p).read()
assert s.count(a)==1,(a,s.count(a))
open(p,'w').write(s.replace(a,b))
PY
  out=$(cargo +1.95.0 test -j 4 --offline --manifest-path src/hl-node/Cargo.toml --lib -- records_as_0x2948700 token_records 2>&1)
  if grep -q "test result: FAILED" <<<"$out"; then r="detected (test fails)"
  elif grep -q "test result: ok. 6 passed" <<<"$out"; then r="NOT DETECTED"; else r="DID NOT BUILD"; fi
  echo "mutation: $name: $r"
  cp work/i3908_records.orig "$file"
}
run "chain 3 asks without the switch" spot_deploy.rs 'if chain == 3 && !records.evm_requests_open {' 'if false {'
run "only other tokens' contracts count" spot_deploy.rs 'records.evm_contracts.values().any(|used| used == address)' 'records.evm_contracts.iter().any(|(at, used)| *at != token && used == address)'
run "decimals from -3" spot_deploy.rs '(-2..=18).contains' '(-3..=18).contains'
run "a later request is ignored" spot_deploy.rs 'records.evm_requests.insert(token, (*address, *evm_extra_wei_decimals));' 'records.evm_requests.entry(token).or_insert((*address, *evm_extra_wei_decimals));'
run "a longer category" spot_deploy.rs 'annotation.category.len() > 15' 'annotation.category.len() > 16'
run "a longer keyword" spot_deploy.rs 'word.len() > 10' 'word.len() > 11'
run "exactly a day is too soon" spot_deploy.rs 'now < old.updated_at.deadline(day)' 'now <= old.updated_at.deadline(day)'
run "the first time stays" spot_deploy.rs 'updated_at: now,' 'updated_at: records.annotations.get(&token).map_or(now, |old| old.updated_at),'
run "spot is a free label" spot_deploy.rs '*label == "spot" || name_used(label)' 'name_used(label)'
run "names in use are ignored" spot_deploy.rs '*label == "spot" || name_used(label)' '*label == "spot"'
run "labels of others are ignored" spot_deploy.rs ' || labels.values().any(|used| used == label)' ''
run "a second label replaces the first" spot_deploy.rs 'if labels.contains_key(&by.sender) {' 'if false {'
run "a DEX may take a label" perp_deploy.rs '.iter().chain(labels).map(String::as_str)' '.iter().chain(labels.take(0)).map(String::as_str)'
run "labels without a deployer are ignored" perp_deploy.rs 'let unowned_labels = !inputs.names_38.is_empty();' 'let unowned_labels = false;'
run "the checkpoint loses the records" perp_deploy/checkpoint.rs '            records.write(&mut out);' '            let _ = records;'
run "records of unknown tokens load" spot_deployment.rs 'any(|&token| spot.tokens.len() <= token)' 'any(|_| false)'
run "outcome tokens show their annotation" http_server/refused_writers.rs 'rows.filter(|&(&token, _)| !outcome(token))' 'rows.filter(|&(&token, _)| !outcome(token) || true)'
cp work/i3908_lock.orig src/hl-node/Cargo.lock
