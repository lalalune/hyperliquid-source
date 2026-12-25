#!/bin/bash
# hl-node mutation controls for RE-004-i3908-spot-deploy-admission; run from the repository root
F=src/hl-node/src/spot_deploy.rs
T=handler_checks_and_registers_as_0x2948700
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target}
cp $F work/i3908_deploy.orig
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
  cp work/i3908_deploy.orig $F
}
run "the switch is ignored" 'if self.switched_off {' 'if false {'
run "class 3 is always open" '0..=2 => true,' '0..=3 => true,'
run "class 4 reads the other flag" '4 => self.class_4_open,' '4 => self.other_classes_open,'
run "registerHyperliquidity checks the base only" 'vec![pair.base, pair.quote]' 'vec![pair.base]'
run "a new pair checks the base only" 'vec![base as usize, quote as usize]' 'vec![base as usize]'
run "the quote's index is named first" '[base, quote].into_iter()' '[quote, base].into_iter()'
run "fixed outcome tokens are ignored" 'token_class(t, &self.outcome_fixed,' 'token_class(t, &BTreeSet::new(),'
run "a validator deploys as its own address" '(!by.validator && by.sender' '(by.sender'
run "the zero address is a deployer of its own" ' && by.sender != [0; 20])' ')'
run "one more pair index" 'const PAIR_INDICES: u64 = 10_000;' 'const PAIR_INDICES: u64 = 10_001;'
run "the range tag starts one later" 'if spot >= u64::MAX / 20 {' 'if spot > u64::MAX / 20 {'
run "a label needs no token" 'row.deployer == Some(by.sender)' 'row.deployer.is_some()'
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib spot_ 2>&1 | grep 'test result'
