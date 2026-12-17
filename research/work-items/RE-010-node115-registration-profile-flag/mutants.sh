#!/bin/bash
# RE-010 #3919: model mutants for the +0xd0 profile flag registration stores; each must fail
# `cargo test --test validator_register` of src/exchange. Run from the repository root; every mutated file is
# restored after its mutant. Scratch output goes to work/registration-profile-flag.
set -u
W=work/registration-profile-flag
mkdir -p "$W"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target/exchange}
run() {
  name=$1; file=$2; from=$3; to=$4
  cp "$file" "$W"/mutated.orig
  python3 - "$file" "$from" "$to" <<'PY'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, old
open(path, "w").write(text.replace(old, new))
PY
  if cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test validator_register >"$W"/mutant.log 2>&1; then
    echo "mutant $name: SURVIVED"
  else
    echo "mutant $name: killed ($(grep -E '^test .* FAILED$' "$W"/mutant.log | sed 's/^test //; s/ \.\.\. FAILED//' | tr '\n' ' ')| $(grep -m1 -o 'panicked at [^:]*:[0-9]*' "$W"/mutant.log | sed 's/.*tests/tests/'))"
  fi
  cp "$W"/mutated.orig "$file"
}
# Review round 2, mutant A3: registration drops the +0xd0 flag.
run registration_drops_profile_flag src/node115-staking/src/validator_lifecycle.rs \
  'profile_disabled: profile.disable_delegations,' 'profile_disabled: false,'
# The adapter before this packet: the flag comes from its own profile, not from the action.
run adapter_flag_from_its_profile src/exchange/src/validator_register.rs \
  'disable_delegations: request.disable_delegations,' 'disable_delegations: self.profile.disable_delegations,'
# 0x3c35189: the no-lockup bit skips the profile check.
run delegate_ignores_no_lockup src/node115-staking/src/delegation.rs \
  'if (!no_lockup && info.profile_disabled) || info.delegations_disabled {' \
  'if info.profile_disabled || info.delegations_disabled {'
git diff --quiet -- src/node115-staking/src/validator_lifecycle.rs src/node115-staking/src/delegation.rs \
  && echo "staking sources unchanged"
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test validator_register 2>&1 | grep 'test result'
