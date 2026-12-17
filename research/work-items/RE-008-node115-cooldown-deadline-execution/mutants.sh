#!/bin/sh
# RE-008 #3928: Rust mutants of JailingTime::cooldown_deadline; each must fail tests/cooldown_deadline_115.rs.
# Run from the repository root. jailing.rs is restored with git checkout after each mutant.
set -u
F=src/node115-staking/src/jailing.rs
export CARGO_TARGET_DIR=work/target/node115-staking
run() {
  name=$1; from=$2; to=$3
  test "$(grep -c -F "$from" $F)" = 1 || { echo "mutant $name: pattern not unique"; exit 1; }
  sed -i "s/$from/$to/" $F
  if cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test cooldown_deadline_115 >work/re008-cooldown-mutant.out 2>&1; then
    echo "mutant $name: PASSED (control failed)"; git checkout -- $F; exit 1
  fi
  echo "mutant $name: generated test fails as required"
  grep -E "panicked at|left:|right:|test result" work/re008-cooldown-mutant.out | head -4 | sed 's/^/    /'
  git checkout -- $F
}
run leap_fraction_never_consumed "nanos -= BILLION;" "nanos -= 0;"
run fallback_threshold_plus_one "end.major > 95_745_399" "end.major > 95_745_400"
git diff --quiet -- $F && echo "jailing.rs restored"
