#!/bin/sh
# RE-008 #3928: Rust mutants of the profile-clock import and deadline; each must fail
# tests/profile_clock_deadline_115.rs. Run from the repository root. Each mutated file is restored
# with git checkout after its run. Replacements are fixed strings that must occur exactly once.
set -u
export CARGO_TARGET_DIR=work/target/node115-staking
OUT=work/re008-profile-clock-mutant.out
run() {
  name=$1; file=$2; from=$3; to=$4
  python3 -c 'import pathlib, sys
p = pathlib.Path(sys.argv[1]); text = p.read_text()
sys.exit(0 if text.count(sys.argv[2]) == 1 and p.write_text(text.replace(sys.argv[2], sys.argv[3])) else 1)' \
    "$file" "$from" "$to" || { echo "mutant $name: pattern not unique"; exit 1; }
  if cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test profile_clock_deadline_115 >$OUT 2>&1; then
    echo "mutant $name: PASSED (control failed)"; git checkout -- "$file"; exit 1
  fi
  echo "mutant $name: generated test fails as required"
  grep -E "panicked at|left:|right:|test result" $OUT | head -4 | sed 's/^/    /'
  git checkout -- "$file"
}
V=src/node115-staking/src/validator_lifecycle.rs
J=src/node115-staking/src/jailing.rs
run fraction_dropped_on_import $V "self.per_validator_change_cooldown_nanos = local.subsec_nanos();" \
  "self.per_validator_change_cooldown_nanos = 0;"
run fallback_high_clamp_to_zero $V "micros.clamp(0.0, u64::MAX as f64)" "0.0"
run leap_second_never_kept $J "if nanos < 2 * BILLION {" "if false {"
run no_i64_nanosecond_cap $J ".min(i64::MAX as u64);" ".min(u64::MAX);"
git diff --quiet -- $V $J && echo "validator_lifecycle.rs and jailing.rs restored"
