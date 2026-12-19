#!/usr/bin/env bash
# RE-004 #3913: semantic mutants of node115_referral_code::apply and of
# FeeLifecycleTracker::register_referrer that the interpreted 0x3c193d0 vectors must reject.
# The referral-code crate is mutated in a copy under work/; lifecycle.rs is mutated in place
# and restored on exit. Run from the repository root.
set -euo pipefail
root=$(pwd)
scratch=$root/work/register-referrer-mutants
rm -rf "$scratch"
mkdir -p "$scratch/src" "$scratch/research/work-items"
cp -r src/node115-referral-code "$scratch/src/"
cp -r research/work-items/RE-004-i3913-register-referrer-emulation "$scratch/research/work-items/"
cd "$scratch/src/node115-referral-code"
fail=0
while IFS= read -r edit; do
  cp "$root/src/node115-referral-code/lib.rs" lib.rs
  sed -i "$edit" lib.rs
  if cmp -s lib.rs "$root/src/node115-referral-code/lib.rs"; then
    echo "NOT APPLIED: $edit"; fail=1; continue
  fi
  if CARGO_TARGET_DIR="$root/work/target-mutants" cargo test --offline --locked --quiet --test emulated_115 >/dev/null 2>&1; then
    echo "SURVIVED: $edit"; fail=1
  else
    echo "rejected: $edit"
  fi
done <<'EOF'
s/total < 1_000_000/total < 1_000_001/
s/code.len() > 100/code.len() > 101/
s/record.bucket = 0;/record.bucket = record.bucket;/
s/state.codes.remove(&record.code);/let _ = \&record.code;/
s/record.configured_quota = quota;/record.configured_quota = record.configured_quota;/
s/is_some_and(|owner| \*owner != user)/is_some_and(|_owner| false)/
s/sum.saturating_add(v)/sum.wrapping_add(v)/
s/if mode == Mode::Register \&\& state.referrers/if mode != Mode::Modify \&\& false \&\& state.referrers/
s/if state.codes.contains_key(code) {/if state.codes.get(code).is_some_and(|o| *o != user) {/
EOF
rm -rf "$scratch"

# node115-fees has path dependencies, so its lifecycle model is mutated in place and restored.
cd "$root"
life=src/node115-fees/src/lifecycle.rs
cp "$life" "$root/work/lifecycle.rs.orig"
trap 'cp "$root/work/lifecycle.rs.orig" "$root/$life"' EXIT
while IFS= read -r edit; do
  cp "$root/work/lifecycle.rs.orig" "$life"
  sed -i "$edit" "$life"
  if cmp -s "$life" "$root/work/lifecycle.rs.orig"; then
    echo "NOT APPLIED: $edit"; fail=1; continue
  fi
  if CARGO_TARGET_DIR="$root/work/target-mutants" cargo test --offline --locked --quiet \
      --manifest-path src/node115-fees/Cargo.toml --test register_referrer_emulation >/dev/null 2>&1; then
    echo "SURVIVED (fees): $edit"; fail=1
  else
    echo "rejected (fees): $edit"
  fi
done <<'EOF2'
s/        state.last_bucket = 0;//
s/        state.custom_bucket_limit = quota;//
s/self.register_referrer_code(code, user, quota);/self.register_referrer_code(code, user, 0);/
s/if cum_raw_vlm < REGISTER_REFERRER_MIN_VLM_RAW/if cum_raw_vlm <= REGISTER_REFERRER_MIN_VLM_RAW/
s/.is_some_and(|state| state.referrer != user)/.is_some_and(|_state| false)/
EOF2
exit $fail
