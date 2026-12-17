#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
packet=research/work-items/RE-010-i3919-exchange-rebuild-compact-rates
out=work/i3919-compact-rates
mkdir -p "$out"
for build in 1 2; do
  CARGO_TARGET_DIR="$out/build$build" cargo +1.95.0 build --offline --locked --release -j 2 --manifest-path "$packet/Cargo.toml"
  rustc +1.95.0 --edition=2024 -C opt-level=3 --emit=obj --crate-type=lib \
    --extern "node115_funding_settlement_user=$out/build$build/release/libnode115_funding_settlement_user.rlib" \
    "$packet/probe.rs" -o "$out/probe$build.o"
done
for opt in 0 3; do
  rustc +1.95.0 --edition=2024 -C "opt-level=$opt" --test \
    --extern "node115_funding_settlement_user=$out/build1/release/libnode115_funding_settlement_user.rlib" \
    "$packet/check.rs" -o "$out/check$opt"
  "$out/check$opt" --nocapture
done
python3 "$packet/verify.py" --first "$out/probe1.o" --second "$out/probe2.o" --out "$out"
python3 research/work-items/RE-006-node115-funding-user-source/verify.py > "$out/prior-static.json"
# Run existing reference/compact tests against the recovered library in both profiles.
for profile in debug release; do
  if test "$profile" = release; then flags=--release; else flags=; fi
  CARGO_TARGET_DIR="$out/recovery-tests" cargo +1.95.0 build --offline --locked $flags -j 2 --manifest-path "$packet/Cargo.toml"
  for suite in contract compact; do
    rustc +1.95.0 --edition=2021 --test --extern "node115_funding_settlement_user=$out/recovery-tests/$profile/libnode115_funding_settlement_user.rlib" "src/node115-funding-settlement-user/tests/$suite.rs" -o "$out/prior-$profile-$suite"
    "$out/prior-$profile-$suite"
  done
done
CARGO_TARGET_DIR="$out/recovery-tests" cargo +1.95.0 clippy --offline --locked --all-targets -j 2 --manifest-path "$packet/Cargo.toml" -- -D warnings
cargo +1.95.0 fmt --manifest-path "$packet/Cargo.toml" -- --check
# The base compiles, but has no compact-rate API. Preserve the expected rejection.
git show 1adeb7f9141e8f00ffc700769619bc631a1c700f:src/node115-funding-settlement-user/lib.rs > "$out/base.rs"
rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name=node115_funding_settlement_user "$out/base.rs" -o "$out/libbaseline.rlib"
if rustc +1.95.0 --edition=2024 --test --extern "node115_funding_settlement_user=$out/libbaseline.rlib" "$packet/check.rs" -o "$out/base-check" > "$out/baseline-rejection.log" 2>&1; then
  echo 'ERROR: baseline unexpectedly supports compact rates' >&2
  exit 1
fi
python3 - <<'PY'
from pathlib import Path
text=Path('work/i3919-compact-rates/baseline-rejection.log').read_text()
assert 'error[E0425]' in text and 'compact_rate_index' in text and 'settle_compact_rates' in text, text
print('Baseline negative control: compact-rate APIs absent (E0425), as expected.')
PY
if test -f "$packet/comparison.json"; then
  cmp "$out/comparison.json" "$packet/comparison.json"
  cmp "$out/rebuilt.hex" "$packet/rebuilt.hex"
  cmp "$out/observations.tsv" "$packet/observations.tsv"
fi
