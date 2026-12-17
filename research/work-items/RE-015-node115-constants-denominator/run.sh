#!/usr/bin/env bash
# Reproduce RE-015-node115-constants-denominator offline (never executes the node).
set -u
cd "$(git rev-parse --show-toplevel)"
P=research/work-items/RE-015-node115-constants-denominator
echo "== audit.py (recompute, compare with records.json)"
PYTHONDONTWRITEBYTECODE=1 python3 $P/audit.py | head -c 600; echo
echo "== unittest"
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_constants_denominator_115 2>&1 | tail -4
echo "== empty CARGO_HOME, rustc $(rustc +1.95.0 --version)"
for c in global-constants node115-chain-name-codec node115-spot-mark-codec node115-scheduled-factor; do
  TMPH=$(mktemp -d)
  echo "-- $c (registry entries in Cargo.lock: $(grep -c 'registry+' src/$c/Cargo.lock))"
  (cd src/$c && CARGO_HOME="$TMPH" CARGO_BUILD_JOBS=8 cargo +1.95.0 test --offline --locked 2>&1 | grep -E '^test result|^error|FAILED|panicked')
  rm -rf "$TMPH"
done
