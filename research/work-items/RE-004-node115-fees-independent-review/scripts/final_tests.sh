#!/bin/bash
# The unchanged tests of the three crates on the reviewed main, from a copy of src/ under work/mut.
set -u; cd "$(git rev-parse --show-toplevel)"; git log -1 --format='main %H'
rsync -a --delete src/ work/mut/src/
# Newer than every build of a changed copy, so that cargo compiles the unchanged files again.
find work/mut/src -path "*/src/*" -name "*.rs" -exec touch {} +
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true
t() { ( cd work/mut/src/$1 && cargo +1.95.0 test --offline --locked --no-fail-fast --target-dir $OLDPWD/work/mut/t-$1 "${@:2}" ) >work/r/final-$1.log 2>&1; echo "$* exit $? passed $(grep -oE '[0-9]+ passed' work/r/final-$1.log | awk '{s+=$1} END {print s+0}') failed $(grep -c 'FAILED$' work/r/final-$1.log)"; }
t node115-fees; t action-dispatch --lib; t hl-node --lib --test trades
( cd work/mut/src/hl-node && cargo +1.95.0 build --offline --locked --bin hl-node --target-dir $OLDPWD/work/mut/t-hl-node ) >work/r/final-build.log 2>&1; echo "build hl-node exit $?"
