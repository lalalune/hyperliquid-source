#!/usr/bin/env bash
set -euo pipefail
mkdir -p work
t=$(mktemp -d "$PWD/work/prefix.XXXXXX")
mkdir -p "$t/src/node115-abci/tests"
ln -s "$PWD/research" "$t/research"
for d in src/node115-*; do
    if [[ "$d" != src/node115-abci ]]; then ln -s "$PWD/$d" "$t/src/"; fi
done
dest="$t/src/node115-abci"
cp -r src/node115-abci/{Cargo.toml,Cargo.lock,src} "$dest/"
cp src/node115-abci/tests/apply_block_emulation_115.rs "$dest/tests/"
for mode in immutable threshold corrected; do
    cp src/node115-abci/src/apply_block_115.rs "$dest/src/"
    if [[ $mode == immutable ]]; then
        sed -i 's/\(&mut engine\.\(raw\|digest\)_history\), cutoff/\1.clone(), cutoff/g' "$dest/src/apply_block_115.rs"
    elif [[ $mode == threshold ]]; then
        sed -i 's/left > 31/left > 32/' "$dest/src/apply_block_115.rs"
    fi
    rc=0
    cargo test --offline --locked --manifest-path "$dest/Cargo.toml" --test apply_block_emulation_115 -- --test-threads=1 >"$t/$mode" 2>&1 || rc=$?
    echo "$mode status=$rc"
    grep -E '^test |^\[EntryClock' "$t/$mode"
    if [[ $mode == corrected ]]; then
        test "$rc" = 0
    else
        test "$rc" = 101
        grep -q 'test result: FAILED' "$t/$mode"
    fi
done
