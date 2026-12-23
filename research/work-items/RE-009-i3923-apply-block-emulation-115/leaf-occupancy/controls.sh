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
for mode in equality threshold corrected; do
    f="$dest/src/apply_block_115.rs"
    cp src/node115-abci/src/apply_block_115.rs "$f"
    case "$mode" in
        equality) sed -i 's/rank < left/rank <= left/' "$f" ;;
        threshold) sed -i 's/separators >= 12/separators > 12/' "$f" ;;
    esac
    rc=0
    cargo test --offline --locked --manifest-path "$dest/Cargo.toml" --test apply_block_emulation_115 history_leaf_occupancy -- --test-threads=1 >"$t/$mode" 2>&1 || rc=$?
    echo "$mode status=$rc"
    grep -E '^test |^\[EntryClock' "$t/$mode"
    if [[ $mode == corrected ]]; then
        test "$rc" = 0
    else
        test "$rc" = 101
        grep -q 'test history_leaf_occupancy ... FAILED' "$t/$mode"
    fi
done
