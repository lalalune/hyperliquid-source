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
p=$(dirname "$0")
for mode in growth shift promotion corrected; do
    f="$dest/src/apply_block_115.rs"
    cp src/node115-abci/src/apply_block_115.rs "$f"
    case "$mode" in
        growth) sed -i 's/len - \*head <=/len - *head </' "$f" ;;
        shift) sed -i 's/at <= entries.len()/at < entries.len()/' "$f" ;;
        promotion) sed -i 's/len >= 64/len > 64/' "$f" ;;
    esac
    cargo build -q --offline --locked --manifest-path "$dest/Cargo.toml"
    rustc --edition=2024 -O "$p/differential.rs" -L dependency="$dest/target/debug/deps" \
        --extern node115_abci="$dest/target/debug/libnode115_abci.rlib" -o "$t/check"
    rc=0
    "$t/check" >"$t/$mode" 2>&1 || rc=$?
    echo "$mode status=$rc"
    if [[ $mode == corrected ]]; then
        test "$rc" = 0
        cat "$t/$mode"
    else
        test "$rc" = 101
        grep -m1 'assertion .* failed' "$t/$mode"
    fi
done
