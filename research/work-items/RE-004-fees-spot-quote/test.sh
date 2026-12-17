#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
libs=work/referrer-build/out-a/release/deps
rlib=("$libs"/libindexmap-*.rlib)
test "${#rlib[@]}" = 1
for name in original fifth settle lane; do
    d=work/spot-quote/tests-$name
    mkdir -p "$d"
    cp work/spot-quote/a/{quote,discounts,volume_fold,referral_volume}.rs "$p/checks.rs" "$d"
    case "$name" in
        fifth) sed -i "s@rate / 5.@rate / 4.@" "$d/quote.rs" ;;
        settle) sed -i "s@if !req.settle@if req.settle@" "$d/quote.rs" ;;
        lane) sed -i 's/if req.cross/if !req.cross/' "$d/quote.rs" ;;
    esac
    rustc +1.95.0 --edition 2024 -O -Coverflow-checks=yes --crate-name fees_quote --test \
        -L "dependency=$libs" --extern "indexmap=$rlib" "$d/quote.rs" -o "$d/tests"
    if [ "$name" = original ]; then
        "$d/tests" --test-threads=1 2>"$d/diagnostics" | sed -E 's/; finished in [0-9.]+s$//'
    else
        focus=spot_quotes
        if "$d/tests" "checks::$focus" >"$d/negative" 2>&1; then exit 1; fi
        grep -q "test checks::$focus ... FAILED" "$d/negative"
        echo "rejected $name in $focus"
    fi
done
