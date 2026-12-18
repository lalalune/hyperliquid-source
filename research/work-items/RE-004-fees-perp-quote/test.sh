#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
libs=work/referrer-build/out-a/release/deps
rlib=("$libs"/libindexmap-*.rlib)
test "${#rlib[@]}" = 1
for name in original divisor reward lane; do
    d=work/perp-quote/tests-$name
    mkdir -p "$d"
    cp work/perp-quote/a/{quote,discounts,volume_fold,referral_volume}.rs "$p/checks.rs" "$d"
    case "$name" in
        divisor) sed -i 's@/ 100_000\.@/ 10_000.@' "$d/quote.rs" ;;
        reward) sed -i 's/if reward > 0/if reward >= 0/' "$d/quote.rs" ;;
        lane) sed -i 's/if req.cross/if !req.cross/' "$d/quote.rs" ;;
    esac
    rustc +1.95.0 --edition 2024 -O -Coverflow-checks=yes --crate-name fees_quote --test \
        -L "dependency=$libs" --extern "indexmap=$rlib" "$d/quote.rs" -o "$d/tests"
    if [ "$name" = original ]; then
        "$d/tests" --test-threads=1 2>"$d/diagnostics" | sed -E 's/; finished in [0-9.]+s$//'
    else
        case "$name" in
            lane) focus=archived_quotes ;;
            *) focus=builder_priority ;;
        esac
        if "$d/tests" "checks::$focus" >"$d/negative" 2>&1; then exit 1; fi
        grep -q "test checks::$focus ... FAILED" "$d/negative"
        echo "rejected $name in $focus"
    fi
done
