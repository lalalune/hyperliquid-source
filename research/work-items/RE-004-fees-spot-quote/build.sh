#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
src=src/node115-fees/src
for b in a b; do
    d="work/spot-quote/$b"
    mkdir -p "$d"
    sed "/^#\[cfg(test)\]/,$ d" "$p/../RE-004-fees-perp-quote/quote.rs" >"$d/quote.rs"
    cat "$p/spot.rs" >>"$d/quote.rs"
    cp "$src/volume_fold.rs" "$d"
    sed 's/^    fn entries(/    pub(super) fn entries(/' "$src/referral_volume.rs" >"$d/referral_volume.rs"
    {
        sed -n '/^struct Activity/,/^#\[cfg(test)\]/p' "$src/stake_delta.rs" |
            sed 's/== \(\[0xf.; 20\]\)/== Address(\1)/g;/^#\[cfg(test)\]/d'
        sed -n '/^impl ReferralTracker {/,/^}/p' "$src/referral_volume.rs" |
            sed 's/impl ReferralTracker/impl StakeTracker/;s/!user.referred/user.referrer.is_none()/;/pub fn active_discount/i\    #[inline(never)]
            '
    } >"$d/discounts.rs"
    libs="work/referrer-build/out-$b/release/deps"
    rlib=("$libs"/libindexmap-*.rlib)
    test "${#rlib[@]}" = 1
    rustc +1.95.0 --edition 2024 -O -Coverflow-checks=yes --crate-name fees_quote \
        --remap-path-prefix="$d=spot-quote" --crate-type lib --emit=obj -Ccodegen-units=3 -L "dependency=$libs" \
        --extern "indexmap=$rlib" "$d/quote.rs" --out-dir "$d"
done
