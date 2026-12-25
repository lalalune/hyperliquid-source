#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
p=research/work-items/RE-007-node115-i3913-step2-b
q=research/work-items/RE-004-fees-perp-quote
w=work/i3913-step2-b
mkdir -p "$w"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 TMPDIR="$PWD/$w" CARGO_HOME="$PWD/$w/cargo"
export RUSTUP_AUTO_INSTALL=0 PYTHONDONTWRITEBYTECODE=1
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -B -c 'import sys, capstone, elftools; print(sys.version, capstone.__version__, elftools.__version__)'
for b in a b; do
    out="$w/$b"
    mkdir -p "$out"
    for spec in RE-004-node115-set-referrer:indexmap RE-002-node115-rayon-bridge-jobs:jem_abi; do
        cargo +1.95.0 build -q --release --locked --offline -j1 --manifest-path "research/work-items/${spec%:*}/Cargo.toml" \
          -p "${spec#*:}" --target-dir "$out/deps" --config profile.release.lto=false
    done
    libs="$out/deps/release/deps"
    map=("$libs"/libindexmap-*.rlib)
    jem=("$libs"/libjem_abi-*.rlib)
    test "${#map[@]}" = 1 && test "${#jem[@]}" = 1 || exit 1
    # Reproduce the prior probe's three-module source assembly.
    for kind in before adapter after; do
        d="$out/$kind"
        mkdir -p "$d"
        src=src/node115-fees/src
        cp "$src/volume_fold.rs" "$d"
        sed 's/^    fn entries(/    pub(super) fn entries(/' "$src/referral_volume.rs" >"$d/referral_volume.rs"
        {
            sed -n '/^struct Activity/,/^#\[cfg(test)\]/p' "$src/stake_delta.rs" |
                sed 's/== \(\[0xf.; 20\]\)/== Address(\1)/g;/^#\[cfg(test)\]/d'
            sed -n '/^impl ReferralTracker {/,/^}/p' "$src/referral_volume.rs" |
                sed 's/impl ReferralTracker/impl StakeTracker/;s/!user.referred/user.referrer.is_none()/;/pub fn active_discount/i\    #[inline(never)]
            '
        } >"$d/discounts.rs"
        extra=()
        if [[ $kind = before ]]; then
            cp "$q/quote.rs" "$d/"
        else
            if [[ $kind = adapter ]]; then
                { cat "$q/quote.rs"; sed -n '/^#\[global_allocator\]/,$p' "$p/settle.rs"; } > "$d/quote.rs"
            else
                { sed '/^    pub fn perp_quote/,$d' "$q/quote.rs"; echo '}'; cat "$p/settle.rs"; } > "$d/quote.rs"
            fi
            extra=(--extern "jem_abi=$jem")
        fi
        opts=(--edition 2024 -O -Coverflow-checks=yes --crate-name fees_quote --remap-path-prefix="$d=perp-quote"
            -Ccodegen-units=3 -L "dependency=$libs" --extern "indexmap=$map" "${extra[@]}" "$d/quote.rs")
        rustc +1.95.0 "${opts[@]}" --crate-type lib --emit=obj --out-dir "$d"
        echo "$b $kind"
        sha256sum "$d"/*.rcgu.o
    done
done

for kind in before adapter after; do
    for obj in "$w/a/$kind"/*.rcgu.o; do
        cmp "$obj" "$w/b/$kind/${obj##*/}"
    done
done
echo 'All three sets of three objects agree across the two serial builds'
python3 -B "$p/verify.py"
cat "$q/checks.rs" "$p/behavior.rs" >"$d/checks.rs"
rustc +1.95.0 "${opts[@]}" --test -o "$w/tests"
"$w/tests" --test-threads=1 2>"$w/diagnostics.log"
sed 's/order.shares.clone()/order.shares.iter().copied().take(1).collect()/' "$d/quote.rs" > "$d/mutant.rs"
rustc +1.95.0 "${opts[@]:0:${#opts[@]}-1}" "$d/mutant.rs" --test -o "$w/mutant"
if "$w/mutant" --test-threads=1 --exact checks::owned_quote_replay > "$w/mutant.log" 2>&1; then
    echo 'undetected share truncation' >&2
    exit 1
fi
grep -F 'test checks::owned_quote_replay ... FAILED' "$w/mutant.log"
grep -F 'failed: fixture 13' "$w/mutant.log"
echo 'Expected rejection of one-share source mutant'
sha256sum "$w/normal.tsv" "$w/records.json"
