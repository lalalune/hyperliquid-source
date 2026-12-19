#!/bin/sh
# Three mutants of the Rust jailing model must fail tests/jailing_body_115.rs.
# Run from the repository root. The model file is restored afterwards.
set -u
f=src/node115-staking/src/jailing.rs
cp "$f" "$f.orig"
trap 'mv "$f.orig" "$f"' EXIT
run() {
    CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target} cargo +1.95.0 test --offline --locked \
        --manifest-path src/node115-staking/Cargo.toml --test jailing_body_115 >/dev/null 2>&1
}
fail=0
mutate() {
    cp "$f.orig" "$f"
    sed -i "$2" "$f"
    if cmp -s "$f" "$f.orig"; then echo "$1: pattern not found"; fail=1; return; fi
    if run; then echo "$1: SURVIVED"; fail=1; else echo "$1: killed"; fi
}
mutate interval_300_to_299 's/MANUAL_UNJAIL_INTERVAL_SECS: u32 = 300;/MANUAL_UNJAIL_INTERVAL_SECS: u32 = 299;/'
mutate until_gt_to_ge 's/            \&\& until > now/            \&\& until >= now/'
mutate median_ge_to_gt 's/cum.wrapping_mul(2) >= total_stake/cum.wrapping_mul(2) > total_stake/'
cp "$f.orig" "$f"
run && echo "unmutated: pass" || { echo "unmutated: FAIL"; fail=1; }
exit $fail
