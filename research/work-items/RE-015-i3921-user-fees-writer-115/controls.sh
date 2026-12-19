#!/bin/bash
# Source faults in the info-api userFees writer: each must fail user_fees_115.
# Restores the file after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test user_fees_115"
mkdir -p work
fault() {
    cp "$1" work/control.orig
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(path).read()
assert s.count(old) == 1, old
open(path, "w").write(s.replace(old, new))
PY
}
check() {
    if $T 2>&1 | grep -q "test result: FAILED"; then echo "control $2: rejected"; else echo "control $2: SURVIVED"; fi
    cp work/control.orig "$1"
}
E=src/info-api/src/response/extended.rs
# Empty trial left out (the old writer) instead of null.
fault $E '        out.push_str(r#","trial":"#);
        match &self.trial {
            None => out.push_str("null"),' '        out.push_str(r#","trial":"#);
        match &self.trial {
            None => out.push_str("{}"),'
check $E trial-not-null
# Empty staking link written as an empty object.
fault $E '            None => out.push_str("null"),
            Some(StakingLinkStatus::Requested' '            None => out.push_str("{}"),
            Some(StakingLinkStatus::Requested'
check $E link-not-null
# mm before vip.
fault $E 'out.push_str(r#","tiers":{"vip":["#);' 'out.push_str(r#","tiers":{"mm":["#);'
check $E tier-key
# referralDiscount after stakingDiscountTiers is a different order.
fault $E 'quoted_fields(&mut out, &[("referralDiscount", &s.referral_discount)]);' 'quoted_fields(&mut out, &[("referralDiscount", &s.cross)]);'
check $E referral-source
# endTimestamp quoted.
fault $E 'r#","endTimestamp":{}}}"#' 'r#","endTimestamp":"{}"}}"#'
check $E end-timestamp-quoted
git diff --stat -- $E
echo controls done
