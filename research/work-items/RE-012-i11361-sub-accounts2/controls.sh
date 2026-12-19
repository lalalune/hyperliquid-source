#!/bin/bash
# Source faults: each must fail a test. Restores the file after each.
set -u
f=src/hl-node/src/sub_accounts.rs
T="env CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml"
cp $f work/sub_accounts2.rs.orig
fault() {
    python3 - "$1" "$2" <<'PY'
import sys
s = open("src/hl-node/src/sub_accounts.rs").read()
assert s.count(sys.argv[1]) == 1, sys.argv[1]
open("src/hl-node/src/sub_accounts.rs", "w").write(s.replace(sys.argv[1], sys.argv[2]))
PY
}
check() {
    if $T $1 2>&1 | grep -q "test result: FAILED"; then echo "control $2: rejected"; else echo "control $2: SURVIVED"; fi
    cp work/sub_accounts2.rs.orig $f
}
# The abstraction is written also for 0.
fault 'if abstraction != 0 {' 'if abstraction != 99 {'
check "--test block_actions the_sub_accounts2_row_writer" write-default-abstraction
# The pairs as an object {"dex": state}.
fault 'format!("[{},{state}]", text(dex))' 'format!("{}:{state}", text(dex))'
check "--test block_actions the_sub_accounts2_row_writer" pairs-as-object
# The first DEX is kept for every sub-account.
fault 'if cash != 0 || held.any(|(_, held)| held.size != 0) {' 'if true {'
check "--lib sub_accounts2_lists" every-dex-kept
# Class 3 maps to 3 (portfolioMargin) as class 4 does.
fault '(0x0402_0100u32 >>' '(0x0302_0100u32 >>'
check "--lib the_abstraction_byte" class3-portfolio
git diff --stat $f
echo controls done
