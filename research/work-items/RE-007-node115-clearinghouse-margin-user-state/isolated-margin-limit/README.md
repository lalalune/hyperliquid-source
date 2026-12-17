# RE-007 #3916 · Isolated margin at the signed limit

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on 970ef220acda6505bca816bdcd1d81b67ca85233 plus the new
`src/clearinghouse/tests/isolated_margin_limit.rs`. Refresh to
4b288d6a84bf9fab9bb8b744fe571c29372d7ad1 left the crate unchanged.

## Observations

[target.log](target.log) selects original ELF VAs from both indexed FDEs.
The call at 0x3beb901 resolves through 0x64e95d8 to 0x448b800.
After signed multiplication, neg/cmovs preserves the bit pattern of MIN.
Arms 1 and 4 use unsigned wide division at 0x448b884, with arm 4 taking
the smaller leverage at 0x448b873. The caller loads account value (+8)
and quotient (+40). Only a clear quotient sign bit reaches subtraction
at 0x3beb7eb. Overflow selects a signed endpoint and calls through
0x64e4ea8. The parent packet checks the jump table and failure locations.

## Inference and bounds

At unit mark and size -2^63, 1x (including a cap of 1) produces 2^63
and reaches unwrap failure. At 2x the quotient fits. Raw balances
2^62 and 2^62 - 1 then give the same MIN result, with a report only
for the latter. The API maps failure to NegativeMarginUsed and exposes
the report branch as a bool. Synthetic integer units only. No evidence
of live input reachability, reporter effects or whole-function identity.
Next check which upstream size constraints permit this product.

## Evidence

Change types: non-ui

Test results: [positive.log](positive.log) records 72 passing crate tests
and three parent packet checks. Stable Cargo and rustc 1.97.1, existing
outcome-payload dead code warnings. Pinned rebuild deferred to integration.

Proof of change: [before.log](before.log) shows existing isolated calls.
The existing summary test accepts a clamped quotient. Each new test
rejects a different mutation in [negative.log](negative.log), in order below.

Runtime logs: Compact offline excerpts only. No captured execution or gate change.

```bash
B=artifacts/node/115/hl-node
sha256sum "$B"
readelf -rW "$B" | grep 64e95d8
objdump -d -Mintel --start-address=0x448b800 --stop-address=0x448b967 "$B"
objdump -d -Mintel --start-address=0x3beb700 --stop-address=0x3beb972 "$B"
python3 -B -m unittest -v tests.test_clearinghouse_margin_user_state_115
W=work/w8-3916
export CARGO_TARGET_DIR=$W/target
baseline=position_margin_summary_0x448b800_and_available_margin_0x3beb700_match_rules
run_test() { cargo +stable test --locked --offline --manifest-path "$crate/Cargo.toml" "$@"; }
crate=src/clearinghouse
run_test --test integration "$baseline"
run_test --test isolated_margin_limit
run_test

# Fresh ignored copy. Each new test run below should exit 101.
mkdir -p "$W/clearinghouse"
cp -r src/clearinghouse/{Cargo.toml,Cargo.lock,src,tests} "$W/clearinghouse/"
ln -s "$PWD"/src/node115-* "$W"/
crate=$W/clearinghouse
export CARGO_TARGET_DIR=$W/mutant-target
M=$crate/src/margin_user_state.rs
sed -i 's/i64::try_from(margin_required)/i64::try_from(margin_required.min(i64::MAX as u64))/' "$M"
run_test --test integration "$baseline"
run_test --test isolated_margin_limit
sed '364s/v, false/v, v == i64::MIN/' src/clearinghouse/src/margin_user_state.rs > "$M"
run_test --test isolated_margin_limit
```
