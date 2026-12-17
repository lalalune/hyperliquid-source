# RE-007 #3916 — Cross margin at a registered tier boundary

Risk, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Started on 63fe506bfdc61f7aec11bb1a722fcab2803c52e7. Refresh to
4e0eb1dffa9a20b669c2ef374eb1bb969f7602d1 left the crate and
registration packet unchanged.
Final base 8f609230c39dc6a0fbd98fc0b12c7326afcad534 also left the crate unchanged.

## Observed in target.log

Selected linked ELF VAs and RELATIVE slots. The position reader at
0x448b800 multiplies the nonnegative mark by signed size and takes the
unsigned magnitude. Arms 1 and 4 divide by position leverage and its
minimum with the supplied byte respectively. Arms 2 and 3 resolve the
table via 0x64e6dc0 and call 0x38b54b0 and 0x38b5300. Both pass end tag
zero to 0x3cd80d0. On flat storage this reaches 0x3cd81e8 and the
inclusive partition at 0x4550ee0 (RE-007-node115-risk-margin-table).
The consumers read the preceding row's leverage and deduction.

## Derived expectations

Synthetic integer notional units, size -1. Registration at 0x469c1dc
through 0x469c249 derives floor(1019/20) minus floor(1019/40) = 25
for the transition from 20x to 10x. At 1019 both maintenance formulas
give 25. At 1020 the new tier gives 26. Equality is observable through
the other consumer at 1019 because floor((2038 - 1000)/60) = 17 while
floor(2038/120) = 16. Taking two thirds of rounded maintenance also
gives the wrong 16. The two initial arms keep 16x and 12x throughout.

ID 0 resolves to an empty deque (initializer starts filling at 1,
0x38dfbe6, see RE-007-node115-margin-resolver). Initial arms still
succeed. Maintenance reaches the empty-range unwrap at 0x38b55e4.
The test checks this with reconstructed Rust only.

## Evidence

Change types: non-ui

Test results: positive.log contains the three library filters in order,
the new test, and static checks. Stable 1.97.1, existing dependency
dead-code warnings. Registration ran on the starting revision.

Proof of change: negative.log shows the new test rejecting an exclusive
upper bound at 1019. No native-layout implementation mismatch on these
valid rows. No gate, rebuild comparison, runtime reachability or complete
helper equivalence claim.

Runtime logs: before.log captures a separate checked API mismatch on
the starting revision. In adversarial_risk, the same cross inputs via
position_margin_summary expected NoMatchingTier at ID 0, and
store.resolve(0).unwrap().first_tier() expected EmptyMarginTable.
Both failed with ZeroLeverage. Returning Ok(MarginTable { tiers:
BTreeMap::new() }) for ID zero in MarginTableStore::resolve passed both
tests but failed the available-margin verifier's source digest. This
candidate was reverted. The margin-comparison, margin-consumers,
position-summary and risk-available-margin packets all pin that file.
Next review the checked API contract and rebuild those four packets
together on 1.95.0, unavailable here. No pin changes.

## Reproduce from root

```bash
B=artifacts/node/115/hl-node
sha256sum "$B"
readelf -rW "$B" | grep -E '^0+(64e6dc0|64e8ba8|64e9508|64fb8f0) '
objdump -s --start-address=0x7cf4cc --stop-address=0x7cf4e0 "$B"
objdump -s --start-address=0x458820 --stop-address=0x458840 "$B"
for a in 448b800 38b5300 38b54b0 3cd80d0 4550ee0 3c43150 38dfb50 469be20; do
  end=$(awk -v addr=0x$a '$1==addr {print $2}' work/index/node-115-fde.tsv)
  objdump -wd -Mintel --start-address=0x$a --stop-address="$end" "$B"
done
W=work/w4-tier
C=src/clearinghouse
export CARGO_TARGET_DIR=$PWD/$W/target
run_margin() { cargo +stable test --locked --offline --manifest-path "$C/Cargo.toml" "$@"; }
for filter in position_summary:: margin_table_registration:: margin_resolver::; do run_margin --lib "$filter"; done
run_margin --test margin_threshold
python3 -B research/work-items/RE-007-node115-risk-margin-table/verify.py
python3 -B research/work-items/RE-007-node115-risk-available-margin/verify.py
python3 -B research/work-items/RE-007-node115-margin-table-registration/verify.py
# On the temporary checked candidate, before and after the resolver edit
# run_margin --test adversarial_risk margin_
# In a fresh ignored directory, expect exit 101 for the last command
mkdir -p "$W/clearinghouse/tests"
cp -r "$C"/{Cargo.toml,Cargo.lock,src} "$W/clearinghouse/"
cp "$C/tests/margin_threshold.rs" "$W/clearinghouse/tests/"
ln -s "$PWD"/src/node115-* "$W/"
C=$W/clearinghouse
export CARGO_TARGET_DIR=$PWD/$W/mutant
sed -i 's/(Unbounded, Included(n))/(Unbounded, Excluded(n))/' "$C/src/position_summary.rs"
run_margin --test margin_threshold
```
