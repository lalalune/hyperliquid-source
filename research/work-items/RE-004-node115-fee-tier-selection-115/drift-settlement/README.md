# RE-004 #3913 — settlement across the fee owner sort threshold

Fees, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 62203ff0c48a705ab0cfd58aa62748512f4315b2.

## Reproduce

From repository root, static interpretation and offline Rust tests only.

```sh
p=research/work-items/RE-004-node115-fee-tier-selection-115/drift-settlement
python3 -B "$p/replay.py" >work/drift24.out
cmp "$p/cases.txt" work/drift24.out
CARGO_TARGET_DIR=work/fee/build cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml
```

## Evidence

Change types: non-ui

Runtime logs: cases.txt contains exact ELF VA slices, FDE bounds, resolved
slots and group-settlement format observations. offline.log preserves the
interrupted run. fresh.log records the replay on the working base.

The direct call at 0x54c7e7c reaches 0x4dbfd70. At 0x4dbfe31 the unsigned
comparison with 21 selects the indirect call via 0x64e8140 for 21 or more.
After sorting and replacement the driver tests tag 2 at 0x54c8283 and
tests the total at 0x54c85ab. A nonzero total selects key zero at exchange
+0x5b0 via 0x4dc0cd0 and 0x4da6840. Carry at 0x54c85df branches to
0x54c8662. Interpretation stops at 0x54c85e8. See sibling owner-drift
and group-settlement for sort helpers and the ledger model.

## Implementation and comparison

Proof of change: src/node115-fees/src/selection/driver.rs previously
returned the input untouched above 20 through settle_small. That API
retains its guard. RefreshGroup::settle now reduces both paths before
applying records and crediting once. tests/group_settlement.rs checks
all 15 projected state words, day, U, T, user order, credit and reports.

Test results: 189 Rust tests passed including 24 prior vectors and 30
additional vectors at ten lengths from 20 through 78 with three starting
balance configurations. The latter include 27 previously refused inputs.
Changing 0x5b2e1bd to 0x75 at length 21 or 0x54c8286 to zero at length
65 changes the observed ledger. Mutations affect interpreter memory only.

## Results and limitations

Synthetic flattened groups, successful allocation, modeled libc, hash,
insert and reporting, byte-checked PAND as in group-settlement. No
inference about selector reachability of synthetic states. No heap sort
scratch in these cases, compiled comparison, operand masks, helper or
relocation closure, registration or gate claim. Next trace the worker
list to the flattened vector before the sort.
