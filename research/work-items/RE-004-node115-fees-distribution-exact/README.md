# RE-004 #3913: the fill-fee distribution matches

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

`FeeTracker::distribute` in `harness/fees/src/lib.rs` is equal to `0x3c1ae50..0x3c1b378` (1,320 bytes, 293
instructions) outside its 42 relocation fields, with an equal unwind program. The function has no landing pads. This
replaces the extent mismatch of [RE-004-fees-indexed-distribution](../RE-004-fees-indexed-distribution/) (1,264 bytes).
No LLVM option is needed; [an earlier body](../RE-007-node115-i3913-step2-a/) needed four and was 1,321 bytes.

## Observations

- The user's cell for the token always gets the trial charge. With a referral, it also gets the gross fee less rebate and
  trial, and the referral amount. The referrer is credited with that amount.
- With a builder whose total is not zero, each share is a part of the original total, in 1/100000. A share above 1.01 of
  the total, or above what is left, is skipped. The builder gets what is left.
- Two overflow locations are named by the node and equal here: an addition at `l1/src/qtys/mod.rs` 835:1 and a
  subtraction at `l1/src/qtys/impl_wei.rs` 6:1. All six reports pass 0 as their first argument.
- 0x4718060 receives an address in its second argument that it overwrites unread.

## Source form

These choices were needed for equal bytes. Names are inferred, and other sources may give the same bytes.

1. The shares are walked with two `let ... else { continue }` statements, first for the part, then for what is left.
2. The recipient is copied before the part is computed and passed by value to an inlined wrapper of 0x3c1a250.
3. `scale` returns `Option<Wei>` and lives in another crate. Its limit is therefore tested twice.
4. The zero test encloses the loop. An early return gave 1,313 bytes, with branches for the two conditional moves.
5. The builder's fields are bound by a pattern. Access through one reference gave 1,309 bytes.

## Commands

```
bash research/work-items/RE-004-node115-fees-distribution-exact/build.sh
bash research/work-items/RE-004-node115-fees-distribution-exact/test.sh
python3 -B research/work-items/RE-004-node115-fees-distribution-exact/census.py
python3 -m unittest tests.test_fees_distribution_exact_115
```

rustc 1.95.0, ThinLTO, 16 codegen units, overflow checks, vendored dependencies only, empty `CARGO_HOME`. The two builds
are identical. `offline.log` is the output of `census.py`, `tests.log` that of `test.sh`. The node is never run.

Controls: each of the 9,216 single-bit changes outside the fields and both one-byte shifts are rejected. A source that
takes shares of what is left compiles to 1,295 bytes. `replay.py` interprets the node's instructions for 16,376 cases and
compares the ledger and the order and place of all overflow reports with this source. Three source changes and a changed
limit in the interpreter are rejected. The replay build turns ThinLTO off; it checks the source, not the compared bytes.

## Limits

- Callees are bound by address and get no credit here. Ten of the 14 bodies reached from here have another length in this
  build: the map entry code, the hash and the overflow reporter are stand-ins or are compiled differently.
- The four locations inside `indexmap` and `hashbrown` differ. The node names `hashbrown-0.15.2`; 0.15.4 is vendored here.
- `row`, `row_mut` and `forget` only keep the lookup code out of line. They are not reconstructions of callers.
- `black_box` in `recipient_row` keeps the unused argument of 0x4718060. The original reason for it is not known.
- Fields of `UserFees` and `FeeTracker` that are not used here are placeholders for their size.
