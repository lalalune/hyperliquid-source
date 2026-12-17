# RE-010 · Spot remainder after deferred maker removal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What remains of the incoming spot order after a sweep and
[removal](../RE-010-node115-exchange-spot-maker-removal/)?

## Binary observations

* 0x23f2ec3 tests the rest flag at stack +0x698. With it clear,
  0x23f333b tests fill count +0x630. No fills gives reason 8.
  With fills control reaches 0x23f3d13.
* With the flag set, 0x23f2f0d invokes the open-order check.
  0x23f300f rechecks the original limit. 0x23f308e takes a
  descriptor with remaining, original and limit as the first
  three words. 0x3c0de42 reads the first word for the hold.
  Only the remaining amount is reserved. 0x23f30b3 enters the
  [resting append](../RE-010-node115-exchange-spot-append/).
* On failure 0x23f3374, 0x23f3427 and 0x23f3759 each test the
  fill count. An empty vector preserves the respective error
  24, 19 or 18. Otherwise the caller retains the fills and
  proceeds to close the order.
* 0x23f3d18 subtracts traded (+0x678) from original lots (+0x60)
  and reports a borrow, flooring at zero. Case 11 closes 30 lots
  despite zero remaining in the loop after 10 traded out of 40.
  The temporary slot passed to 0x23dbe90 at 0x23f3e2b uses that
  difference at +0xe0 and the original at +0xe8. 0x23f3f9c sets
  code 1 on the tag-three record. 0x23f4d9c, 0x23f4dae and
  0x23f4db2 return fill count, OID and the resting byte.

## Reconstruction and evidence

`src/exchange/src/spot_remainder.rs` implements the decision and
`Exchange::execute_spot_limit`. The latter joins allocation, sweep,
deferred maker removal, remainder and insertion. It retains the
maker updates on a late market error. The integration test in
`src/exchange/tests/spot_orders.rs` first places a 20,000-lot ask,
then crosses with a 30,000-lot bid. It verifies the residual hold,
one-unit shortfall, count cap and a clipped execution that leaves
10,000 maker lots live.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-remainder/verify.py`.
All 1,436 decisions match. There are 120 resting, 686 closed and
630 rejected orders. Reasons 8, 24, 19 and 18 occur 187, 206, 42
and 195 times. All 18 mutations change results. The first probe
lacked the live event pointer in RBP on the no-rest path. Its
source is 0x23f2dd6. The initial remaining-size mutation was masked
by equal remaining and traded quantities. Case 15 separates them.

The direct replay supplies the sweep result, empty secondary maps,
a fresh level, count verdict at zero volume, balance access and
allocation contracts. It follows the actual price, reservation,
append, close and result stores. The description hook observes
the quantities, ID and owner. The Rust driver uses the zero-volume
threshold for descriptor projection only. The implementation runs
the shared count check. Fields compared are the reservation inputs,
hold, count, arithmetic reports, reply reason or fill count, ID,
resting flag, book and slot quantities, closure inputs and event
tag and code. Fill count and ID are supplied to the driver.
Raw files stay in `work/exchange115/spot-remainder/`. Full description
bytes, timed variants, builder metadata, preset IDs, downstream
events and end-to-end equivalence remain open.
