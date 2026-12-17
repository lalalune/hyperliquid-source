# RE-010 · Deferred spot maker removal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does the direct matcher consume the two lists produced by
[the sweep](../RE-010-node115-exchange-spot-sweep/)?

## Observations

0x23f2caa reads the first vector at stack +0x610. 0x23f2cd2
calls 0x22bc320 on its 32-byte entries. It builds an ordered
set of the IDs. The loop retains the original order of rows.

0x23f2d92 calls 0x23e47e0 for **each** status. For an occupied
slot with a matching owner, 0x23e4b4b checks the peer option.
If the peer is scheduled in the first vector, 0x23e4ba5
bypasses cancellation. For an unprotected peer 0x23e4c2d
clears the link, then 0x23e4c49 calls 0x23cdf70 with code 11.
An ID only in the second vector has no protection.

0x23f2d97 reads the status byte at +28. Zero selects code 1
and two selects code 5 at the 0x23d0600 call. One skips that
call. For direct removal 0x23d0d4e snapshots the child IDs and
0x23d10f2 clears each surviving child's parent tag. At 0x23f2db1
the second vector begins. 0x23f2e16 calls 0x23cdf70 with the
code at +32, stepping by 40 bytes. That path recursively
[cancels children](../RE-010-node115-exchange-spot-removal/)
before the parent. Repeated requests can encounter missing IDs.

## Implementation and validation

`Exchange::remove_spot_makers` in `src/exchange/src/spot_removal.rs`
shares reservation release, count, priority and unlink operations
with ordinary spot cancellation. The public single-order cancellation
keeps its error on a miss. The internal pass tolerates missing
orders. In `tests/spot_orders.rs` the protected pair, an unscheduled
peer with a child and a separate cancellation leave two live orders
and 2,000,000 held.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-maker-removal/verify.py`.
The interpreter starts at 0x23f2caa and stops at 0x23f2e20. The
1,040 passes match on 4,255 removals, including 1,028 using code
11. There were 2,171 arithmetic reports and all 19 mutation
controls changed the projection. The cases reuse the linked graphs
from the [perpetual removal corpus](../RE-010-node115-exchange-perp-removal/)
with a single spot owner and two price levels. They include
zero-sized slots, flag combinations outside the ordinary sizing
path, duplicate requests, hold underflow and conversion overflow.

The [spot removal fixture](../RE-010-node115-exchange-spot-removal/)
supplies slot and account maps, empty secondary storage, inactive
priority, allocation, copies, credited-token set and a description
marker. Sorted status IDs use a separate leaf. Compared fields are
finalizer order and codes, live level record bytes, quantities, user
count, hold and total, credited tokens, reports and every surviving
link. The target also checks owner and time in status records.
Raw comparisons remain under `work/exchange115/spot-maker-removal/`.
Timed callers, special order storage, overlapping ownership,
downstream events and rollback are outside the comparison.
No full-scope gate changed.
