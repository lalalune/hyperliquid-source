# RE-010 · Priority on perpetual fills and ordinary batch execution

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which size and side contribute to the [placement collector](../RE-010-node115-exchange-placement-results/)?
The change covers `src/exchange/src/{perp_fill_priority,resting_priority,lib}.rs`
and `src/exchange/tests/trading.rs`. The checked ordinary limit path
now connects the placement account guard to the live sweep and returns
both the group replies and per-row execution or rejection records.

## Observed in the binary

* At 0x23f5875..0x23f58ec the fill builder saves asset, executed lots,
  match price and the incoming priority option at +0x118, +0x120,
  +0x128 and +0x138. 0x23f5aa2 and 0x23f5ac1 pass pointers to the
  same inputs into 0x22efec0, first with index 0 then 1.
* 0x22eff3e compares the index to the maker side. A maker bypasses
  the priority calculation. On the opposite side 0x22eff76 reads
  the incoming option. If present 0x22effa3 calls 0x2bc0050 with
  the bid, global asset, match price, executed lots and exchange.
  The [resting lookup](../RE-010-node115-exchange-resting-priority/)
  calls the same helper with live order fields at 0x2c2e18b.
* 0x22effa8 checks the returned status against 0x1a2. Success takes
  the qword at +8. Failure reaches 0x22f00c9 and clears the amount.
  Both set the tag to one at 0x22f00d0. The pair goes to side +0x20
  and +0x28 at 0x22f024d and 0x22f0251. Absent priority leaves tag
  zero. Bid and ask occupy separate 0x120-byte sides of the fill.
  The taker byte +0x274 selects which contribution to count.
* After [remainder handling](../RE-010-node115-exchange-perp-remainder/),
  0x23f017d..0x23f01db copies the client ID, fill vector, order ID
  and resting flag for ordinary orders. The [group debit](../RE-010-node115-exchange-priority-debit/)
  uses the sum of those selected contributions plus any applicable
  resting charges.

## Reproduction and limits

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-fill-priority/verify.py`
from the root with the offline Rust cache. The verifier binds the
calls, FDE hashes and slots, and extends the [fill builder replay](../RE-010-node115-exchange-perp-fill-margin/)
through the charge helper, token conversions and final margin decision.
The fixtures supply ample credit and capacity, flat or wrapped price
maps or a one-leaf tree, and fresh sides. Tracker lookup, disposal and
memory copy use the replay's local contracts. Raw input, target and Rust
output are under `work/exchange115/perp-fill-priority/`.

1,308 fill records matched by asset, lots, notional, side selector and
both optional charges. Of these, 165 omitted the bid and 518 converted
successfully. 339 had status 0xb6, 212 had 0x10a and 74 had 0x6d.
All three failures produced present zero. Unused amount words are
projected to zero. No rounding tolerance. The driver supplies the
executed minimum of the two sizes. All 14 byte changes were detected.

The Rust integration test starts with two raw maker rows at 4.9 and 5.
A bid of 1,000,000 accompanies two IOC buys. The first buys 2 units
at 5 of the requested 3. The second rejects with status 23. The
collector reports the first fill and debits 10,000,000 once, preserving
the lower bid. This is a composed Rust check, with independent checks
on the binary boundaries above. In particular the charge projection
uses unchanged token prices at collection. The test does not provide
continuous binary replay of the batch, full event serialization,
post-fill reduce-only reconciliation, linked triggers or special modes.
No acceptance gate changed.
