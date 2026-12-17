# RE-010 · Spot price levels and FIFO traversal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

When does an ordinary incoming spot order continue to another
[maker](../RE-010-node115-exchange-spot-fill-size/), retain a
partial execution, or leave a remainder for resting checks?

## Observed control flow

0x23f0f68 selects table 0x5ec7ac. Tags 1, 3 and 4 set AL to
one on a crossing order. Tags 0 and 2 reach the zero case when
admitted. 0x23f153f inverts this byte for the initial rest flag
stored at stack +0x1d0. The fixtures start just before inversion.

0x23f1605 calls 0x2d55a60. The resulting iterator feeds 0x262dea0
at 0x23f16cc. 0x23f16e2 takes the absolute price key. Equality
crosses for either side. Otherwise a bid requires a lower price
and an ask a higher one. 0x23f174b calls 0x3c0fe80 for each
crossing level before the head at +0/+8 is read. 0x23f1777
bounds the slot index and 0x23f1792 rejects tag two.

0x23f27f1 compares the incoming result against signed minimum
plus 27. On success with lots left, 0x23f2818 reads the next
index from slot +0x18, selected by the option at +0x10. The
next maker sees the updated balances, holds and remaining lots.
Exhausting the queue returns to the price iterator. Exhausting
the incoming quantity clears the rest flag at 0x23f2a3d.

0x23f2a02 propagates a capacity error on an empty fill vector.
After a fill it preserves execution and tests the clipped remainder
at 0x23f2a2e. A failed price check at 0x23f33e4 with no fills
returns signed minimum plus 19. With prior fills it clears the
rest flag and exits successfully. Case 2 fills 17 lots at the first
two prices, then fails at 140,000,000. Five lots remain and none
may rest. An ordinary limit stop preserves the initial flag.

## Implementation and evidence

`Exchange::sweep_spot_levels` in `src/exchange/src/spot_sweep.rs`
uses the book's FIFO links and the existing account and maker paths.
`tests/spot_orders.rs` exercises decreasing maker IDs at a shared
price, partial success, capacity exhaustion and a noncrossing level.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-sweep/verify.py`.
Each of the three paths matches Rust for 500 sequences, with 462
price checks, 702 maker visits, 391 successes, 263 fills, 66
capacity errors and 43 price errors. 136 successful passes retain
the rest flag. All 36 one-byte edits change the projection.

The replay starts at 0x23f153b, 0x5906871 or 0x590e5d1. It follows
the actual ring, wrapped ring and single-leaf tree iterators, price
checks, maker lookup, sizing, fee quotes, reservation, settlement,
quantity writes and outcome queues. Raw inputs, visit traces and
outputs stay in `work/exchange115/spot-sweep/`. The comparison
covers both users' balances and holds, both pools and error tags.
Successful returns also compare the rest flag, remaining and traded
lots, last price, book and level totals, every maker size, ordered
fills with taker snapshots, statuses, cancellations and queued IDs.

The models for account lookup, diagnostics and memory copies come
from the [fill replay](../RE-010-node115-exchange-spot-fill/).
The fixture supplies allocated vectors, per-user ID storage, two
accounts, ordinary fee rates, no builders and no preset ID. It
permits forced entry for empty and noncrossing controls. The stop
precedes deferred removal, resting checks and event delivery.
Corrupt links, allocation, rollback and full equivalence remain open.
