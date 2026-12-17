# RE-010 · Ordinary spot batch through account restoration

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which changes from one ordinary spot placement are visible to
the next row and to the caller?

## Call path and state

* 0x2c294d2 calls 0x2d40ae0 on the 56-byte input rows. A halted
  quote reaches 0x22e7fb7, status 0x75. Successful preparation
  produces 72-byte rows. The collector wrapper at 0x2c29611 is
  0x231bad0, which calls 0x2703da0 at 0x231bbb5.
* 0x270403f..0x2704057 build the first extra vector as (0,8,0).
  0x2704063 stores the builder option separately. 0x27040d3
  calls 0x2c6b3b0. A pair absent from the placement index with
  quote zero returns 0x66 after incrementing attempts. It skips
  the account and book. The next row keeps its original index.
* On admission, 0x2c6b675 reaches 0x22e7ad0. Shortfall processing
  at 0x22e7b0d precedes 0x22e7b17. The present empty vector
  continues to 0x2bb2ec0 even with the builder absent.
  0x2c3b470 increments depth at 0x2c3b6de on the direct path.
  The consumer at 0x22e9c53 sees the updated hold, incremented
  attempt count and the preceding success count. The latter
  advances only on return to the outer gate with 0x1a2.
* Case zero starts at ID 777 with 999 open orders. A small bid
  consumes 777. Pair one fails before allocating. The third
  row rests with 778 and holds 1,000,000,000. The final bid
  reaches the cap and reports 780 after the inner allocation.
  Case one uses the ask conversion and holds 20,000,000,000.
  Case three exercises saturation of both counters and depth.

## Rust and replay

`src/exchange/src/spot_batch.rs` links the existing preparation,
account, [ordinary book](../RE-010-node115-exchange-spot-book-replies/),
adjusted settlement, reply collection and group debit. The caller
supplies the live ledger, risk queries, builder state, diagnostic
sinks for arithmetic and the deferred-event operation.
`tests/spot_orders.rs` checks a two-row adjusted ask. A failure
after restoration turns off borrowing, restricts the user and
leaves the next request on the ordinary account path.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-batch/verify.py`.
All 460 batches match, including 1,579 submitted rows. The initial
collector-only replay disagreed with Rust on 36 halted batches.
Adding actual preparation eliminated the discrepancy. The initial
growth stop at 0x59636cb uses slot 0x64df588. The replay supplies
in-place growth from four to eight rows. 424 batches reach the
collector with 1,439 rows. There are 255 gate rejections, 1,106
book errors and 78 successful rests. All 21 mutations change the
projection. A fixed-classification mutation at 0x23f12b5 was inert
on ordinary pairs and is excluded. The replacement changes the
post-only rejection at 0x23f0fe1.

The replay transfers the actual prepared rows between separately
initialized layouts at the two observed calls. It interprets the
collector through the book with feature 50, borrow and shortfall
disabled, direct accounts, no builders, no positive bid and at
most one new level per batch. It supplies clock, allocation,
copy and destruction contracts, the same level and user-index
hooks as the placement replay, and the deferred consumer. It checks
the indices, present extra vectors and planning visits against the
ordinary contract. The live comparison covers depth, attempts,
successes, statuses, IDs, holds at consumption, final count, next
ID, reply fields and aggregate. Pointer and inactive data are
excluded. Raw projections remain under `work/exchange115/spot-batch/`.
The adjusted reset has independent component and Rust tests.
The paired scan, full consumer, complete live risk model, timed
variants and whole-node equivalence remain open.
