# RE-010 · Appending a perpetual remainder

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

After the [resting reservation](../RE-010-node115-exchange-perp-rest-risk/),
which size and links enter the live book? This packet covers
`src/exchange/src/perp_append.rs`, the exchange trading test and
`src/node115-orderbook/src/{matching,priority_level}.rs`. The book
now uses its existing priority queue on each side and tracks the
priority key for removal. Both insertion paths share the same slab.

## Target observations

1. Inside 0x23ebea0, 0x23ee035 starts after the successful risk
   call. Stack +0x8d0 holds the future 0x110-byte slot. The stores
   at 0x23ee1e8 and 0x23ee1f8 take RBP (remaining lots) to +0xe0
   and stack +0xa0 (requested lots) to +0xe8. The latter feeds
   [release](../RE-010-node115-exchange-perp-release/). Price and
   timestamp occupy +0xb0 and +0xb8. The bid option is at +0xd8,
   ID at +0xf0 and owner at +0xf8.
2. At 0x23ee281 the side map gets the signed key. 0x23ee8fd calls
   0x23fea20 on the selected level. This replay uses fresh entries
   at the same instant. With no bid, 0x23ee9ca appends at the tail
   and 0x23ee9d2 initializes an absent cursor. With a bid the bound
   at 0x23ee91c is exclusive. 0x2dbd590 uses 0x24c4910 to partition
   the flat priority map. 0x24c4a33..0x24c4a4c compares IDs when bids
   match, and reverses the priority comparison. 0x262dc90 returns
   the first successor in descending bid and ascending ID order.
   The fallback at 0x23ee9ed takes the cursor. 0x23eea45 inserts
   before that slot or appends if there is no successor.
3. Both sites call 0x23cd2d0. The size at +0xe0 increments the book
   total first, then the level total after linking. Both saturate
   with separate diagnostics. The 696-byte record contains tag 2,
   a successor option, live quantity, price, asset, ID, owner and
   side. The payload at +16 is meaningful only with a successor.
   A free slot is reused through 0x23cd578. 0x23cd54c, 0x23cd568,
   0x23cd5b8 and 0x23cd5f7 repair neighboring links or endpoints.
4. 0x23eea6a and 0x23eeaba update the priority map and ring.
   0x23eead7 submits the ID and slot. 0x23eeb2a optionally submits
   the client ID. The user's set gets the slot at 0x23eeb94.
   0x23eebce calls 0x23fcb20, which increments account +0x20 with
   unsigned saturation. Reduce-only also submits the ID at 0x23eec37.

## Verification

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-append/verify.py`.
There are 626 sequences, 3,463 insertions, 2,275 priority entries,
1,655 insertions before another slot and 599 free-slot reuses.
There are 1,706 client IDs and 840 saturation diagnostics. The
comparisons include link indices, priority, size pair, timestamp,
client lookup, reduce-only flag, counter, totals, level count,
diagnostic count and initialized level-event fields. The set hook is
compared with presence and count in the Rust book. The reduce-only
submission is compared with the record flag. The separate secondary
index structures remain outside this projection. The test also
removes priority and cursor orders before further insertions.
The saved records include 23 detected mutations.

On the initial run 147 sequences disagreed. The synthetic output
vector and priority ring were only 4,096 bytes apart. The sixth
696-byte record extended into the ring and later records overwrote
more of it. Increasing the region spacing to 12,288 bytes preserved
the input and Rust hashes. The corrected replay matches the original
Rust output. `first-hashes.txt` records the initial files,
`negative.tsv` retains the first example and ignored work/exchange115/perp-append
holds the full initial target, differing pairs and corrected outputs.

The static interpreter starts at 0x23ee035 and stops at 0x23eec5e.
The common decoder rejected scalar predicate 5 at 0x23feb23.
The local replay binds the exact five bytes there and at 0x23feb30
and evaluates the two low-lane comparisons without changing the shared
tool. The floating helper is supplied the integral 120,000 ms result.
Allocation growth, full side-map insertion, ID and account map helpers,
clock expiry, tree promotion, the special +0x68 tag 10, subsequent
reduce-only processing and rollback remain outside this work. No
captured process ran. All synthetic quantities beyond admission bounds
are arithmetic controls only.
