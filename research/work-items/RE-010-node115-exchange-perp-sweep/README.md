# RE-010 · Perpetual sweep through ordered levels

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does the placement caller advance after [one maker](../RE-010-node115-exchange-perp-fill-size/)?
Rust scope is `src/exchange/src/{perp_sweep,perp_fill_size,lib}.rs`,
`src/node115-orderbook/src/matching.rs` and the exchange trading test.

## Observations

Inside 0x23ebea0, 0x23ece70 calls 0x262dea0 for the next opposing
level. Null ends the walk. 0x23ece8b compares the magnitude of the
signed key to the limit. Equality always crosses. The other branch
uses the incoming side byte at stack +0x90 to invert the direction.
0x23ecefd calls slot 0x64e5a70 (0x4488e00) with the level price,
once per crossing level. The [price check](../RE-010-node115-exchange-perp-match-entry/)
runs again even if the entrance used the same price.

0x23ecf13 takes the tagged head. 0x23ecf2b bounds the index for the
0x110-byte slab. 0x23ecf75 calls 0x23f5460 with this maker and the
current taker. Each ordinary fill reaches 0x44859a0 via 0x23ed1bb and
the size update at 0x23ed233. Subsequent makers see the updated
accounts and remaining lots. 0x23ed8e9 tests the taker result against
signed MIN + 27. On success with lots remaining, 0x23ed90c reads
the next option at slot +0x10/+0x18. End of queue returns to the
level iterator. Makers with zero size remain linked until the caller
consumes the outcome lists.

The remainder flag at stack +0x200 starts set for non-immediate
orders here. Exhausting the incoming size clears it at 0x23ed9ae.
Running out of crossing prices preserves it. A price failure at
0x23ee372 with no prior fills returns signed MIN + 19 at 0x23ee4f4.
With prior fills 0x23ee381 clears the flag and retains the fills.
A taker failure at 0x23ed976 propagates its original tag on an empty
fill vector. With fills, a nonempty remainder can advance to the next
level at 0x23ed99f. The observed clipped fills exhausted that remainder.

## Checks and scope

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-sweep/verify.py`.
The offline interpreter starts at 0x23ece68. It follows 447 cases with
464 level gates and 694 maker visits. The projections compare 324
successes (262 fills), 69 price errors and 54 capacity errors. For
successes the projection covers the flag, remaining and traded lots,
last price, total size, two users' cash and position sizes, every
maker size, fill count and ordered status and cancellation IDs and codes.
Failures compare the tag only. The trace adds gate counts and visited
maker IDs. The records include 15 detected byte mutations. Inputs,
traces and both raw projections remain under ignored work/exchange115/perp-sweep.

The fixture forces entry for empty and non-crossing controls, supplies
sorted level pointers, band answers, zero fees, no retry mode, bounded
storage, ID lists and the same account/helper assumptions as the
[position replay](../RE-010-node115-exchange-perp-fill-positions/).
It skips 0x23ed27a..0x23ed5d3 with maker and book pointers restored.
It stops before final removal, resting risk and insertion. Nonzero fee
collection, special retries, preset IDs, growth, malformed links,
rollback and end-to-end equivalence remain open. No node process ran.
