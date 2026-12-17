# RE-010 · Reduce-only queues after perpetual placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What happens when several resting reductions compete for a smaller position?
This follows the [affected users](../RE-010-node115-exchange-perp-fill-effects/)
through the first reconciliation pass. Implementation lives in
`src/exchange/src/{perp_reduce_queue,perp_remainder,perp_fill_size,lib}.rs`,
`src/node115-orderbook/src/matching.rs` and `src/exchange/tests/trading.rs`.

## Observations

* The successful append at 0x23ee035 puts tag 1 and remaining lots
  in stack +0x7b0/+0x7b8. Via +0x3b8/+0x3c0 those become +0x20/+0x28
  of the 0x110-byte slab slot at +0x8d0. The original size at slot
  +0xe8 remains separate. 0x23eec37 calls 0x24c4420 to append the ID
  to the owner's deque, wrapping the sum of head and old length.
* After the owner's lookup at 0x23ef1f8, 0x23ef34c calls 0x2346ea0
  over both slices. 0x2427bc0 and the inlined loops look up each ID.
  A missing ID, a slab index at or past length, or tag 2 is discarded
  without a cancellation. A zero position or a side unequal to the
  positive-position bit sends the ID to the cancellation vector.
  The filtered deque replaces the original at 0x23ef385.
* 0x23ef52f reads the signed position again. The unsigned magnitude
  bounds each live size, together with the optional +0x28 quantity.
  0x23ef6d6 calls [0x25da3e0](../RE-010-node115-exchange-perp-fill-size/).
  Changes replace book and level totals, leaving the last trade untouched.
  At 0x23ef6e5 the updated sizes accumulate with unsigned saturation.
* 0x23ef7a7 subtracts the final position magnitude. If excess remains,
  the **oldest** order is considered first, independently of price.
  At 0x23ef8a8 a size less than or equal to excess is removed from the
  queue and added to the cancellation vector. A larger size is reduced
  by the excess through 0x23ef9af and the loop ends. Whole cancellations
  are still on the book at this point. 0x23efa04 requests recursive
  cancellation with code 10 in vector order, after all replacements.

## Reproduction and limits

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-reduce-queue/verify.py`.
The static x86 evaluator calls 0x24c4420 with spare capacity and
interprets 0x23ef1fd through the join at 0x23efa0b, including the real
ID probes, flat price searches, filter and replacement helper. One
fixture supplies one resolved owner bucket, DEX and position. Hooks
provide storage, copies, diagnostic counts, the 0x156 marker and the
position result, checking asset, house and address. The recursive call
is observed at its argument boundary. No node process runs.

Rust and the evaluator agree across 1,060 queues containing 5,814 IDs.
Cases include wrapped storage, missing and vacant entries, both sides,
zero and extreme signed positions, equal excess, absent and zero caps,
multiple price levels and overflowing sums. Compared fields are live
sizes, total and per-level sizes, last price, diagnostic count, surviving
FIFO, cancellation IDs/codes and the first 77 defined bytes per 696-byte
replacement. Inactive storage, padding and allocator state are excluded.
An initial harness reservation of one page for records was too small
for the six-order saturation case. The replay reserves three pages,
checks every copy and uses disjoint queue storage. All 18 single-byte
mutations in records.json change a compared result.

The integrated ordinary-limit test places two 200-lot reductions against
a 300-lot short, observes the first contract to 100 with its original
reservation, then submits an omitted-size order. IDs 103 and 104 are
canceled in sequence and their original reservations are released. The
remaining 300 lots then trade. Rust removes obsolete queue entries on
unlink and keeps the slot cap beside the ID. That representation assumes
unique live IDs, valid ownership and stable positions throughout a pass.
The replay does not prove corrupt-owner handling, tree-backed price levels,
or the separate per-owner order map at 0x23efa2b. See the
[removal](../RE-010-node115-exchange-perp-removal/) and
[release](../RE-010-node115-exchange-perp-release/) packets for downstream
boundaries. No whole-function or milestone claim.
