# RE-010 · Draining the spot placement queue

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which records cause a fee operation and when is the old entry value visible?

## Observations

* The ordinary book caller at 0x22e9c53, paired caller at 0x2c23222
  and modify caller at 0x2c27f42 reach 0x241a3c0. The callee moves the
  vector out, writing (0,8,0) before the empty check. Each record is
  712 bytes, including an eight-byte tag.
* Tag eight selects the address at participant +0x100 using the side
  at record +0x29a. The 0x128-byte participant blocks precede asset,
  price, lots and quote notional. 0x3c0f670 checks the fixed token set
  and then the reverse index. A hit in either invokes 0x3c0e500 with
  the exchange mode at +0xb9a. Even a missing indexed outcome row
  permits this call. It precedes the test of the shared price.
* A nonzero shared price enters the copy loop. 0x296cfa0 copies both
  participants. The first word of the resulting first participant is
  one on these ordinary paths. 0x241ab56..0x241ab63 put price before
  asset for the call to 0x3c10000. The separate price at record +0x290
  can differ. It reaches the release call without controlling fees.
* The [snapshot and update](../RE-010-node115-exchange-spot-cost-basis/)
  then run, including for a zero price. Release at 0x241ae83 sees the
  previous base entry at +0x290 of the converted payload, the extra
  price at +0x298 and side at +0x2a2. Its tag is one. The level, status
  marker and trade tags remain 2, 3 and 6. Collection 10 becomes 9.
  0x282bee0 and 0x2824790 release nested storage and the drained vector.

## Reconstruction and replay

`src/exchange/src/spot_consumer.rs` consumes pending events once,
leaving the placement reply and fills intact. The caller supplies the
two fee operations. The test in `src/exchange/tests/spot_orders.rs`
crosses makers 501 and 502 with bid 503. The second bid event observes
the first 1,000,000,000 of basis. A second drain invokes no callbacks.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-consumer/verify.py`.
819 vectors match over 5,498 releases, 2,121 outcome calls and 2,815
fee-credit calls. 25 byte mutations change the comparisons. The raw
projections are in `work/exchange115/spot-consumer/spot.{inputs,target,rust}`.
`records.json` binds functions, tables, call sites, digests and controls.
`validation.txt` includes the offline build and related replays.

The interpreter runs the loop, classification for fixed and one-row
tables, participant copies, both cost-basis helpers and release code.
Map operations use the preceding packet's contracts. Deallocation is
checked against each owned allocation, including three nested vectors
in a wrapped ring. Synthetic fee hooks add 19 and 7 to the selected
basis to expose ordering. These increments exist only in the test.
The corpus includes empty queues, repeated and reordered participants,
aliased addresses and differing prices. Only the status end marker
is byte-replayed for tag three. Full status drops, populated fee
vectors, nonordinary participants, fee bodies, full paired or modify
execution, allocator and unwind paths remain separate. No gate change.
