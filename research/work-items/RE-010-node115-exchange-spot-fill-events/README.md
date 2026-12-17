# RE-010 · Deferred spot fills and the successful placement reply

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What does 0x23e88a0 append after [spot book execution](../RE-010-node115-exchange-spot-remainder/)
returns one or more fills?

## Observations

* 0x23e8e90 calls the book at 0x23f0a80. On the ordinary success
  path 0x23e94cd reads the fill pointer and length. 0x23e9520
  calls 0x22f09c0 with both optional selectors clear in this context.
  0x22f0a62 converts the 0x288-byte entries via 0x294ba70.
  0x294bb3a and 0x294bba1 visit the two 0x128-byte participants.
  At 0x294bc26 the shuffle immediate 0x4e swaps the price and
  pair index words at +0x250 and +0x258. The reply at 0x23e9b8f
  retains the input order of those words.
* 0x22f0b21 and 0x22f1373 give zero for selector zero. 0x22f0b32
  gives one for both selectors clear. 0x22f0dc3 emits tag six
  with these two bytes at +0x2b1 and +0x2b2. 0x22f0fdf and
  0x22f122f emit tag eight with byte +0x29a first zero then one.
  The price at +0x290 uses the fill price for the ordinary zero
  override. All three 712-byte records carry both sides, even
  when the ask is the taker. Trade and participant are inferred
  names for six and eight.
* 0x23e98c8 describes the original order including the original
  quantity. Two tag-three records follow the fills, with status
  zero then the signed minimum plus two marker. 0x23e9a93 calls
  0x24f2b90 to clone a ring of 48-byte entries, each with a
  20-byte key and its own ID vector. 0x2516463..0x251647f copy
  the key and initialize the new vector. Tag ten at 0x23e9b4c
  includes the pair index at +0x28 even for an empty ring.

## Reproduction and limits

`src/exchange/src/spot_fill_events.rs` joins the ordinary book,
fills, removals and placement result. The no-fill entry in
`spot_placement_events.rs` shares the status and rejection-ID paths.
`tests/spot_orders.rs` checks two live makers, an IOC remainder,
original size and a subsequent late rejection.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-fill-events/verify.py`.
The verifier follows 0x23e88a0 with the inner book call supplied.
All 1,010 projections match, including 3,009 fills and 2,458
removal groups. 290 inputs wrap the removal ring. All 19 controls
change the projections. In an initial negative control, changing
the asset store offset overwrote the length with seven. Case two
keeps the corrupted length in bounds. The first ring probe also
misplaced the key and vector and exceeded the allocation bound.

The fixtures use synthetic successful results, preallocated events,
ordinary context, no builder or optional settlement payload, sorted
unique group keys and controlled allocation and copy operations.
They compare the returned ID, client, rest byte, projected original
and event fills, flags, status, marker, asset and group contents.
Pointer values, spare capacity, inactive data and padding are omitted.
The Rust driver excludes the supplied call's own book events.
The original and rebuilt projections remain under
`work/exchange115/spot-fill-events/`. Linked trigger snapshots,
other event contexts, paired markets, downstream consumption and
whole-node equivalence are outside this comparison.
