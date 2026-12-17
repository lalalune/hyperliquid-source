# RE-010 · Spot maker outcomes and remaining lots

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does the caller apply [one fill](../RE-010-node115-exchange-spot-fill/)
and select which maker events to enqueue?

## Target observations

* 0x23f155d initializes the optional collection at stack +0x120
  to absent. 0x23f1612 takes book +0x118 for the total. The
  timed counterparts use stack +0xf0 and the same book offset.
* 0x23f20ba subtracts the fill at stack +0x14d0 from slot +0xe0.
  0x23f20f0 calls 0x25da200 with the spot asset at +0x14c8.
  The two timed calls at 0x59073fe and 0x590f15e use 0x5192240.
  An equal size returns immediately. Otherwise the slot changes
  and a 712-byte record is appended. Its first two words are
  two. The next five are old size, new size, price, asset and ID,
  followed by the address and side.
* Book and level totals each subtract the old size and add the
  replacement. Level +0x70 underflow reports once and finishes
  at the replacement size. The timed helper also writes zero
  at 0x5192361 before storing the replacement. This extra
  instruction shifts two mutation sites by eight bytes.
* 0x23f20fd and 0x23f2126 subtract from the incoming remainder and
  add to total traded. The former starts from the already clipped
  quantity. Both operations saturate independently.
* With a fill and a final maker size of zero, 0x23f2567 appends
  status zero. 0x23f257f sets book +0x108 to the trade price.
  0x23f25c2 copies all 0x288 bytes of the fill. The fill and
  no-fill arms both select table 0x5ec7c0. Timed tables 0x936f04
  and 0x936f4c give the same outcomes.

| Byte | Direct destination | Result |
|---|---|---|
| 0 | 0x23f25ea | status 2 |
| 1 | 0x23f2674 | cancellation 10 |
| 2 | 0x23f26ed | cancellation 9 |
| 3 | 0x23f27ec | no additional record |

The first three append the ID to a separate per-user list at
0x23f27e1. A completed order is still linked at 0x23f27ec.

## Implementation and validation

`src/exchange/src/spot_fill_size.rs` connects sizing and settlement
to the existing slot update. `perp_fill_size.rs` shares the quantity
arithmetic and outcomes with separate record routes. The integration
test in `src/exchange/tests/spot_orders.rs` checks a self-trade, a
clipped fill and a subsequent exact fill before unlink.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-fill-size/verify.py`.
Reusing the [perpetual quantity corpus](../RE-010-node115-exchange-perp-fill-size/)
gives 2,410 matches per caller, including 1,682 fills and synthetic
combinations unreachable through ordinary spot sizing. All 51 byte
mutations change results. The replay checks a non-null level,
both totals, quantities, last price, fill copy, 77 initialized prefix
bytes, status and cancellation fields, queued ID and diagnostic
count. It models memory copies, logging and per-user vector access
with spare capacity. Raw files stay in `work/exchange115/spot-fill-size/`.

Entry is after the fill copy or at the no-fill dispatch. An active
optional collection, allocator growth, padding, subsequent traversal
and removal are outside this check. Full-scope gates stay open.
