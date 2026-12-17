# RE-010 · Crossing spot orders through 0x23f208f

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does the matcher turn a selected resting order into a priced fill and
which reservations are live when settlement returns?

## Target observations

* Starting at 0x23f1759, 0x5906a87 or 0x590e7e7, the
  [sizing pass](../RE-010-node115-exchange-spot-match-size/) can
  return a fill alongside a taker error. No fill uses tag two.
  0x23f1c1b orders the participant addresses by bid, ask.
* 0x23f1d9f and 0x23f1dbc call 0x22efa60. The two timed paths
  call 0x50bd800 and 0x50be510 respectively. 0x22efacc and
  0x22efb1f read base and quote totals into +8 and +16 before
  reservation. 0x22efb28 compares the side against slab +0xd2.
  The maker contributes its OID at +0xf0, optional client ID at
  +0xc1 and builder at +0x78. Output offsets are +0xf8, +0x114,
  +0xc0 with the user at +0x100.
* Only the taker enters 0x22efba2 for positive priority. Even
  conversion failure leaves the +0x28 option present with zero
  at +0x30. A unit test originally expected 90,000 with a
  two-place scale. Cases 22 and 23 resolve this to 9,000 at two
  and 90,000 at three in each path.
* 0x23f1e26 checks price times size against the signed maximum,
  excluding equality. Fill offsets +0x250, +0x258, +0x260, +0x268
  contain price, asset, size and product. +0x278 contains the
  12-byte time and +0x284 the taker side.
* 0x23f2029 converts the size for the opposite side of the maker
  and 0x23f205a reserves that spend. 0x23f2089 calls
  [settlement](../RE-010-node115-exchange-spot-settlement/).
  A short maker total in case 13 leaves both the taker hold and
  the fill intact at 0x23f208f.

## Implementation and evidence

`Exchange::match_spot_maker` in `src/exchange/src/spot_fill.rs`
uses the existing sizing, priority, reservation and settlement
routines. The caller provides the selected maker, builders, clock,
accounts and fee mode. Tests in `src/exchange/tests/spot_orders.rs`
exercise pre-trade snapshots, partial execution and priority.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-fill/verify.py`.
All three paths agree with Rust for 1,064 inputs each, including
803 fills per path, 220 with a taker shortfall. All 42 byte
changes alter projections. The first release build crashed inside
LLVM compiling global_vote. The retry with a 16 MiB compiler thread
stack passed all tests. Both logs remain under `work/exchange115/`.

The interpreter stops on the no-fill result, fatal product or
reservation exit, or upon return from settlement at 0x23f208f,
0x590739c or 0x590f0fc. It compares the size decision, active fill
fields and the settlement projection. Inactive payloads, pointer
values and unused bytes are excluded. Raw files stay under
`work/exchange115/spot-fill/`. Lookup, diagnostics, memory copies
and settlement table operations use models. The fixtures use a
default fee lookup and empty builder shares. Fatal exits map to
local errors. No inference about rollback, book mutations, retry
or outer events is made here. Full-scope gates stay open.
