# RE-010 · Spot settlement at 0x3c0c8b0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What happens to an already reserved pair of orders when 0x23f2089,
0x5907396 or 0x590f0f6 calls slot 0x64e5b00 with a 0x288-byte fill?

## Target observations

* 0x3c0c926 computes the base amount via 0x3c479c0. The quote
  product at 0x3c0c941 must also fit u64. 0x3876d40 walks two
  0x128-byte records. 0x3c0cc51 looks up the user. 0x3c0cd7f
  compares **total** to the spend, quote for bid and base for ask.
  Product overflow or a short total exits without writes.
* At 0x3c0d096 class two bypasses the [quote](../RE-010-node115-exchange-spot-fees/)
  and writes zero amounts. Otherwise 0x3c0d1e3 uses +0x268 as the
  amount and compares +0x284 to the current side for the taker flag.
  Both sides are processed in bid, ask order.
* 0x3c0d3c8 calls 0x3d4e560. The bid's fee and the ask's rebate
  are converted from quote to base by the product with wei per lot
  divided by the trade price, using unsigned 128-bit arithmetic.
  The ask fee and bid rebate stay in quote. The first two pool
  words collect fees. The last two collect rebates plus referral,
  builder and trial amounts indexed by side. The return flags
  indicate nonzero **raw** amounts, even when conversion yields zero.
* 0x3c0d3e7 reduces the incoming amount. A rebate goes to the
  spent token first. The credit helper at 0x3c0d431 or 0x3c0d594
  also records the token in the user's credited set. 0x3c0d5c8
  subtracts the gross spend from total. 0x3c0d5d8 reduces the hold,
  reporting and flooring at zero on underflow. Entry notional is
  untouched by this routine.
* At 0x3c0d6b9 a negative net fee draws down the existing token
  pool and reports a deficit. Otherwise 0x3d4e900 checks token
  +0x142 for an address at +0x143. Membership in the quote table
  forces a zero payment. Other tokens take +0x118 divided by
  100,000, returning zero if the rate exceeds 1.01. Multiply the
  net by the rate in binary64 then truncate to u64. A present
  recipient receives a balance and credited-set entry even at zero.
  Recipient credit and collection saturate. Case 11 splits four
  base units evenly and leaves all 50 quote units in collection.

## Implementation and evidence

`src/exchange/src/spot_settlement.rs` implements `settle_spot_fill`
with the tracker, account balances and fee pools. It supplies the
raw side byte to the existing clearinghouse accumulator. Its
`is_bid` field takes true for an **ask** in this caller. The
`builder_fee` field at +0x70 carries the trial amount and the
secondary field at +0x40 carries the builder payment. Deployer
terms live on SpotOrderState. Tests cover checks before writes,
balance creation, signed net deficits, hold underflow, and entry
notional preservation.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-settlement/verify.py`.
All 1,806 rows agree including 1,326 settlements, 480 early exits,
83 base and 51 quote deficits, and 964 cases with arithmetic reports.
28 single-byte changes alter outputs. The first class mutation was
masked by a zero multiplier. A 1.5 multiplier distinguishes it.
The pool-add mutation first used deficit case 23 and now uses 17.

The replay follows the complete FDE, both quote paths, conversions
and deployer calculations. Hash table, balance and pool access,
memory copies, diagnostics and credited-set calls use models.
Projection order is pool access mask, credit mask, deficit mask,
arithmetic reports, four users' two totals and holds, two pool
balances, then both fee records. Unreachable rows, empty options,
pointers and unused bytes are excluded. Input balance tables are
small rings and the quote table uses both ring and tree layouts.
Raw files stay in `work/exchange115/spot-settlement/`.

Scope assumes distinct users and tokens, positive price and size,
a consistent notional and empty builder share lists. Corrupt
metadata and fatal user arithmetic are represented by local errors.
No unwind behavior or rollback is inferred. Construction, taker
reservation, subsequent book updates and outer events are separate.
No full-scope acceptance gate is changed.
