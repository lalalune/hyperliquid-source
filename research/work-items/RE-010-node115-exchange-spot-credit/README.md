# RE-010 · Deferred spot fee credit and volume

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which writes from the participant at 0x241abca affect subsequent orders?

## Observed contracts

The [consumer](../RE-010-node115-exchange-spot-consumer/) supplies
the price-first copy to 0x3c10000. The
[caller](../fees-credit-caller-115/) and
[distribution](../fees-credit-distribution-115/) packets establish
the individual arithmetic and map operations. This replay follows
the native calls through distribution, split payouts, price scaling
and mode selection, then compares the complete selected ledger rows.

* 0x3c10056..0x3c102c0 test the quote key. Zero or membership at
  +0x350 uses price times lots and the quote conversion. Failed
  conversion or a result at least 0x028f5c28f5c28f5c keeps the
  unscaled product. Otherwise the set at +0x338 can supply the base
  price path. A product at least signed maximum becomes zero.
* The mode at 0x3d4e450 uses membership of the base in the quote
  table first, reducing the amount by five. A fixed or reverse
  indexed base otherwise uses the binary64 multiplier at +0x1c8.
  0x3c10442 starts conversion of both amounts to millionths.
* The participant fee option starts at +0x38. On a present row
  0x3c10847 and 0x3c10951 credit the first word of the 48-byte
  per-quote cell in the tracker user's +0xa0 table. The other
  participant comes first only for classified bases where gross
  less the referral exceeds the builder amount. Equality credits
  neither there. 0x3c10bc9 still distributes the fee record.
  The +0x70 word of that record is the trial amount established
  by [settlement](../RE-010-node115-exchange-spot-settlement/).
* On ordinary pairs the spot-user totals at +0x40 and +0x48
  advance even when the fee option is absent. Positive scaled
  millionths also update a pair of words by the date at fill +0x278.
  The index is one for a match between participant and taker bytes.
  0x3c11042 selects only the ask for ordinary market totals.
  Classified bases apply the strict payout test again for user
  and market totals. Cases 5 and 6 differ by one unit of gross.
  The latter credits both users 12 scaled and 8 raw millionths.

## Implementation and verification

`src/exchange/src/spot_credit.rs` applies the ledger and volume
changes, sharing the tracker first word with the referral projection
and the spot total with the open-order cap. When seeding both views
use matching first words. The referral view supplies an existing
value on a credit. Missing daily lanes are left absent for zero
scaled volume. SpotOrderState carries the two pricing sets and date
maps. The ordinary single-book path now processes the event list
before notifying its observer. The observer receives the original
records for inspection, with their writes already applied.

`src/exchange/tests/spot_orders.rs` crosses a bid with a builder ask.
The resulting volume moves the buyer from 499,999,000 to 500,000,000
and permits a 1,001st resting order. The split pays 25,000 to the
share address and 75,000 to the builder. The observer sees the new
cost basis and the referral row increase from 12 to 1,012.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-credit/verify.py`.
All 1,882 projections match, including 878 with arithmetic reports.
40 instruction mutations change results. Each projection includes
five map presence masks, report order, six primary and secondary
cells, both spot-user totals, both date pairs and the market total.
The reserved +0x10 word is checked on the target. Raw files are
under `work/exchange115/spot-credit/spot.{inputs,target,rust}`.
See `records.json` for call sites, hashes and controls and
`validation.txt` for local checks.

Account and map resolution, split allocation, copying and overflow
reporting are checked contracts. Fixtures supply the participant
records directly. The preceding outcome charge at 0x3c0e500, larger
reverse tables, caller-to-helper layout equivalence beyond the
projected fields, malformed metadata and allocator failures remain
separate. The placement test exercises reconstructed Rust. No
whole-node equivalence or gate change.
