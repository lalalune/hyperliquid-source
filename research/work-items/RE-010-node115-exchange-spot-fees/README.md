# RE-010 · Spot quote amounts and recipients

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does 0x3c11de0 turn the [sizing requests](../RE-010-node115-exchange-spot-match-size/)
and the ordinary settlement call at 0x3c0d1e3 into a fee record?

## Trace

* 0x3d4e450 reads the base token. Membership in the quote table at
  exchange +0x378 gives class 1 regardless of halt state. Otherwise
  any nonzero 0x3c07600 result gives 2, including a fixed set hit
  or a mapping with a missing outcome. Remaining pairs have class 0.
  The second lookup at 0x3c11e5e independently retrieves the outcome
  double at row +0x70 through the reverse index, defaulting to zero.
* 0x3c11fcb passes the class and these doubles to 0x3c16680.
  0x3c1674c looks up an override. Spot taker and maker rates are
  +0x18 and +0x20 in the override and +0x78 and +0x80 in the tracker.
  The two constant addresses of repeated FE or FF bytes get zero.
  Trial rates before the override are at +0x60 and +0x68.
* Class 0 uses the signed rate. Class 1 divides by five. Class 2
  floors it at zero then multiplies by exchange +0x248. The two
  components are this product times the outcome double and times
  the greater of that double and one. Both components receive the
  referral discount when neither is negative. 0x3c169ed adds them
  before multiplication and truncation. 0x3c16ae9 and 0x3c17122
  divide the first component by the total to split the remaining
  integer fee, with zero fraction for zero total.
* Trial bids take 0x3c16f5d and use the old rate. 0x3c16ad9 bypasses
  the trial difference, builder and referral **payouts** on every
  bid. On asks 0x3c16a84 uses the positive difference between the
  old and current rates for the trial debit. The explicit builder
  charge at 0x3c16b85 divides by 100,000 before multiplying. A
  positive 0x3c154d0 stake reward displaces the referrer. Otherwise
  0x3c15810 applies to an eligible positive fee. In cases 4 and 5
  the same trial, referral and builder give an ask debit of 5,374
  with 1,492 to the builder and a bid debit of 4,375 with no builder.

## Rust scope

`src/exchange/src/spot_fees.rs` implements `spot_fee_scale`,
`spot_fee_quote` and `priced_spot_match`. The multiplier and outcome
shares are explicit inputs on SpotOrderState. The two names express
the arithmetic at these sites. A required but unpopulated value returns
InvalidLayout, as does an amount above signed maximum. A missing
outcome row selects zero share even on the fixed set path. The
perpetual and spot calls share trial, builder and referral accounting
in `src/action-dispatch/src/fees.rs`. The existing perpetual and
netting projections were rerun. See `validation.txt` for offline logs.

## Replay

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-fees/verify.py`.
3,296 calls match on class, debit, rebate, trial, both signed
distribution words represented as u64, referral and builder option
amounts. 441 are ordinary, 1,237 reduced and 1,618 class 2. There
are 309 referral records, 1,294 builder records, 212 positive trial
amounts and 91 rebates. All 29 byte changes affect a projection.
A division mutation initially used trial bid 13 which bypasses that
instruction. Control 376 exercises the current-rate division.

A second replay follows both calls inside each of 0x23f0a80,
0x5905cf0 and 0x590da50. All 960 cases per path agree on sizing
and each quote's debit, rebate, distribution and builder amount.
384 include reason 18. The first combined fixture failed at
0x3c16c72 because the optional taker builder lacked a share count.
It now supplies a valid empty vector. The edge check follows the
relocated 0x64e5b00 for settlement. Raw projections regenerate in
ignored `work/exchange115/spot-fees/`.

The interpreter supplies the tracker lookup, allocation, copy and
diagnostic calls. It checks referral and builder identities, share
count and copied bytes when present. Rust keeps shares on the caller
record. Pointer values and inactive option bytes are excluded. Market
tables use empty or singleton maps. The combined replay uses default
rates. This does not establish who is charged on each fill, balance
writes, share payouts, or a full-scope acceptance gate.
