# RE-010 · Perpetual fees after the margin decision

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which amounts does a [successful fill](../RE-010-node115-exchange-perp-fill-margin/)
pass to the two account writes, each participant's fee record, DEX counters
and fee distributor? Rust scope is `src/exchange/src/perp_fill_fees.rs`,
the shared market scale in `perp_match_fees.rs`, and the quote in
`src/action-dispatch/src/fees.rs`. This extends the
[child netting path](../RE-010-node115-netting-settlement/) to orders with builders.

## Trace

0x23ed19b selects a 0x510-byte DEX. 0x23ed1bb calls 0x44859a0
through 0x64e5ab0 with mode from exchange +0xb9a, the 0x278-byte
fill and a tracker. Bid precedes ask. 0x4485bf0 and 0x4485b4d
use 0x421a520 to exempt eight addresses from fees. The position
update at 0x448637d still receives the side, with net charge zero.

0x4485b6d compares the side index to fill +0x274. The optional
builder starts at side +0xb8. Market selection at 0x4485bab..0x4485cf8
matches the [capacity quote](../RE-010-node115-exchange-perp-match-fees/).
0x4485d69 passes the actual notional from +0x258 to 0x3c15ba0.

* The explicit builder amount is added to the debit. When a builder
  and a positive base fee coexist, 0x3c160c5 calls 0x3c154d0.
  A nonzero mode returns no reward. Otherwise 0x3c155bd and
  0x3c157e0 select the builder and user discount tiers. 0x3c157ec
  subtracts the latter from the former, floors at zero and multiplies
  by the user factor. The volume fold here has no cutoff branch.
* After multiplying by the integer base fee and truncating, a positive
  reward at 0x3c16293 displaces the referral. It moves from the
  distributable balance to the builder at +0x40. The debit is unchanged.
  Zero falls through to the ordinary referral calculation. Cases 1
  and 2 both distribute [0, 4445]. The first pays the builder 1492
  (1000 explicit and 492 reward). Without a builder the referrer gets 492.
* 0x4485dd1 takes debit less rebate after checking their signed range.
  The same value reaches 0x42020f0 and 0x4472010. 0x448620f..0x44862ab
  subtracts the trial, referral and builder amounts from DEX +0x4a8.
  0x44862b5 and 0x44862d4 add the two distribution lanes separately.
  0x4486334 copies 0x88 bytes into the side at +0x30.
* With no exempt side and a combined distribution of zero, 0x4486563
  adds notional to +0x4e8. This includes cancelling rebates and charges.
  0x4486584 passes both lanes to 0x4479590. The counters saturate.

## Offline evidence and limits

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-fill-fees/verify.py`
with the cached dependencies. The static x86 interpreter starts at
0x44859a0. It follows both exemption checks and quote bodies, fee
writes and pair accumulation. The user map, allocation, copying,
diagnostics, touched set, account lookup and account/position calls
have models. The latter record the charges and return success. The
fee distributor records inputs only. The target process never runs.

The 2,332 comparisons include 11 signed-range stops at 0x44866df
which Rust projects as InvalidLayout. For normal returns both sides'
active fee fields, signed charge inputs, balances of the two counters
and distributor arguments agree. Builder shares use zero-filled
fixtures. The replay checks count and recipient when present.
Raw output stays in ignored work. The manifest records hashes,
instruction extents and 21 detected changes. Two exploratory changes
from add to subtract at 0x4486563 and 0x3c15fb4 underflowed and
reached fallback code which repeated the original additions. The
saved controls use OR on overlapping bits to avoid this masking.

This is a projection of fee effects. The account balances, position
bookkeeping, payment to recipients, attribution of individual shares,
order-book mutation and post-fill events remain separate obligations.
