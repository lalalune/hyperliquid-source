# RE-010 · Perpetual trade limits

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which two quantities does 0x447fe90 return to the [resting risk
decision](../RE-010-node115-exchange-perp-rest-risk/) and to matching?
The shared call slot 0x64e5b20 occurs at 0x4487623 and twice each in
0x23f5460, 0x5911dd0 and 0x5912740. The latter pairs load the zero
descriptor at 0x4553c0. Resting uses kind 1 with effective quantity
and the reduce flag. Inputs are the DEX clearinghouse, global asset,
user, side, price, descriptor, XMM0 rate and a stack balance option.

## Observed computations

- 0x447fee5 resolves the user. 0x42051d0 supplies either the position
  or the zero-size default, using the market flag, current table and
  leverage capped at 20. Ordinary non-reducing rest uses the market
  table. Matching, reductions and the eight addresses from 0x421a520
  use the position table. 0x38b4f80 searches descending lower bounds
  for a tier permitting the leverage. A miss falls back to the first.
- Tier value +0/+8 is an optional notional. 0x448001d divides it by
  oracle row +32 and offsets by position size. Increasing exposure
  subtracts with a floor at zero. Closing adds, with zero on overflow.
  Regular resting subtracts the existing side value divided by oracle.
  This deduction and the margin deduction below disappear if candidate
  plus existing same-side quantity fits entirely in the opposing position.
- 0x4480322 sums cross positions and cross cash in key order. It uses
  initial margin for cross trades and initial margin capped by +0x509
  leverage for isolated trades. Add the signed optional balance with
  saturation. Negative value or invalid isolated equity stops expansion.
  Opening unit cost is oracle divided by leverage plus adverse slippage.
  On a close, release isolated equity or integer initial margin, add the
  signed price change on the position and subtract the absolute fee.
  The fee uses nonnegative rate and truncates after multiplication.
- 0x448061b tests the combined balance for cross and the close amount
  alone for isolated. The nonnegative branch adds position magnitude
  to additional capacity. The loss branch starts at 0x448067e and
  queries available margin again on the unadjusted account. Positive
  maintenance availability uses twice first-tier leverage, then initial
  availability. A computed initial ratio above the position gives zero.
  Otherwise the backstop path uses three times first-tier leverage and
  clips its ratio to the position. Both use the actual notional tiers
  and deductions for margin requirements.
- 0x4480904 truncates the binary64 quantity. For an ordinary rest,
  0x4483920 returns aggregate plus selected side margin minus previous
  row margin, saturating in that order. Privileged users skip this
  debit. Multiply by position leverage with unsigned saturation, divide
  by oracle and deduct from capacity. RDX is that capacity. RAX also
  applies the optional tier limit. In case 0 these are 362 and 196
  respectively. Case 1 gives 420 and 220 for matching.

## Integration and reproduction

`src/exchange/src/perp_trade_limits.rs` reads the funding account,
margin terms, oracle and leverage index. `margin_acceptance.rs` carries
decoded tier inputs and the cross leverage cap. `perp_rest_risk.rs`
shares its exposure calculation and uses the decoded default leverage.
`perp_pretrade.rs` now reserves margin before the non-crossing placement
continuation. `tests/trading.rs` checks that write and boundary cases.
`lib.rs` exports the query. Missing required tables produce InvalidLayout.

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-trade-limits/verify.py`
with Rust 1.95.0 and cached dependencies. Raw inputs and both outputs
regenerate in `work/exchange115/perp-trade-limits/`. The harness interprets
the captured instructions statically. It checks call displacements,
relative slots, FDE digests, both returned words and a second run through
0x44875a0 including the real limits call. All 5,070 pairs agree. Of those,
1,135 have a tighter first limit, 1,345 have equal positive limits and
2,590 return zero. The 1,748 integrated records agree on status and
user/asset ledger fields, with 234 admissions and 1,231 reason-3 and
283 reason-4 rejections. All 30 final instruction changes alter outputs.

Initial interpretation stopped on the unlisted 0x4550ee0 tier search,
32-bit conversions and an unordered comparison. The replay follows
0x4550ee0 and guards the bytes at 0x448071c, 0x4480853 and 0x44808b1
for local scalar SSE semantics. Log sinks are modeled. Combined fixtures
reuse the resting packet's allocator, memset and hash TLS boundary.
Early control attempts left outputs unchanged. The fee sign change
at 0x44805f5 kept case 18 at 133 lots, the scale change at 0x448084f
kept case 20 at 3 and case 21 bypassed it, and the absent-cap choice
at 0x4480c68 left case 14 at 362. Case 0 skipped the wide add at
0x44839ff and subtraction in its narrow counterpart entered the recovery
branch. Final controls include a larger fee, changed scale, active cap
and a change to the reached narrow add.

The interpretation of kind and field names is inferred from consumers.
Coverage is for decoded custom tables 50 and 51, positive oracle,
nonzero leverage, checked position products, ring positions and at most
one existing order-margin asset per user. Native allocation, logging,
panic behavior, snapshots, actual fee computation, book append, match
execution and resulting transfers remain outside this comparison.
No full-scope gate changes.
