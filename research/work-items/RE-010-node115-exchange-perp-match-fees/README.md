# RE-010 · Maker and taker fee inputs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which fee affects the [two capacity checks](../RE-010-node115-exchange-perp-match-size/)?
The six calls to slot 0x64e5b18 reach 0x4487fa0. The two roles share
the same computation and select different user, builder and rate lanes.

## Debit at 0x3c16500

- 0x4487fcf checks the ordinary DEX sentinel at +0x378. A named DEX
  with +0x408 unequal to signed minimum plus one uses five and the
  reduced factor. Otherwise it consults the +0x3c0 market map. Missing
  keys use one. Byte 3 suppresses the multiplier and 0 selects the
  reduced factor.
- 0x448804f sets a fixed notional of 1,000,000,000. 0x4488080 passes
  it to the [fee quote](../RE-010-node115-netting-fees/) with the
  builder pointer, user, taker byte and network mode. 0x448808d takes
  the **unsigned debit** at +0x60, including any trial top-up. The
  rebate at +0x68 does not reduce it. 0x44880d7 divides by the fixed
  notional for the rate passed in XMM0.
- With a builder, 0x3c15f2e reads +0x18, divides by 100,000 in binary64
  and multiplies by the notional. Truncate and clamp to the nonnegative
  signed range. 0x3c15fb4 adds this amount to the debit with unsigned
  saturation. Shares are copied and freed. 0x3c160c5 can redistribute
  fees after the debit has been determined. Only the debit is used
  by this caller. An example with a builder fee of 7 changes the
  debit from 450,000 to 520,000. In case 4 the referral and trial
  arithmetic yields 262,499 after two separate truncations.

`src/action-dispatch/src/fees.rs` exposes this debit on the same
AccountState as the fee trial, subaccount and referral actions. It
reuses the two-leg fee calculation. `src/exchange/src/perp_match_fees.rs`
selects the DEX multiplier, participant and order builder, and provides
`priced_perp_match` through the existing size decision. The map lives
on the DEX row in `orchestrator.rs`. `lib.rs` and `tests/trading.rs`
export and exercise that path. Main and HIP-3 represent the observed
ordinary and named DEX tags.

## Replay

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-match-fees/verify.py`
with Rust 1.95.0 and cached dependencies. Both the debit and exact
rate bits agree in 2,309 trials, 1,990 positive and 319 zero. All
19 instruction controls change an output. The combined replay retains
the fee routine inside all three matching bodies up to size selection.
All 1,443 results agree. Each layout has 329 unmodified taker status
words, 144 reason-3 and eight reason-4 words. See records.json for
hashes, bytes, counts and control results. Full output regenerates
under `work/exchange115/perp-match-fees/`.

The initial builder trace stopped at 0x4561f70. The final static
replay includes it and the actual discount, reward and builder stake
branches. Tracker user lookup supplies decoded records. Allocation,
copy, free and diagnostic sinks are modeled. Single-market scale lookup,
default and active user records, trial rates, saturation, raw volume
thresholds and zero to five share records are exercised. Share payload
contents, payout distribution, settlement and ledger writes are outside
the comparison. The combined run uses default user rates with optional
builder fees on both orders. No full-scope gate changes.
