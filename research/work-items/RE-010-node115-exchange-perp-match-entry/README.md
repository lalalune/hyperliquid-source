# RE-010 · First crossing or resting perpetual candidate

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What selects the price, quantities and rejection ID immediately after
[allocation](../RE-010-node115-exchange-perp-order-ids/)?

## Control flow

* 0x23ecd75 constructs the opposing iterator. 0x23ece70 selects the first
  level and 0x23ece8b compares the absolute key with the limit. Equality
  crosses. A bid crosses lower asks and an ask crosses higher bids.
  At 0x23ecefd the price gate receives that level's price. On acceptance
  0x23ecf0b replaces the price in the pending descriptor. The level's
  head indexes the 0x110-byte slab. 0x23ecf75 calls the first maker step
  with the effective quantity in R9. This path skips the open-order cap.
* With no crossing level, 0x23ede73 passes descriptor kind 1 to
  [0x2a82220](../fees-open-order-threshold-115/). Its other two copies
  are 0x5495210 and 0x5495680. Below 1,000 open orders this passes.
  The all-ones user is exempt. With no preset ID the descriptor's +0xa0
  reduce-only bit otherwise rejects at 1,000 or more, even with volume.
  The eight addresses recognized at 0x421a520 have limit 10,000.
  Other limits are 1,000 plus one per 500,000,000 units of first-lane
  volume, up to 5,000 total. Equality with the limit rejects (24).
  Both lanes sum with saturation. The first is called scaled here,
  following [the volume projection](../RE-010-node115-exchange-stake-inputs/).
  An initial probe put the amounts eight bytes too far into each record.
  0x4716be0 and 0x4716cc0 return the base itself. The correct offsets
  are +0x50 and +0x40. In the third layout the DEX and account tables
  move up by 0xb70. Spot stays at exchange +0x3f0 (0x549594f).
* A surviving rest checks the original limit at 0x23edf88. On success
  0x23ee00b calls 0x44875a0 through slot 0x64e5ad8. Its first quantity
  is the live size, the second the requested size. 0x23ec7ea through
  0x23ec82b use the absolute position for both when size is unspecified.
  A specified, oversized reduction clamps only the first quantity.
  `negative.tsv` preserves the initial 13 disagreements from comparing
  the second field alone with the clamped size. The final probe checks
  both on each path, including the saved size at rsp+0xa0 or +0x28.
* A failed price gate gives 19 with zero fills. This and the count
  failure return through the rejecting caller. Both consume a second
  ID with saturation. For counter 777 the rejection reports 778 and
  leaves 779. The event statuses are 31 and 36 respectively.

## Price gate

0x4488e00 first calls 0x38bb170. A nonzero +0x40 price is usable through
the +0x50 timestamp plus 60 seconds on main or 1,800 on HIP-3. This is
inclusive down to the nanosecond. A missing or expired value falls back
to the local oracle record at the offset in the table.

| Market | First fallback | First width | Second test |
| --- | --- | --- | --- |
| Main, +0x1c clear | +0 | +0x318 or 1 / max(5, first leverage) | None |
| Main, +0x1c set | +32 | +0x338 or 0.5 | +0 with +0x358 or 2.0 |
| HIP-3 | +32 | +0x318 or 1 / max(5, first leverage) | None |

Each test divides candidate by reference in binary64, subtracts one,
negates for asks and accepts values at most the width. The second test
uses +0 even with a fresh timed price. The +0x1c flag's name is unresolved.

## Validation and limits

`src/exchange/src/perp_match_entry.rs` uses the existing books, fee limit,
calendar and volume projections. `orchestrator.rs` holds caller-loaded
counts, volumes and optional bands. `perp_order_ids.rs` and
`perp_pretrade.rs` feed this decision through the account wrapper. Local
input failures leave the counter alone. `tests/trading.rs` covers late
errors, threshold precedence, clock boundaries and both size fields.

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-match-entry/verify.py`
with Rust 1.95.0 and cached dependencies. The static replay extends the
allocation fixtures to one level per side, ring and tree lookups, a valid
slab head, two DEX slots and spot. It runs the count, price and calendar
helpers, stops at maker or resting risk entry, and follows rejection to
operation return. It inherits the allocation and copy models. Logging is
intercepted. The interpreter stopped at fixture 20 on the 32-bit
`cvtsi2sd` at 0x4489276. A local four-byte guard models just this
zero-extended leverage conversion. No shared tool changes.

Each layout gives 300 first-maker calls, 895 resting-risk calls, 197
crossing and 481 resting price failures, and 236 count failures.
All 6,327 outputs agree. On rejection the driver derives gate and
price from reason and BBO. On success it reads them from the returned
entry. All 36 controls change outputs. See `records.json` for the code,
inputs, output digests and changes. Rows regenerate in
`work/exchange115/perp-match-entry/`.

This verifies first-entry decisions. Maker effects, later levels,
partial fills, the resting risk decision, order writes, maintenance
of counts and volumes, full events and exceptional paths remain open.
No full-module or milestone claim.
