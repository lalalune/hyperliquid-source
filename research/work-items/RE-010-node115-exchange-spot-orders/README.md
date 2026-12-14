# RE-010 · Ordinary spot order preparation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which rows reach the prepared spot batch after [arm 14](../RE-010-node115-order-batch-handler/)?
The exchange owns the books, quote halts and token classification
in `src/exchange/src/spot_orders.rs` and `orchestrator.rs`. Row encoding
and perpetual ID checks in `trading.rs`, approval in `builder_fees.rs` and
currency conversion in `priority.rs` are shared across the two markets.
The crate exports the entry points in `lib.rs`. The integration tests
are in `src/exchange/tests/spot_orders.rs`.

| Batch | Row | Size and account checks | Priority cost | Requirement |
| --- | --- | --- | --- | --- |
| 0x2d40ae0 | 0x2894fa0 | 0x22e7f80 | 0x294d730 | 0x2c2e7e0 |
| 0x592fd30 | 0x517af50 | 0x5af1960 | 0x5440250 | 0x556d6c0 |
| 0x5932490 | 0x517c040 | 0x5af1ba0 | 0x543fb50 | 0x556d6c0 |

## Observations

1. In the ordinary spot branch 0x46aa570 subtracts 10,000 from the
   external ID in [10,000, 110,000). Absent pair at +0x98 or a nonzero
   0x3c07600 base classification gives 0x195. An in-range perpetual
   in a later row gives 0x67. A non-reducing order by a protected user
   (0x421a3c0) gives 0x19c. Conversion at 0x29ae8c0 divides price by
   10^(8 + base size decimals − quote wei decimals), exactly with positive
   result (else 0x69). 0x29aea00 divides size by 10^(8 − base size
   decimals) exactly (0x6a). Trigger price follows size.
2. Zero lots give 0x62. 0x3c11a70 requires an unhalted quote entry
   (+0x378, else 0x75) before the reduce flag (0x103) and vault lookup
   (+0xa18, 0x1d). Missing [token supply](../RE-010-node115-exchange-outcome-orders/) (+0x590) gives 0x6a. 0x3c4b1a0
   converts lots to wei. Overflow or a value above half the limit
   gives 0x6b. An explicitly present zero client ID gives 0x84.
3. 0x3c11570 selects the 0x120-byte book under +0x3ad8. 0x38d2790
   filters zero prices from 0x46df360 and appends book +0x108 even if
   zero. 0x452aec0 takes their median, flooring the mean of the middle
   two. A zero result falls back to +0x108. We interpret that word as
   last trade price and generate it with actual crossed book inserts.
   A lone ask of 10,001 with no trades therefore gives 5,000.
4. TIF 4 gives 0x85. 0x2892150 limits tick precision by quote wei
   decimals less base size decimals. Trigger alignment precedes notional.
   The maximum of limit, reference and trigger multiplied by lots
   must fit floor((2^64 − 1)/10), else 0x6d. The second bound is
   50,000,000,000,000 for TIF 1 or 3, ten times as much otherwise.
   [Market triggers](../RE-010-node115-exchange-market-trigger/) can
   raise the price used for that comparison. Excess gives 0x6c with
   limit / 10^8 in binary64. Limit tick, activation and price band
   follow. At 0x3c0f9a7 the upper extension uses 1/(1 − band). At
   band 0.25 and reference 5,000 this admits 6,666 and rejects 6,667.
5. The caller finishes row checks before returning 0x104 with the
   string "Placing trigger orders" or "TP/SL". The [builder](../RE-010-node115-exchange-builder-fees/)
   ceiling is 1,000. [Positive bids](../RE-010-node115-exchange-priority/)
   require both book sides and value the greater of the midpoint and
   order price. 0x2c2e7e0 sends the product directly to 0x3c49220 using
   the pair's quote token. The HYPE conversion and owner balance check
   then follow the perpetual path. The last layout shifts later owner
   fields by 0xb70.

## Evidence

Non-UI. With cached dependencies and Rust 1.95.0 run

```sh
python3 -B research/work-items/RE-010-node115-exchange-spot-orders/verify.py
(cd research/work-items/RE-010-node115-exchange-spot-orders && sha256sum -c MANIFEST.sha256)
```

[Replay](verify.py) interprets selected paths in 83 FDEs using synthetic
in-memory metadata, accounts, book levels, orders and approvals. Allocation,
release, memory primitives and scalar drops use the
same boundaries as the perpetual packets. The replay runs 0x3bf0630. [Records](records.json) pin
edges, slot relocations, FDE hashes, outcomes, instruction counts, controls
and digests of the streams in `work/exchange115/spot-orders`. The [driver](compare.rs)
compares status and live payloads, including the 72-byte normalized
prepared rows, unsupported feature strings and priority amount. Inactive
bytes and padding follow the [perpetual mask](../RE-010-node115-exchange-perp-orders/).
Input and vector lifetimes are checked separately.

[Offline log](validation.txt) covers 1,434 batches per layout, 27 distinct
statuses with 383 successful batches per layout. All 4,302 results agreed
with Rust and 33 single-byte changes were detected. Initial integration
tests incorrectly assumed an empty book admitted positive prices and
used 1.25 for the upper multiplier. Seeding trades and testing the
reciprocal boundary fixed the fixtures. The target corpus includes both
the initial and additional price probes.

Scope is ordinary pairs with valid metadata after shared admission.
Single-leaf lookups, at most four orders, primary fee approvals and one
price per side are exercised. Indexed outcomes, native panic and unwind
paths, matching after admission, charging and ledger updates remain outside
this comparison. No captured process executed. No compiled identity or
milestone claim.
