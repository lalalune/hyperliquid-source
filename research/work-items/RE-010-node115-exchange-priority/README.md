# RE-010 · Positive priority bids in perpetual order batches

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What amount does the node compare to the owner's balance after
[builder authorization](../RE-010-node115-exchange-builder-fees/)?
`src/exchange/src/priority.rs` implements this branch of order preparation.
The module export, price map, clearinghouse token, new midpoint error and
shared multiplication step are in `lib.rs`, `orchestrator.rs`, `trading.rs`
and `token_scaling.rs`. `src/exchange/tests/trading.rs` exercises the
caller with populated books and dispatcher account state.

| Batch | Collect | Row cost | Select book | Best pair | Requirement |
| --- | --- | --- | --- | --- | --- |
| 0x2d417c0 | 0x234f1b0 | 0x294c250 | 0x276e000 | 0x22f6370 | 0x2c2ebc0 |
| 0x59308b0 | 0x5ba3380 | 0x543f7c0 | 0x5b03ae0 | 0x50eaf10 | 0x556daa0 |
| 0x59316a0 | 0x5b8b260 | 0x54413e0 | 0x5b03a10 | 0x50eaf10 | 0x556df00 |

## Observed ordering

1. The [dispatcher](../RE-010-node115-order-batch-handler/) already
   applies the 0x3bf0630 delay check. The order code caps grouping three's
   bid at 100,000,000. Zero bypasses this branch. For a positive bid,
   the 20-byte owner key comes from the same +0x3ca0 reverse mapping
   used by the builder. Failure to obtain builder approval exits first.
2. 0x294c278 requires a size tag of one (else 0x62). The asset at +40
   selects a DEX via division by 10,000. The remainder indexes a
   0x120-byte book under the 0x200-byte DEX. At book +0xa8, absolute
   first price keys from both sides must be nonzero. Failure returns
   0x196 with the external ID at +4. The price used for the product
   with lots is the larger of +32 and the floor of the midpoint. Above
   2^63 − 2 gives 0x6d. The caller collects all 16-byte asset and cost
   pairs before checking the token setting.
3. At +0x80 the token tag must be one, else 0x10a. The +0x88 index
   is the [global W setting](../RE-010-node115-exchange-global-actions/).
   Cost above floor((2^64 − 1)/10,000) gives 0x6d. Multiply cost by
   100 and use clearinghouse +0x58 for the token. 0x3c49220 reads
   the price at exchange +0x318. A miss invokes 0x3c49360, using
   10 to the power of token zero's wei decimals less the selected
   size decimals. 0x434f660 multiplies amount by price then divides
   by the token scale (one for token zero). On multiplication overflow
   it divides first. Failure or a result at least floor((2^64 − 1)/100)
   restores the original amount. Sum overflow gives 0x6d.
4. Load the +0x88 token price with the same fallback. 0x4217e60
   multiplies the sum by that token's scale, divides by price and
   rounds up. Unrepresentable quotient or bid fraction above 1.01
   gives 0x154. The latter guard can be tested directly below the
   outer bid cap. In binary64, divide the bid by 10^8 before multiplying
   by the converted sum. 0x63f08e0 takes the ceiling. Convert to u64,
   back to binary64, multiply by 1.001 and truncate to u64. Saturating
   addition of 1,000,000 finishes the requirement. For a charge of
   1,000,000 the result is 2,000,999.
5. Slot 0x64e7f08 resolves to 0x3c3b8e0 on exchange +0xd88. Liquid
   balance at staking +0x228 less pending withdrawals at +0x268 floors
   at zero. Missing entries contribute zero. 0x2d421b1 accepts equality.
   An insufficient balance yields 0xb8. The Rust integration reads
   the same two maps as the account withdrawal handler through
   `available_to_delegate`. It does not add delegated stake or debit
   the balance. In the last layout, DEX, staking and clearinghouse
   offsets increase by 0xb70. Price and token metadata offsets stay fixed.

## Evidence

Change type — non-UI. With Rust 1.95.0 and cached dependencies run

```sh
python3 -B research/work-items/RE-010-node115-exchange-priority/verify.py
(cd research/work-items/RE-010-node115-exchange-priority && sha256sum -c MANIFEST.sha256)
```

[Replay](verify.py) interprets selected instructions in 63 FDEs including
the top-of-book reads, table searches, decimal ladders, wide division,
ceiling, floating conversions, owner resolution and stake comparison.
It uses synthetic accounts, metadata and price levels, modeling allocation,
release, scalar drops, the overflow notification and memory intrinsics.
The [Rust driver](compare.rs) inserts book levels into the exchange,
supplies already admitted batches and also enters the cost-vector
boundary directly. Comparisons include status, the missing market ID,
and required amount captured in RBX on entry to the staking helper
even for declined bids. The interpreter also checks the key, vector
lifetimes and returned bid. [Records](records.json) pin the direct and
indirect edges, scalars, FDE hashes, counts, mutation results and raw
stream digests under `work/exchange115/priority`.

[Offline results](validation.txt) — each layout matched 870 batches
and 1,188 direct conversions, 6,174 comparisons total. All 27 byte
mutations changed responses. The initial comparison had eight differing
rows per layout. In the synthetic pending-withdrawal leaf we placed
values at +8. Tracing 0x3c3baaf, 0x3c3baf1 and 0x3c3bbad put them at
+0 with stride 16. Balance values start at +8 with stride 24. Correcting
the synthetic leaf removed all eight differences.

Limits include compact and wrapped maps and single leaves, at most
four rows per batch, two DEXs and one level per side. Native panic paths
such as zero divisor are represented by local errors. The Rust API
returns the saturated amount without forwarding native diagnostics.
The replay excludes spot priority, matching, charging, full state
extraction, native execution and compiled byte identity. No milestone
change.
