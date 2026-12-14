# RE-010 · Perpetual open-interest admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What happens to the [limit descriptor](../RE-010-node115-exchange-perp-pretrade/)
between the minimum-notional check and order ID assignment? All three
insertion calls at 0x23ecabc, 0x5902a82 and 0x590a7e2 resolve through
0x64e5aa0 to 0x44868f0. Return words are bit 63 plus the numbers below.
The caller continues on 27.

## Observed order of checks

1. Descriptor byte 47 set, a non-sentinel DEX at +0x378 and a clear
   reduce-only byte give 17 immediately. Otherwise 0x4486970 calls
   [0x44883f0](../RE-006-oi-cap-at-cap-test-115/) to check cap proximity.
   Main uses the set at +0x3d0. HIP-3 compares existing asset and total
   values against 90% of applicable limits via binary64 followed by
   truncation. A failed total fold counts as near the cap.
2. Near the cap, 0x4486a04 computes limit divided by word zero in the
   local 96-byte oracle row, minus one. It negates this for asks. If
   strictly greater than 0.01 a non-immediate order returns 13. Even a
   reduce-only order reaches this test. For instance, 101 divided by
   100 minus one rounds just above the threshold.
3. Non-crossing and reduce-only requests then pass. The signed position
   for the address and asset comes from the same offset as 0x44895f0.
   An opposing quantity within the full size passes. A main asset in
   the cap set gives 12 on a position flip or 11 on a new or increased
   position. Otherwise only the opening remainder is charged.
4. 0x4486c50 doubles that remainder in binary64 and converts to a
   saturated signed quantity. The larger of the limit and oracle row
   +32 multiplies this quantity. Out-of-range price or signed product
   overflow gives 14.
5. Main adds the product to recent interest at +0x380 with signed
   saturation. A missing override at +0x3a0 selects the first tier via
   0x3c43150. Leverage below 5 or missing selects 700,000,000,000.
   The thresholds 5, 10 and 25 select 2,500,000,000,000,
   15,000,000,000,000 and 40,000,000,000,000 respectively. Zero override
   rejects. The binary64 ratio of projected interest to the limit must
   be at most the +0x3c0 period divided by 1000. Failure gives 14.
6. HIP-3 tests projected asset value (15), size (16) and aggregate value
   (17), in order. The first test requires an asset override. The size
   addition saturates. For the aggregate, 0x4487492 invokes 0x37c1480
   with the initial increment and the selected price cached for this
   asset. All other prices remain unchanged. The signed fold rejects on
   overflow. Exact cap equality passes on all three checks.

The field names follow the [DEX enum](../dex-registry-main-hip3-state-codec-115/)
and [limit and schema](../dex-registry-hip3-limits-schema-state-115/)
serializers. In particular +0x378 plus 0xf8 plus 8 gives +0x478 for
total_oi_cap2, and +0x480 is oi_sz_cap_per_perp. The schema pointer at
+0x4a0 has the asset override map at +0x30. The +0xf0 absolute-size
map is also read and written by [funding](../RE-010-node115-exchange-funding/).

## Implementation and validation

`src/exchange/src/perp_caps.rs` reads the live position and size data,
the HIP-3 registry and the market tier from the supplied order context.
`orchestrator.rs` stores the decoded main interest fields and the
distinct word-zero prices. Callers populate those inputs alongside
the serialized metadata. `perp_pretrade.rs` now runs this check inside
account preparation and restoration. The cap method exposes both
arithmetic diagnostics. The higher-level path ignores diagnostic events.
The test in `tests/trading.rs` changes positions, oracle and cap membership
after pretrade and checks the results against the same book.

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-caps/verify.py`
from the root with Rust 1.95.0 and cached dependencies. The interpreter
runs the full decision and nested cap, sum, account, ring and tier reads.
It replaces the diagnostic logger with a check of its selector and
location argument. Both ring and tree maps are exercised. Unused fields
are zeroed. The synthetic descriptors cover extreme inputs independently
of earlier order filters. The 2,960 comparisons match, with 1,228
admissions and 1,732 rejections. All 41 recent-interest and 9 size
overflow reports agree. Inverting the price-cache condition at 0x37c150e
initially left fixture 31 rejected on both paths. Fixture 30 at exact
equality distinguishes them. All 24 final byte controls alter outcomes.

See `records.json` for FDE hashes, edges, raw result hashes and controls.
Rows regenerate under `work/exchange115/perp-caps/`. This projection
assumes consistent PDI, universe, nonnegative caps and sizes, and valid
account and oracle records. Main blob decoding, ongoing interest and
reference-price updates, matching, balance changes, diagnostic rendering,
panic paths and full exchange equivalence remain open. No milestone changes.
