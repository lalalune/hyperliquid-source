# RE-010 · Perpetual order preparation and risk checks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does an [admitted order batch](../RE-010-node115-order-batch-handler/)
reach [group admission](../RE-010-node115-order-group-admission/) with
72-byte rows? This implements the intervening steps in
`src/exchange/src/trading.rs`, exports them in `lib.rs` and tests the
dispatch handoff in `src/exchange/tests/trading.rs`. The
[signing writer](../RE-005-node115-order-signing/) identifies the wire
fields. The Rust API uses the existing dispatcher, DEX registry, market
metadata, protected address constants, price tick, band and group crates.

## Paths and observed priority

| Preparation FDE, exclusive end | Row call | Row FDE, exclusive end | Clearinghouses |
| --- | --- | --- | --- |
| 0x2d417c0..0x2d42645 | 0x2d419be | 0x28946b0..0x2894f94 | +0x7c0 |
| 0x59308b0..0x5931695 | 0x5930acc | 0x517a670..0x517af4d | +0x7c0 |
| 0x59316a0..0x5932485 | 0x59318bc | 0x517b760..0x517c03d | +0x1330 |

1. The dispatcher checks priority via 0x3bf0630. The following loop
   stops on input byte +54 equal to two. Errors exit before later rows.
   Slot 0x64e5b38 leads to 0x46aac00. In the perpetual partition,
   external IDs below 10,000 are unchanged. For 110,000 through
   99,999,999 it subtracts 100,000. Bad PDI or local index returns 0x64
   with the internal ID. A resolved spot row here yields 0x67.
2. 0x421a3c0 requires reduce-only for eight addresses (0x19c).
   For size decimals d, divide price by 10^(d+2) and size by 10^(8-d).
   Price must be positive and exact (0x69), then size exact (0x6a).
   For triggers the first eight bytes undergo the price check again
   at 0x25da0b0 or 0x593d920. A zero size requires reduce-only (0x62).
3. 0x2753840, 0x5aed270 and 0x5aed4a0 reject the halted set at +0x4c8
   with 0x75. The signed-minimum niche at +0x378 bypasses the remaining
   account checks. Otherwise 0x4488820 consults the account entry's
   first dword or the market default byte at +0x1c. When zero, mode
   zero yields 0xc8 with reason 2^63 + 22. Mode one yields 2^63 + 21
   only for a non-reducing row. A full set at +0x110 refuses a new user
   with 0x177. Then a present all-zero client ID gives 0x84.
4. The oracle value comes from local row stride 96, offset +32.
   Limit selector four gives 0x85. Trigger prices must be at most
   10^15 and tick-aligned via 0x2891f50 or 0x5a01110. Failure gives
   0xc8 with external asset and reason 2^63 + 9. Limit orders use
   the oracle as their reference. Triggers use their converted trigger
   price, including for the final price band.
5. For positive size, 0x276d0f0 and 0x5b00f70 reject 0x6d when lots
   times the largest of limit price, reference and oracle exceeds
   floor((2^64 − 1)/10). A second product uses the limit price, raised
   for a market trigger to at least the 0x2891e00 or 0x5a00e70 bound.
   That bound rounds the converted trigger times 1.1 for bids or 0.9
   for asks, then rounds down or up respectively to a tick, minimum one.
   The input buy byte is inverted to form the side.
6. 0x3d19870 reads the first margin tier via 0x3c43150. The base limits
   for byte ranges 0–9 (also empty), 10–19, 20–24 and 25–255 are
   500 billion, 2 trillion, 5 trillion and 30 trillion. A different
   eight-address predicate at 0x421a520 triples that value. Limit
   selectors one and three use this limit directly. Other admitted
   selectors and triggers multiply it by ten. Excess gives 0x6c and
   the limit divided by one million as binary64.
7. The same tick and upper bound check on the limit price now gives
   0xc8 with reason 2^63. At 0x2c6f290, 0x55ff9e0 or 0x55ff970 both
   the activation time and counter must have been reached. Until then,
   only ALO can continue. Other orders give 0x78 with the result of
   comparing the counter against the saturating sum of base and 5,000.
   The last check at 0x4488300 uses the [band rule](../RE-004-order-band-gates-115/)
   with the second address exemption. Failure returns 0x63 and 100 times
   the band. The result at +8 under 0x1a2 is the prepared row.
8. Before grouping, bid above 100,000,000 yields 0xb6 and no rows
   yields 0x6e. Builder and positive-bid authorization are separate
   branches. Grouping compares +25 (kind), +48 (side), +49 (reduce-only)
   and +40 (asset). A later row error precedes group rejection.

## Evidence

Change type — non-UI. From the repository root with the Rust 1.95.0
dependencies cached locally, run

```sh
python3 -B research/work-items/RE-010-node115-exchange-perp-orders/verify.py
(cd research/work-items/RE-010-node115-exchange-perp-orders && sha256sum -c MANIFEST.sha256)
```

Proof of change — [verify.py](verify.py) interprets selected instructions
in 36 FDEs from the digest-checked image, including both protected address
tests, the table and account lookups, reserve, rounding, group checks and
all three callers. It models allocation and release, memcmp, three
placeholder drops, initialized static slots and synthetic account and
margin state. The [driver](compare.rs) runs the rebuilt exchange only.
[records.json](records.json) preserves function hashes, slots, direct
edges, counters, mutations and stream digests. Regenerated streams are
in `work/exchange115/perp-orders`. Padding and inactive variant fields
are excluded. The comparison covers all live order fields, reply tags,
asset IDs, reason words, mode bytes and floating payload bits.

Test results — 2,355 batches in each layout, 794 accepted per layout,
22 statuses, zero differences across 7,065 comparisons and 33 detected
changes. Includes all sixteen special users and one-bit changes at every
byte position, exact tier cutoffs, multi-failure precedence, main and
HIP-3 IDs, absent and present account overrides and counter saturation.
[Offline logs](validation.txt) include initial control misses. The ordinary
counter path uses subtraction of −5,000. Only the overflow path reaches
the separate addition, where −1 from the addend can still give the
saturated result.

Inputs are selected perpetual rows with valid enum tags, two markets per
DEX, zero priority, no builder, at most four rows, and small native maps.
The Rust API takes a user-specific snapshot for margin and account inputs.
Its layout errors are local. The mixed spot refusal is a branch observation.
The duplicate checks in the execution wrapper, authorization for positive
priority and builder fees, book insertion, fills, ledger writes and
compiled byte identity are outside this replay. No milestone change.
