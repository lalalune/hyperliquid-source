# RE-010 · Spot limit checks and allocation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which checks run inside the [selected book](../RE-010-node115-exchange-spot-pretrade/)
before an ordinary prepared limit consumes its first ID?

| Caller | Prepared order | Insert | Stop after ID write |
| --- | --- | --- | --- |
| 0x22e9c23 | 0x23e88a0 | 0x23f0a80 | 0x23f13be |
| 0x5af3f1d | 0x58fe4d0 | 0x5905cf0 | 0x59066eb |
| 0x5af270d | 0x58fabd0 | 0x590da50 | 0x590e44b |

## Observations

* The descriptor carries user +0xc8, client option +0xa1, timestamp
  +0x98, TIF +0xdc and a flag for TIF 3 or 4 at +0x48. The bid option
  and amount travel separately. The probes supply no builder or preset ID.
* 0x23f0da2 calls 0x3c11a70. A halted or missing quote yields reason
  23 before reading the opposing level. The equality path at 0x23f0f45
  counts as a cross. The three jump tables route TIF 0 to a post-only
  check, 2 straight through and 1, 3 and 4 to a required-cross check.
  A post-only cross yields 6 with both displayed best prices via
  0x22f6600 and 0x22f5de0. A missing required cross yields 8.
* 0x23f1001 permits a bid on IOC or, with +0xa70 set, ALO.
  Other bids yield 25. A reduce-only priority ALO then yields 26.
  The remaining reduce-only probes yield 5. A price above 10^15
  or failing 0x2892150 alignment yields 0. Reverse-index membership
  selects a tick of 1,000 even for a missing outcome row. Otherwise
  the five-significant-digit tick is capped by the price scale.
* 0x23f1292 calls 0x3c0f670. A fixed key or unresolved reverse
  lookup yields 20. A live indexed row skips the ordinary minimum.
  At 0x23f1369 the ordinary path passes a true byte at +0x3d to
  0x22f0470. Its 0x3c0f570 call exempts a sale covering the whole
  base balance rounded down to lots. Otherwise both products must
  fit through 0x7ffffffffffffffe. The second uses the better of
  the limit and the opposite price. It must reach 1,000,000,000
  unless the address is all FF or all EE. Failure copies the quote
  name and returns 10.0. The earlier [outcome check](../RE-010-node115-exchange-outcome-orders/)
  uses 100,000,000 with the combined prices.
* At 0x23f1395 a missing preset ID reads exchange +0x38, returns
  that ID in RSI and writes its saturating successor. An insert
  rejection returns to the parent with this counter unchanged.
  The outer event handling can still consume an ID.

## Independent reconstruction and checks

`src/exchange/src/spot_book_entry.rs` implements this cut in
`Exchange::allocate_spot_limit`. It shares the notional predicate
with `outcome_orders.rs`. Tests in `src/exchange/tests/spot_orders.rs`
change the live book, halt and account balance across consecutive calls.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-book-entry/verify.py`.
The offline x86 interpreter reads the pinned ELF, follows the entries
above and stops either at the listed PC or just after the insert call
on rejection. The fixture supplies compact account and index rows,
a USDC name and ring or single-leaf price storage. Allocation of
the four-byte name and memory copying are modeled. Timing probes
use the packed Unix epoch day with varying seconds and nanoseconds.

The projection includes the counter, allocated ID or rejection
tag, live prices or minimum bits, timestamp, market flag, priority
option and amount, TIF and client ID. Zero introduces the successful
stop. Scalar reasons carry bit 63. The minimum tag is the four-byte
quote length, with the bytes verified independently. Descriptor
fields are checked against the input even on rejection. Rust also
checks the accepted order's retained fields. No masks apply to the
projected rows. Pointers, inactive payloads and padding are excluded.
`records.json` pins FDE hashes, edges, tables, inputs, all three
outputs, the Rust projection and before/after mutation results.
Raw projections stay under ignored `work/exchange115/spot-book-entry/`.

All 3,199 rows per path agree, with 541 allocation stops per path.
All 42 single-byte mutations change the output. See `validation.txt`
for local logs. This scope excludes unspecified sizes, triggers,
preset IDs, paired scanning, matching, reservation, append, rejection
events and subsequent outer ID writes. The stops establish no full
placement, machine-code match or milestone change.
