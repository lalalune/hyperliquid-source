# RE-010 · Perpetual remainder after a sweep

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

When do late admission failures reject the order, and how many lots
does the closed-order event describe? The change in
`src/exchange/src/{perp_remainder,perp_match_entry,perp_rest_risk,lib}.rs`
and `src/exchange/tests/trading.rs` connects ordinary prepared orders
through admission, sweep, deferred removal, release and disposition.

## Binary observations

* In 0x23ebea0 the cleanup continuation at 0x23ede29 tests +0x780.
  The no-rest branch tests the fill count at +0x718. With none it
  selects 2^63 + 8 at 0x23ee2dc. Otherwise it closes the order.
* 0x23ede73 calls 0x2a82220 before 0x23edf88 checks the limit via
  slot 0x64e5a70. 0x23ee00b calls 0x44875a0 via slot 0x64e5ad8.
  Its descriptor at +0x410 contains the remaining lots (+0x758),
  original requested lots (+0xa0), order limit, owner, side and
  reduce-only flag. Success enters the [append path](../RE-010-node115-exchange-perp-append/)
  at 0x23ee035. The three failure exits test the fill count at
  0x23ee30b, 0x23ee3be and 0x23ee6a0. Zero preserves the error.
  A previous fill leads to the same close path as immediate execution.
* 0x23eec89 subtracts total traded (+0x760) from admitted quantity
  (+0xc0) with unsigned saturation. This can leave a positive size
  when the matching loop has clipped remaining lots to zero.
  0x23eedb6 passes that size at +0xe0 to 0x23db9b0. The status
  record has tag 3 and code 1 at 0x23eef27. The two paths set
  +0x48 to zero or one. On success with no preset ID, 0x23f011a
  onwards returns fill count at +0x10, ID at +0x38 and resting flag
  at +0x51. The Rust dispositions represent these two outcomes.

## Offline checks

From the root run `python3 -B research/work-items/RE-010-node115-exchange-perp-remainder/verify.py`
with the pinned offline Rust cache. The script checks the target digest,
FDEs, direct and indirect calls, interprets the selected instructions
and compares the Rust results. Raw inputs and both outputs are in
`work/exchange115/perp-remainder/perp.{inputs,target,rust}`. The JSON
pins hashes and 15 single-byte corruption controls. No normalization
is applied to the selected fields.

Of 1,515 decisions, 185 rested and 696 closed. The other cases returned
2^63 plus 8 (203), 24 (226), 19 (79), 3 (70) or 4 (56). 762 cases
skipped all three gates, 301 reached only count, 106 reached count and
price, and 346 reached reservation. The comparison includes the
descriptor, failure reason or success fields, count, live and original
sizes, close size and status. ID and fill count are supplied on the Rust
side. The closed enum maps to tag 3 and code 1 in the driver.

The replay supplies the sweep result, count verdict, price predicate and
risk verdict. It uses the append harness's map contracts and fresh level,
empty secondary reconciliation and a description hook that observes the
size only. The Rust integration test separately rests 200 lots, crosses
300, checks both positions and reservations and then crosses the 100-lot
remainder with an IOC. A second run fills 200 with the taker at the
open-order limit. This is a composed Rust test. Continuous target replay,
full event metadata, special modes, reduce-only reconciliation and the
outer result collectors remain open. No milestone change.
