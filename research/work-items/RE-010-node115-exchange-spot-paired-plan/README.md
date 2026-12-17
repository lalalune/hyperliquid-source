# RE-010 · Paired spot operation construction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What operation does [the two-book scan](../RE-010-node115-exchange-spot-paired-scan/)
pass to 0x2c22790? The Rust entry is Exchange::plan_spot_pair in
`src/exchange/src/spot_paired_plan.rs`. It shares reverse conversion
in spot_paired_scan and the failure path in spot_pretrade. The
module is exported by lib.rs in the same directory.

## Observed handoff

* 0x22e951f..0x22e95ca looks up the submitted base again and keeps
  the outcome ID. The record at 0x22e9601 is 0x98 bytes. Tag 2
  selects direct placement. Tag 3 represents an inverse post-only
  cross, after discarding pending cancellations. With tag 1 the first
  72 bytes carry an inverse order. All three carry the pending
  asset/ID vector at +0x78 and outcome ID at +0x90.
* 0x22e97b4 converts the last contributing price from the submitted
  side. The companion order uses the inverse asset, opposite side,
  accumulated lots and limit IOC bytes 1 and 2. It keeps reduce-only
  and the optional client ID. The submitted order at R9 retains its
  full size, type and capped price.
* 0x22e9812 rejects strictly above 92,233,720,368 lots. The largest
  accepted size times 100,000,000 fits a signed word. The record
  preserves the quote token, this product and the original side at
  +0x60/+0x68/+0x70. An ask stores a one-element vector of that
  token and amount at +0x48. A bid converts each base independently
  via the two 0x3c4b1a0 calls, submitted token first. Each product
  must fit an unsigned word.
* Construction failure uses a different outer tag 3 at 0x22e9a39.
  0x2c267b0 flags the outcome state, reports code 4 and adds a
  nonzero user to the restricted set before returning status 0x155.
  No operation is passed on this branch.

## Offline check

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-paired-plan/verify.py`
using the offline Rust 1.95.0 dependencies. The static interpreter
starts at 0x22e8390, 0x5af3990 and 0x5af2180, stopping before the
first instruction of 0x2c22790, 0x55556a0 and 0x55581e0 respectively
or after the actual failure conversion. It inherits the scan fixtures
and controls storage allocation, deallocation, copies and diagnostics.
No captured binary was executed.

The comparison covers active order fields, amount and cancellation
vectors in order, outcome ID, arithmetic report count, diagnostic
observations, pause and restriction state. It checks the extra input
and user at each successful handoff. Pointers, capacities, inactive
union storage and padding are excluded. All 1,312 projections per
entry match Rust, including 781 direct, 417 inverse, 42 post-only
and 72 preparation failures. Both sides exercise the size cap and
one above it. Independent overflow cases cover both base conversions.
The probe detects 45 instruction mutations. See records.json for
the hashes, extents, edges and before/after controls. Separate raw
projections are retained in ignored `work/exchange115/spot-paired-plan/`.

This establishes preparation on valid synthetic book layouts. The
operation body's self cancellations, placement, token accounting and
final reply conversion remain separate. No milestone changes.
