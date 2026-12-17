# RE-010 · Adjusted spot settlement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What does the direct operation selected by
[spot routing](../RE-010-node115-exchange-spot-routing/) do around
the market call? 0x22e7e42 targets 0x2c31c70. The other two edges
are 0x5af0f4f → 0x5573d40 and 0x5af0acf → 0x55746e0.

## Observations

1. 0x2c31d4f queries 0x369d2c0. 0x2c31f45 calls 0x2a8a360,
   which clones the position and obtains health from 0x2bbc750.
   Either failure returns 0x1a3 with its own byte. The snapshot
   error marker is 0x8000000000000001. Success saves a signed
   difference in the word after the 56-byte position copy.
2. 0x2c3207e passes the base token and an explicit required
   amount to 0x2a890d0. Zero skips the calculation. Otherwise
   0x27622f0 receives operation three. Tag three returns the
   failure byte. Tag two succeeds with no apply. For tags zero
   and one a different +0x108 amount or set +0x110 byte returns
   12. Only an accepted update reaches 0x2a89500.
3. On success byte 17, 0x2c3215e calls 0x22e8390 with the order
   and extras intact and R9 zero. Even when that call rejects,
   0x2c32190 and 0x2c321bb restore quote then base through
   0x2a88380. Both endpoints of the move are spot. Global and
   keyed move counts increment with saturation. Each reserve hit
   selects mode two followed by mode one if 0x369b360 returns true.
4. 0x2c321fc queries 0x369d2c0 again. Failure replaces the
   market reply. With nonzero denominators at both reads, the
   binary64 quotient of +0x18 over +8 is compared at 0x2c3232e.
   Only a strict decrease reaches the spot user lookup. One
   control pair differs as integers but rounds to equal doubles.
5. Once a snapshot exists, all these paths converge on 0x2c32449,
   including withdrawal failures. An error from 0x2a8a000 wins
   over any earlier result. For example, replay 25 returns byte
   11 after withdrawal byte 6. A successful final check preserves
   the saved result. The reserved 0x1a4 branch at 0x2c324e1 is
   outside the supplied market reply domain.
6. 0x4215880 computes the second unsigned word minus the first
   after checking both fit signed words. Only the all-0xbb key
   adds the sixth word with signed saturation and a report.
   0x2a8a0f4..0x2a8a281 inserts the user into the restriction set
   if the new signed value is negative and strictly lower. It
   excludes that 0xbb key and includes zero. This write alone
   leaves the market result intact. The later 0x1a3 conversion
   and global disable happen in the outer wrapper.

## Reconstruction and replay

`src/exchange/src/spot_adjusted.rs` supplies the two comparisons,
withdrawal admission and call ordering. `spot_routing.rs` and
`trading.rs` preserve internal causes until the outer conversion.
`src/action-dispatch/src/account_preparation/order.rs` exposes the
existing spot restoration path on the admitted account. The test
in `src/exchange/tests/spot_orders.rs` exercises both layers, using
a withdrawal that changes total from 200 to 301. After a market
rejection the two adjustments leave 299. A failing second ratio
query then disables borrowing and changes the next request.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-adjusted/verify.py`.
The offline interpreter runs the three operations, snapshot
wrapper, withdrawal branch, move accounting, reserve lookup,
restoration, signed conversion, restriction lookup and insertion.
It uses an empty position vector, seeded account hash rows,
two reserve keys and an empty or singleton restriction tree.
It checks user, operation, amount, market input and copy arguments.
Hooks supply position lookup and vector clone, risk results,
withdrawal calculation and application, market output, BLP writes
and balance predicate, user lookup, allocation, comparison,
memcpy, result destruction and diagnostics. The projection
includes call order, arithmetic reports, status, live error cause
or success marker, restriction membership and both move counts.
Inactive payloads, allocation effects and optional logging are
excluded. Raw results reside in ignored `work/exchange115/spot-adjusted/`.

All three paths matched the same 1,329 cases. Each produced 260
successes and 603 internal failures, including 97 amount or flag
rejections and 240 supplied market failures. All 69 instruction
changes across the three paths changed projected output. The first
hash probe stopped at 0x2b41610. The replay now follows the two
hash helpers. The restoration control at 0x2a8858c uses a near
conditional branch and changes the second opcode byte.

The position calculations, position writes and market operation
remain explicit inputs. This packet establishes the caller behavior
on valid states only. No captured execution or full gate credit.
