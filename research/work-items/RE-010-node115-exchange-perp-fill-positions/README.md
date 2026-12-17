# RE-010 · Perpetual position commits

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does an accepted fill at 0x23ed1bb affect the next order?
`src/exchange/src/perp_fill_positions.rs` applies the
[actual charges](../RE-010-node115-exchange-perp-fill-fees/),
post-charge position transitions and per-DEX bookkeeping to the
same balances, margin and caps used by order entry and funding.

## Native writes and reconstruction

* 0x44859a0 processes the bid and then the ask. For an ordinary user
  0x4202346 selects cross cash or isolated raw USD. 0x4202358
  subtracts the net charge with saturation. 0x4202384 performs
  an equal-size write to the absolute-size total. An exempt user
  skips this step. Both users reach 0x4472010.
* 0x44720f6 values the account again with the new cash. 0x4472165
  computes the floor using saturated subtraction. The selected
  position at 0x42043b1 goes through 0x448bc30. 0x42043b6 checks
  for rejection before copying the 64-byte position and cash back.
  The position helper and its role in
  [child netting](../RE-010-node115-netting-settlement/) are reused.
* 0x420579c, 0x42057b2 and 0x42057cb in the funding walk identify
  the accumulators at position +0x18, +0x20 and +0x28. For nonzero
  delta the first persists, the second clears on a sign change
  (including to or from zero), and the third always clears. The
  isolated amount is active only in mode one. Empty ring insertions
  at 0x4546900 decrement the head. Read the resulting position via
  the head, including the new slot at index one in two-slot fixtures.
  The upper half of +0x38 and raw USD in cross mode can contain
  inactive payload. The projection ignores them. +0x30 is unchanged
  for an existing position and zero for new positions in this corpus.
* 0x4206f70 adjusts the nonzero count on zero crossings. Old and
  new magnitudes are separately subtracted and added at +0xf0.
  A change calls 0x4483500, using the stored order exposure row's
  own old size and leverage. It adds the new margin before subtracting
  the old. 0x44831a0 subtracts first on creation. This happens in
  the fee step for charged users and after quantity notification for
  exempt users. Existing positions retain their divisor even when
  the secondary index differs. 0x44725ba..0x4472613 adds the
  magnitude change times price to main DEX +0x380, the
  [recent interest](../RE-010-node115-exchange-perp-caps/) input.
  0x44727fc..0x4472b0c changes active membership on count crossings.

Rust derives the count from live positions. It assumes a coherent
initial active set when one is supplied. Both sides are planned before
publication as a safe local error policy for stale positions or invalid
snapshots. Native writes are sequential. The Rust guard and error
rollback are outside the native success-path claim.

## Offline comparison

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-fill-positions/verify.py`
with cached dependencies. The static interpreter passes the actual
[ordinary decision](../RE-010-node115-exchange-perp-fill-margin/)
record to 0x44859a0. Of 2,203 cases, 1,076 produce settlement writes,
and 1,127 exit without a fill. The prior 812 supplied-capacity cases
retain that boundary. Additional cases cover existing and new cross
and isolated positions, exact closes, reversals, fee exemptions,
rebates, signed extremes, differing leverage and index quantities,
and both main and named DEXes. The replay binds FDE and output hashes
and detects 18 one-byte changes. Changing the count branch at
0x4206f98 on an opening trade initially cancelled across the two
writes. A reversal exposes that fault.

Compared fields include charge and distributor inputs, fee counters,
DEX sums, both balances, position quantities, modes, terms, funding
fields, active and touched sets, count, notification quantity and
secondary index. The existing cold fee tracker, account and sum-map
lookup, empty ring shift, set operations, logging and memory hooks
are synthetic. The position writes, fee and exposure arithmetic,
accesses to the two initial account records, post-charge margin calls
and active-set branches use target instructions. Raw output remains
under ignored work. No node process was executed.

The comparison ends at the distributor inputs. It excludes recipient
payments, the subsequent order-book changes, diagnostic message text,
nonempty ring growth, arbitrary malformed native maps and process faults.
