# RE-010 · Releasing a perpetual order's reservation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which lots are released after [unlink](../RE-010-node115-exchange-perp-removal/)?
This work connects 0x23ce3e0 to the decrement and index writes. It
extends `src/exchange/src/perp_rest_risk.rs` and the trading test.

## Inputs and effects

* The [reservation](../RE-010-node115-exchange-perp-rest-risk/)
  uses stack +0xa0 at 0x23edfd9. The same word goes to +0x9b8 at
  0x23ee1f8 in the order starting at +0x8d0. The adjacent stores
  give slot +0xe0 the current quantity and +0xf0 the order ID.
* At 0x23cfe95 the removed slot at stack +0x550 is copied from
  slot +0x20 for 0xb8 bytes. Stack +0x2b0 therefore holds the limit
  from slot +0xb0. 0x23cfea8 takes +0x638 (slot +0xe8) as the
  original quantity. The caller has already read the side at
  0x23cf564 and saved it at 0x23cf58d.
* 0x23d0199 looks up the removed slot index in the user's set.
  A hit calls 0x26e02a0 then 0x23f6680. At 0x23f673f..0x23f674f
  nonzero account +0x20 is decremented. A miss skips this sequence.
  Both paths reach 0x23d029c, slot 0x64e5a48, target 0x4487db0.
* 0x4487db0 takes the live position and leverage, or uses default
  leverage from 0x420adb0. It passes the oracle, signed position,
  side, limit and **original quantity** with byte +0x41 clear to
  0x4483bb0. At 0x4483c09..0x4483c10 the clear byte selects the
  negated quantity. Lookup and creation precede multiplication.
  A product overflow exits without updating the row. If either
  subtraction would give a negative amount, 0x4483feb skips both
  side stores and the refresh of oracle, position and leverage.
* 0x44840f8 adds the new margin before subtracting the old margin.
  Both operations saturate and report separately. The normal and
  underflow arms at 0x448426d and 0x448412d converge at 0x448426f
  for zero side values. Zero quantities too cause 0x4718140 to
  remove the asset. 0x4718230 removes the user only when the
  aggregate and remaining entry count are both zero.

## Validation

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-release/verify.py`.
The static replay covers 2,814 cases, 518 aggregate diagnostics and
21 detected mutations. There are 1,866 retained rows, 321 user
entries without an asset, and 627 absent users. One initial edit
of 0x448426d on the aggregate-underflow fixture had no effect as
that path uses 0x448412d. Both paths now have separate controls.
Checks compare account count, holder and asset presence, aggregate,
seven asset fields and ordered diagnostic sites. Ignored
work/exchange115/perp-release retains raw inputs and both outputs.

Replay starts at 0x23cfe95 with the removed ordinary order and ends
at 0x23d02a2. It supplies the user map entry, set removal, DEX pointer,
ordinary account map and secondary index helpers. The native search
for membership, count arithmetic, DEX-local price addressing, margin
lookup and arithmetic, and the single-entry erasures run in the
interpreter. Allocation, memory operations, diagnostic calls and
hash seeds use the resting replay assumptions. The Rust entry takes
membership as an explicit input. This check excludes the intervening
status event, trigger orders, the special slot +0x68 value 10,
full secondary-index semantics, rollback and the caller's book
insertion. No captured binary ran.
