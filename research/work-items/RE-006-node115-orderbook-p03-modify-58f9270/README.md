# RE-006 node 115: order-modify lookup twins 0x58f9270 (perp) / 0x58f9900 (spot) (partial, unequal extent)

Component: orderbook. Both functions find the order a modify request names and check that the new order may
replace it.

## Observations (from the node 115 disassembly; numbers recorded in offline.log and compiled.json)

- 0x58f9270..0x58f98f7 and 0x58f9900..0x58f9f87, 1,672 B each, frame sub rsp, 0x88, same shape.
- Shape: fn(book, user, id: Oid(u64) | Cloid([u8;16]), check: bool, new) -> Result<Option<(u64, Terms)>, L1Err>.
  A cloid is resolved through the by-user cloid map at book +0x38 (0x4716950, then 0x4716730 on the entry).
  An oid waiting as a trigger order gives error 0x3c. The order is looked up by oid, then among waiting orders.
  When it is missing the result is Ok(None) if check is set, else error 0x3b. Error 0x3c is also returned when
  reduce_only (+0xa0) or side (+0xb2) differ from the new order (+0x31 / +0x30), or when the new order is a Limit
  (+0x19 == 2) and the old one has a parent link. With check set the result is Ok(Some((oid, terms.clone()))),
  using Terms::clone 0x59678c0. Otherwise a resting order needs kind Limit and goes through a time-in-force jump
  table at 0x936ea4 (0 ok, 2 rewritten, 1/3/4 rejected), and a waiting order must not be a Limit.

## Result (partial)

record.py builds book.rs with the build() of RE-006-node115-orderbook-p03-lifecycle/census.py (rustc 1.95.0, rlib
at 4 codegen units, thin-LTO bin, post-LTO object read; nothing built is run). Built 1,688 B (perp) and 1,685 B (spot)
against 1,672 B, frame 0x88 like the target. 394 (perp) and 391 (spot) of the 398 target instructions are equal,
with registers masked and with operands exact alike. The previous source gave 331 and 321.
This is NOT a match: the extents still differ.

## What the closer source shows

Each change below removed a difference from the target; the shapes are inferences from code generation, not proof of the
original text.

- The trigger-order test is a separate statement before the main lookup, and the test on the waiting map is a method of
  the user state that takes the id by value (`users.get(user)?.trigger(oid)`).
- The kind of the new order is copied out before the checks. This gives the `mov eax,eax` in front of the
  time-in-force jump table at 0x936ea4.
- reduce_only is tested alone; side and the parent-and-Limit condition are one `||` chain, with the parent tested first.
  This gives `sete cl; and cl,[rsi+0x10]; cmp cl,1` in the perp body. An earlier revision of this file said that no
  source form reproduced it; that was wrong.

## Inferences and unknowns

- Type layouts are inferred from field offsets; names are guesses; callees are unwind-capable placeholders.
- Build devices (not claims about the node): L1Map<u64,Waiting>::get has no inline attribute and Terms::clone is
  inline(never), so MemCpyOpt writes the clone straight into the return slot as in the target. The id test is
  written with a matches! helper (is_oid) so rustc emits icmp eq tag,0 as in the target. The spot instance carries
  target_feature(sse2) so that the two instances stay separate.
- Known gap, both bodies: the target stores the id to [rsp+0x30] before the first user lookup, the build stores it after
  that lookup. The other size difference is alignment padding that follows from it.
- Known gap, spot only: the build has `test [rsi+0x10],cl` where the target has the and/cmp pair.
- Negative results: taking the id by reference moves the store to the right place, but then one of the two waiting
  lookups gets its Small/Tree blocks in the opposite order. Writing the by-oid lookup as an early exit fixes that order
  and leaves only different spill slots (built 1,659 B). About 2,500 combinations of lookup, result, check and cloid
  forms (editions 2021 and 2024) never gave the right block order and the right spill slots together.

## Related code

0x23e7280..0x23e793e and 0x23e7940..0x23e7ffe (1,726 B each, no registry window when this was written) contain the same
checks, errors 0x3b/0x3c, Terms offsets and both instruction idioms, with the by-oid index lookup inlined. They look like
another pair of instances of this function; this packet does not rebuild them.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-modify-58f9270/record.py --out SCRATCH

tests/test_orderbook_p03_modify_58f9270_115.py checks the bodies, the records and the registry windows.
