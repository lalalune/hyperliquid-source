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
at 4 codegen units, thin-LTO bin, post-LTO object read; nothing built is run). Built 1,696 B (perp) and 1,704 B (spot),
frame 0x88 like the target. With registers masked, 331 (perp) and 321 (spot) of the 398 target instructions are equal.
This is NOT a match.

## Inferences and unknowns

- Type layouts are inferred from field offsets; names are guesses; callees are unwind-capable placeholders.
- Build devices (not claims about the node): L1Map<u64,Waiting>::get has no inline attribute and Terms::clone is
  inline(never), so MemCpyOpt writes the clone straight into the return slot as in the target. The id test is
  written with a matches! helper (is_oid) so rustc emits icmp eq tag,0 as in the target.
- Known gaps: the target tests the Limit-and-parent condition as sete; and cl,[t+0x10]; cmp cl,1 (no source or
  llc form tried reproduces it); waiting-get Small/Tree block order; one movzx/mov before the time-in-force table.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-modify-58f9270/record.py --out SCRATCH

tests/test_orderbook_p03_modify_58f9270_115.py checks the bodies, the records and the registry windows.
