# RE-006 node 115: far-from-price cancel twins 0x58f6d70 / 0x58f73d0 (partial, unequal extent)

Component: orderbook. Both functions take a book (users L1Map at +0xe8, slab of 0x110-byte entries, by-oid map)
and a reference price, and cancel every resting or waiting order whose limit price is more than 1% away from it.

## Observations (from the node 115 disassembly; numbers recorded in offline.log and compiled.json)

- 0x58f6d70..0x58f73c0 and 0x58f73d0..0x58f7a20, 1,617 B each, frame sub rsp, 0x198. The two bodies have the
  same shape; the only differing callee is the per-order cancel: 0x58e0280 in the first, 0x58e0fa0 in the second
  (both registered in RE-006-node115-orderbook-p03-lifecycle).
- Callees: users btree next 0x5135280, BTreeSet from_iter 0x53483d0 (the all-mode cancel selector of
  RE-006-i3915-cancel-selector), dying_next 0x51e1590, by-oid index lookup 0x4ef4010.
- Per order: d = limit_px (u64 at slab entry +0xb0) as f64 / px as f64 - 1.0 (constant -1.0 at 0x458dc8), negated
  when the side byte +0xd2 is set, compared with 0.01 (0x458e48). Hits are pushed as (oid, user) into a 32-byte-row
  Vec, then each is cancelled with reason 8.

## Result (partial)

record.py builds far.rs with rustc 1.95.0 (rlib at 3 codegen units, thin-LTO bin, both with
-Cllvm-args=-import-instr-limit=60; post-LTO object read; nothing built is run). One built body (1,633 B, frame
0x188) is compared with both node 115 copies: 300 of 347 target instructions are equal with registers masked
(257 with operands exact). This is NOT a match. One compiled body stands in for both copies, which differ in
their cancel callee only.

## Inferences and unknowns

- Type layouts are inferred from field offsets; names are guesses; cancel and index_of are unwind-capable
  placeholders.
- Build devices (not claims about the node): the import limit keeps btree Iter::next out of line as in the target;
  far lives in mod book with the generic items at the root so RawVec grow_one shares its unit (that makes the
  push block match: len kept in a register).
- Known gaps: users Iter Small-arm None path is tail-duplicated in the build; the selector iterator init is
  scheduled before the waiting-map init; frame 0x188 vs 0x198 and two alignment spots.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-far-cancel-58f6d70/record.py --out SCRATCH

tests/test_orderbook_p03_far_cancel_58f6d70_115.py checks the bodies, the records and the registry windows.
