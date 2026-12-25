RE-010-node115-wei-pair-closure-sum

Node #115 functions 0x2c622f0 and 0x55ded30 (661 B each, FDE extents) are compiled from the source in
this packet: probe.rs plus l1/src/qtys/impl_wei.rs, built with cargo 1.95.0 (cdylib, thin LTO,
codegen-units 16, overflow checks, jemalloc 0.6.0). verify.py rebuilds them and compares with the target.
Result: both bodies are equal outside relocation fields (1,322 B, 1,244 raw-equal); every operand
reaches the expected kind of destination. Owner: component assets (function-owner table rule
inlined-location: the only Location is l1/src/qtys/impl_wei.rs:6:1). First-party code.

Observations (from the target and the rebuild)
- Arguments: rdi &self (fields at +0x60, +0x80, +0x670 used by the closure), rsi a second reference,
  rdx an amount (u64), cl a flag byte, r8 &Book, r9 a u64 that lands in the accumulator.
- Locals: Cow::Borrowed(book) at rsp+0x88 (tag 0x8000000000000001 = Borrowed, a niche of the
  L1Map VecDeque capacity; 0x8000000000000000 = Large); accumulator Acc { x, map: L1Map::new() }
  at rsp+0x58 with the map at +0 and x at +0x20.
- One closure over (&self, &other, &amount, &flag, &mut cow, &mut acc) is called with kind 3 and 0;
  the closure is out of line (#115 0x2c62590, 650 B; the 0x55ded30 copy calls 0x55defd0, 9,978 B).
- The function returns (a, b + a) with the Wei add: on overflow it calls overflow_event (GOT 0x64e4ea8 ->
  0x4524e40) with kind 0 and the Location l1/src/qtys/impl_wei.rs line 6 column 1, then saturates.
  The source reproduces this Location from its own path: the add impl comes from a macro invoked on
  line 6, column 1 of that file.
- The accumulator and the Cow book are dropped inline (B-tree IntoIter loops over dying_next 0x2446d20
  and 0x2444fa0, VecDeque buffers freed with sdallocx). The landing pads call drop_in_place of the
  accumulator (0x2c911a0) and of the Cow (0x2ca3780); this build reproduces both pad callees
  outside relocations (callee_equal in records.json; both were already registered).

Inferences
- The closure body in probe.rs is a stand-in: it uses every capture in the target's order, but its
  code is not the node's closure (not compared). Type names (Book, Acc, Ex, Other, Kind) are invented;
  value sizes (184-byte and 40-byte map entries) come from the target's free sizes.
- Acc must be declared { x, map } (the layout still puts map first): declared map-first, LLVM stores
  x after the map init (29 bytes differ). Without a second consumer of each B-tree IntoIter
  (sum_a, sum_b), dying_next is inlined into BTreeMap::drop and settle shrinks to 385 B.
  Both controls run with verify.py --forms (offline.log).

Unknowns
- The real names and the closure's own body (0x2c62590 / 0x55defd0) are not established.

Commands: python3 verify.py --self-test (records against the target, 8 negative controls),
--rebuild (two bodies rebuilt identical), --forms (negative source forms), --generate.
