RE-001 (issue 3906) | node 115 checked-arithmetic event recorder: relocation-qualified identity

Target: Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source: src/node115-overflow-event/src/overflow_event.rs and src/adaptive_map.rs,
built with cargo build --release --lib (rustc 1.95.0, codegen-units=16 set
explicitly, crate-local ThinLTO, overflow-checks=true, -C save-temps, vendored
parking_lot 0.12.3 from src/net-utils/vendor). The compared bytes are the final
codegen-unit object section.

Observed (offline.log, produced by replay.py on the committed tree):
- FDE 0x4524e40..0x4524fb1 (369 bytes) had no registered window before this
  packet. GOT slot 0x64e4ea8 points at it and 1047 call [GOT] sites use it,
  the most-called uncovered helper in the foundation GOT scan.
- The source section is 369 bytes with 26 relocation fields (104 bytes). All
  265 non-relocation bytes are equal to the target. All 2120 single-bit
  mutations of those bytes are rejected.
- replay.py asserts all 26 destinations and checks that each relocation symbol
  resolves to a single address. The static EVENTS resolves to 0x64fdb00:
  lock word at +0, map data at +8, LazyLock once word at +0x28. The direct call
  resolves to 0x3cded00 (AdaptiveMap<u8, Site>::insert). The GOT calls are
  0x5c87d50 (std Once::call), 0x5bb2440 (parking_lot lock_exclusive_slow),
  0x5bb35f0 (unlock_exclusive_slow), 0x1681da0 (panic_const_add_overflow) and
  0x1680cab (panic_in_cleanup). 0x63f0a50 is _Unwind_Resume. The two
  Locations decode to z_vendor/parking_lot/src/raw_rwlock.rs:1145:45 (the
  deadlock_acquire address + 1 overflow check) and std once.rs:219:20. The
  closure vtable 0x648f290 has size 8 and align 8.
- In the source build, AdaptiveMap::insert sits in a different codegen unit
  from the recorder (replay.py asserts this), so the call stays a direct e8 call
  that keeps its self argument, as in the target.

Callers (static reads, not part of the asserted window): call sites pass kind
0 in edi and a panic Location in rsi after an overflowing add or sub, then
continue with a saturated value, for example l1/src/qtys/impl_wei.rs line 6.
The recorder copies 20 bytes of the Location (file pointer, length, line).

Negative results, all in this run and not committed as source:
- With insert private in the same codegen unit, LLVM specialises the callee on
  the constant EVENTS address and drops the self argument (movzx esi, dil).
- A one-module crate with the default codegen-units merges tiny units into one
  and inlines insert, so the recorder grows far past 369 bytes. The same happens under
  crate-local ThinLTO when insert is imported into the caller's unit.
  These scratch builds are not part of offline.log.
- A pub insert compiled with codegen-units=1 is called through the GOT
  (6-byte call), where the target has a 5-byte direct call.

Inference: the target's callee sits in another codegen unit of the same crate,
which places a generic method instance by its self type. The adaptive map is
therefore a generic type, here AdaptiveMap<K, V>. Its observed shape: a
VecDeque<(K, V)> that becomes a BTreeMap<K, V> when a new key arrives at 64
entries and returns to a deque when the map is below 32 entries. 0x4524c20
(GOT 0x64e6b50) is the only other code that addresses the map, and it resets
it. Unknown: the original names and module paths, and whether the original
crate also builds with codegen-units=16. The body of
0x3cded00 (1177 bytes) is NOT matched. The reconstruction's insert size is printed in
offline.log and only localizes it.

Registration: 0x4524e40..0x4524fb1 (369 bytes) is registered in
research/byte-windows/fp-foundation.json as
node115-fp-foundation-overflow-event-4524e40, source offset 0 into bodies.bin.
Its 26 relocation records come from windows.json. evidence_sha256 pins are
recorded for bodies.bin and windows.json. Behaviour tests:
src/node115-overflow-event/tests/overflow_event.rs. This is one function
window; the foundation identity gate stays open.
