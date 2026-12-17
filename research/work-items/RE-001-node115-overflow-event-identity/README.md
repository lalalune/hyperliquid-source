RE-001 (issue 3906) | node 115 checked-arithmetic event recorder and reset: relocation-qualified identity

Target: Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source: src/node115-overflow-event (src/overflow_event.rs, src/adaptive_map.rs),
compiled inside the ThinLTO probe binary in probe/ (rustc 1.95.0, lto=thin,
codegen-units=16, overflow-checks=true, tikv-jemallocator 0.6.0 as global
allocator, -C save-temps, vendored parking_lot 0.12.3). The compared bytes
are post-ThinLTO node115_overflow_event object sections. This is the node
build profile recorded in RE-002-node115-thinlto-std-vendor-census.

Observed (offline.log, produced by replay.py on the committed tree):
- 0x4524e40..0x4524fb1 (369 bytes, overflow_event) and 0x4524c20..0x4524e33
  (531 bytes, reset) are exact FDE extents. Neither had a registered window
  before this packet. GOT slot 0x64e4ea8 points at the recorder and 1047
  call [GOT] sites use it, the most-called uncovered helper in the foundation
  GOT scan. GOT slot 0x64e6b50 points at reset, with 3 call sites.
- Recorder: 369 source bytes, 26 relocation fields, all 265 non-relocation
  bytes equal, all 2120 single-bit mutations rejected.
- Reset: 531 source bytes, 37 relocation fields, all 383 non-relocation bytes
  equal, all 3064 single-bit mutations rejected.
- replay.py asserts all 63 destinations and checks that each relocation symbol
  resolves to a single address. The static EVENTS resolves to 0x64fdb00:
  lock word at +0, map data at +8, LazyLock once word at +0x28. The direct
  calls go to 0x3cded00 (AdaptiveMap<u8, Site>::insert) and 0x3904070
  (BTreeMap IntoIter dying_next). The GOT calls go to 0x5c87d50 (std Once::call),
  0x5bb2440 (parking_lot lock_exclusive_slow), 0x5bb35f0
  (unlock_exclusive_slow), 0x1681da0 (panic_const_add_overflow), 0x1680cab
  (panic_in_cleanup) and 0x635de30 (_rjem_sdallocx, slot 0x64df4a0).
  0x63f0a50 is _Unwind_Resume. The two Locations decode to
  z_vendor/parking_lot/src/raw_rwlock.rs:1145:45 (the deadlock_acquire
  address + 1 overflow check) and std once.rs:219:20. The closure vtable
  0x648f290 has size 8 and align 8.
- In the probe, AdaptiveMap::insert is defined in a different post-ThinLTO
  unit from the recorder (replay.py asserts this). The call stays a direct
  call that keeps its self argument, as in the target.

Callers (static reads, not part of the asserted windows): call sites pass
kind 0 in edi and a panic Location in rsi after an overflowing add or sub,
then continue with a saturated value. One example is l1/src/qtys/impl_wei.rs
line 6. The recorder copies 20 bytes of the Location (file pointer, length,
line).

Negative results from scratch builds in this run (not part of offline.log):
- With insert private in the recorder codegen unit, LLVM specialises the
  callee on the constant EVENTS address and drops the self argument.
- A one-module crate with the default codegen-units merges tiny units into
  one and inlines insert, so the recorder grows far past 369 bytes.
- *EVENTS.write() = AdaptiveMap::new() builds the new value before taking
  the lock, because Rust evaluates the right-hand side first. The target
  locks first, as the two-statement form in reset() does.
- Without the jemalloc global allocator, reset frees the deque buffer through
  __rust_dealloc with align 8. The target calls sdallocx with flags 0.

Inference: the target callee sits in another codegen unit of the same
crate. rustc places a generic method instance by its self type, so the
adaptive map is probably a generic type. Other packets reconstruct the same
shape as SmallMap<K, V> (src/node115-risk-spot-hold-reserve and others):
a VecDeque<(K, V)> that becomes a BTreeMap<K, V> when a new key arrives at
64 entries and returns to a deque when the map is below 32 entries.
Unknown: the original names and module paths. The body of 0x3cded00
(1177 bytes) is NOT matched. offline.log prints the reconstruction insert
size, and that insert only localizes the target.

Registration: both windows are in research/byte-windows/fp-foundation.json
as node115-fp-foundation-overflow-event-4524e40 (source offset 0 into
bodies.bin) and node115-fp-foundation-overflow-event-4524c20 (offset 369).
Their relocation records come from windows.json. evidence_sha256 pins are
recorded for bodies.bin and windows.json. Behaviour tests:
src/node115-overflow-event/tests/overflow_event.rs. These are two function
windows; the foundation identity gate stays open.
