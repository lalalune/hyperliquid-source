RE-001 (issue 3906) | node 115 checked-arithmetic event recorder, reset and two map conversions: relocation-qualified identity

Target: Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source: src/node115-overflow-event (src/overflow_event.rs, src/adaptive_map.rs),
compiled inside the ThinLTO probe binary in probe/ (rustc 1.95.0, lto=thin,
codegen-units=16, overflow-checks=true, tikv-jemallocator 0.6.0 as global
allocator, -C save-temps, vendored parking_lot 0.12.3). The compared bytes
are post-ThinLTO node115_overflow_event object sections. This is the node
build profile recorded in RE-002-node115-thinlto-std-vendor-census.

Observed (offline.log, produced by replay.py on the committed tree). Four
exact FDE extents. 0x4524e40 was already registered by this packet's earlier
commit 9bbad68e7f (the later rebuild moved it to the ThinLTO probe build);
the other three had no registered window before this packet:
- 0x4524e40..0x4524fb1 (369 bytes) overflow_event. GOT slot 0x64e4ea8 and
  1047 call [GOT] sites, the most-called uncovered helper in the foundation
  GOT scan. 26 relocation fields; all 265 non-relocation bytes equal.
- 0x4524c20..0x4524e33 (531 bytes) reset. GOT slot 0x64e6b50, 3 call sites.
  37 relocation fields; all 383 non-relocation bytes equal.
- 0x3dd6300..0x3dd65c1 (705 bytes) Vec::from_iter collecting Kind, Site
  pairs from a BTreeMap IntoIter. Its one direct caller is 0x3cdedcd inside
  0x3cded00. 14 relocation fields; all 649 non-relocation bytes equal.
- 0x3888780..0x388890f (399 bytes) BTreeMap::from_iter collecting Kind, Site
  pairs from a VecDeque IntoIter. Its one direct caller is 0x3cdeee1 inside
  0x3cded00. 9 relocation fields; all 363 non-relocation bytes equal.
- The two conversion windows are rustc 1.95.0 alloc generics instantiated on
  these types. They are registered with dependency rust-alloc, so they do
  not count as first-party bytes. replay.py selects each one by the symbol
  that the probe AdaptiveMap insert calls, not by size.
- Every single-bit mutation of a non-relocation source byte is rejected
  (2120, 3064, 5192 and 2904). replay.py asserts all 86 destinations and
  checks that each relocation symbol resolves to a single address. The static
  EVENTS resolves to 0x64fdb00: lock word at +0, map at +8, LazyLock once
  word at +0x28. The direct calls go to 0x3cded00 (AdaptiveMap insert),
  0x3904070 (BTreeMap IntoIter dying_next), 0x43bd910 (RawVec reserve),
  0x3dbaa40, 0x3592d90 and 0x43769a0 (insertion sort). The GOT calls go to
  0x5c87d50 (Once::call), 0x5bb2440 and 0x5bb35f0 (parking_lot lock and
  unlock slow paths), 0x1681da0 (add overflow panic), 0x1680cab
  (panic_in_cleanup), 0x6355830 (_rjem_malloc), 0x635de30 (_rjem_sdallocx)
  and 0x36f0a20 (driftsort_main). The Locations decode to
  z_vendor/parking_lot/src/raw_rwlock.rs:1145:45 (the deadlock_acquire
  address + 1 overflow check) and std once.rs:219:20.

Key type: Kind is a fieldless enum with exactly 12 variants. With a u8 key,
Vec::from_iter keeps a None test on the str pointer of each item; the target
has none, because the Option niche moves into the enum. 0x3888780 stores
the byte 13 (variant count + 1) as a nested Option niche, and a 20-variant
enum stores 21 there instead. Both comparisons are from scratch builds and
are not part of offline.log; the committed 12-variant build matches. Callers
pass kinds 0, 10 and 11. The variant names are unknown.

Negative result kept from the earlier version of this packet (scratch build,
not part of offline.log): a pub insert compiled with codegen-units=1 is
called through the GOT (6-byte call), where the target has a 5-byte direct
call.

Callers (static reads, not part of the asserted windows): call sites pass a
kind in edi and a panic Location in rsi after an overflowing add or sub,
then continue with a saturated value. One example is
l1/src/qtys/impl_wei.rs line 6. The recorder copies 20 bytes of the
Location (file pointer, length, line).

Lead, not matched: the map insert at 0x3cded00 (1177 B). The map source
now goes through an Entry API, mirroring base::l1_map (src/node115-base/src/l1_map.rs):
entry demotes a tree below 32 entries, promotes a deque on a miss at 64
entries, and the occupied and vacant paths bounds-check the deque index with
"Out of bounds access". Observed (offline.log, "insert 0x3cded00 lead"): the
post-ThinLTO insert is 1187 B; target and source both have 268 instructions;
265 align with equal mnemonics and 232 of those also have equal operands. The
only instruction-level change in control flow is the small-path dispatch on the
search result: cmp rax,0x1 / jne in the target, test al,0x1 / je here. The other
operand differences are stack offsets: the B-tree IntoIter, the deque-insert
temporary and the spilled return pointer sit in different slots. No window is
registered for 0x3cded00.
Inference: a standalone (inline(never)) entry from the same source emits
cmp rax,0x1, so the remaining dispatch difference likely depends on how entry
is inlined into insert. That build is a scratch result and is not part of offline.log.

Negative results from scratch builds in this run (not part of offline.log):
- With insert private in the recorder codegen unit, LLVM specialises the
  callee on the constant EVENTS address and drops the self argument.
- A one-module crate with the default codegen-units merges tiny units into
  one and inlines insert, so the recorder grows far past 369 bytes.
- Assigning a new map straight into the write guard builds the new value
  before taking the lock, because Rust evaluates the right-hand side first.
  The target locks first, as the two-statement form in reset does.
- Without the jemalloc global allocator, reset frees the deque buffer through
  __rust_dealloc with align 8. The target calls sdallocx with flags 0.

Inference: the target callee sits in another codegen unit of the same crate.
rustc places a generic method instance by its self type, so the adaptive map
is probably a generic type. Other packets reconstruct the same shape as
SmallMap (src/node115-risk-spot-hold-reserve and others): a sorted VecDeque
of key-value pairs that becomes a BTreeMap when a new key arrives at 64
entries and returns to a deque when the map is below 32 entries. 0x455b8d0
(binary_search_by), 0x4546eb0 (VecDeque insert_mut), 0x370b060
(VacantEntry insert_entry) and 0x3904070 are the other callees of the
insert. Other packets have already registered them, so this packet claims
no credit for them. Unknown: the original names and module paths. The
insert body 0x3cded00 (1177 bytes) is NOT matched. offline.log prints the
reconstruction insert size, and that insert only localizes the target.

Registration: research/byte-windows/fp-foundation.json holds
node115-fp-foundation-overflow-event-4524e40 (bodies.bin offset 0),
-4524c20 (offset 369), node115-fp-foundation-overflow-event-mono-3dd6300
(offset 900, dependency rust-alloc) and -mono-3888780 (offset 1605,
dependency rust-alloc). Their relocation records come from windows.json.
evidence_sha256 pins are recorded for bodies.bin and windows.json.
Behaviour tests: src/node115-overflow-event/tests/overflow_event.rs. These
are four function windows; the foundation identity gate stays open.
