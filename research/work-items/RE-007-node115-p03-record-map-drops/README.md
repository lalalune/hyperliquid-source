RE-007 · node #115 drops of a record vector with an address-keyed map, or a message (3 functions)
================================================================================================

- Component ID: exchange drop glue (rust-core dependency), issue 11390 (rust-core part p03).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14) standard library and tikv-jemallocator 0.6.0, locked in
  probe/recmap/Cargo.lock; own probe code in [probe/recmap/src/main.rs](probe/recmap/src/main.rs), built from the
  probe of [RE-007-node115-container-drops](../RE-007-node115-container-drops/) with the same `leaf!` and `users!` devices.
- Claim status: observation for the byte comparisons, offsets, drop order and callees; inference for the stand-in
  types. Partial, no gate change.

Registered (1,848 bytes, 1,756 raw-equal)
-----------------------------------------

| Address | Bytes | Record size | Record drop callee | Probe type |
|---|---|---|---|---|
| 0x2430af0 | 616 | 0x278 | 0x23007c0 | `uk::Rc` |
| 0x24315b0 | 616 | 0x288 | 0x23023a0 | `uk2::Rc` |
| 0x29e6de0 | 616 | 0x288 | 0x23023a0 | `uk2::Rc` (same compiled body as 0x24315b0) |

All three come from one crate built with 16 codegen units (`build.sh`). `offline.log` holds the build, the rebuild
and the offline check: 0 differences outside 24 relocation fields, 99 one-bit and 3 one-byte-shift controls rejected.

Observations
------------

- Word +0x0 is a vector capacity. The value MIN selects the second variant, whose word +0x8 is a byte-buffer capacity
  tested with `js` and `je` (more than one niche value below zero) and freed with size = capacity.
- Otherwise: a vector at +0x0 (capacity, pointer, length) of 0x278- or 0x288-byte records, each dropped by a call that
  has no landing pad, then its buffer; then a map at +0x18. Map word +0x18 equal to MIN selects a B-tree at +0x20,
  drained through calls to 0x24432e0 (`btree::map::IntoIter::dying_next`, a registered window); else a ring of
  0x30-byte rows at +0x18 (capacity, pointer, head, length), both slices walked inline.
- Ring rows hold a vector of 8-byte items at row +0x18; B-tree leaves hold it at leaf +0x8 + 0x18 * index. Both
  offsets fit `L1Map<[u8; 20], Vec<u64>>`: a 20-byte key keeps the tuple order (key first) and its smaller alignment
  puts the value array before the key array in the leaf.
- 0x24315b0 and 0x29e6de0 are byte-identical (same callees); 0x2430af0 differs only in the record size and callee.

Inferences and unknowns
-----------------------

- Stand-ins: the records are `[u64; 79]` / `[u64; 81]` with a no-unwind drop named after the node callee; the
  message variant is `enum Eb { X, S(String), Z }`. The real type names are not recovered; the earlier allocation label `UniqueKeyState<..>` does not fit,
  because the repository's `UniqueKeyState` is a struct of a quorum status and a map.
- The probe's own `dying_next` instance does not equal the node's 0x24432e0 (records.json: 770 bytes differ), so the
  call is credited to the registered window, not to this probe; the exact key and value types are not proven by it.
- Callers (unregistered): 0x23e3163, 0x23e3272, 0x23e336e, 0x23ebe47 call 0x2430af0; 0x23ea2b3 calls 0x24315b0;
  0x29ae450, 0x29ae549 call 0x29e6de0. Owner component `exchange` follows the registered record drops 0x23007c0 and
  0x23023a0.

Reproduce: `build.sh OUT`, then `python3 -B tools/packet.py . --rebuild --objects OUT/objects` and
`python3 -B tools/packet.py . --check` (offline). The test is `tests/test_node115_p03_record_map_drops.py`.
