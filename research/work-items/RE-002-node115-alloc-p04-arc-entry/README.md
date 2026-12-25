RE-002 node #115: BTreeMap VacantEntry<32-byte key, Arc<T>>::insert_entry (alloc), consensus RPC transaction store

Result: the node #115 function at 0x51f01c0..0x51f033f (383 bytes, one complete .eh_frame FDE) equals the Rust
1.95.0 ThinLTO build of this packet outside its 11 relocation fields, and its exception table is equal
(records.json, offline.log). Every operand resolves consistently, among them the two Arc::drop_slow calls through
GOT slot 0x64e4cb8 to 0x5a8e7c0 (already registered as Arc::drop_slow) and the direct call to insert_recursing
0x4c5e3f0 (already registered).

Observations
- Leaf node size 0x1c8: 11 keys of 32 bytes at +0x000, parent +0x160, 11 eight-byte values at +0x168,
  parent_idx +0x1c0, len +0x1c2. The value is dropped with lock dec and Arc::drop_slow, so V = Arc<T>.
- Its only caller 0x57e6a65 is inside the L1Map insert 0x57e69b0 (ring rows of 40 bytes, tree fallback), which is
  called from 0x4fbbe64 in the consensus RPC transaction store wrapper 0x4fbbdc0 (already registered) and 0x5a88977.
- Codegen-unit sweep (offline.log): 3,792 bytes (callers merged) at 1 unit, 380 at 2, 383 at 4, 6, 8 and 16 units,
  always with two GOT calls to drop_slow. The packet builds with 6.
- One-crate control (offline.log): with the Arc payload type defined in the probe crate, drop_slow is called
  directly (two PLT32 calls) and the function is 381 bytes, so it does not match.

Inferences
- The GOT calls show that Arc<T>::drop_slow for this T was already instantiated in a crate upstream of the one
  holding the L1Map insert. The real crate boundary and the real T are not established here.
- Owner: consensus (caller chain above), dependency rust-alloc. The code itself is standard-library generic code.

Stand-ins (not claimed as #115 source)
- up/src/lib.rs: Inner([u64; 4]) and drop_arc, only to put Arc<Inner>::drop_slow upstream.
- bin/src/main.rs: the L1Map operations of RE-001-node115-alt-l1map-ops for Bytes<32> => Arc<Inner>.

Reproduce
  python3 -B research/work-items/RE-002-node115-alloc-p04-arc-entry/rebuild.py            (replay from bodies.bin)
  python3 -B research/work-items/RE-002-node115-alloc-p04-arc-entry/rebuild.py --build DIR (rebuild and compare)
  python3 -B research/work-items/RE-002-node115-alloc-p04-arc-entry/offline.py DIR > offline.log
  python3 -B -m unittest tests.test_node115_alloc_p04_arc_entry

The comparison reuses RE-001-node115-alt-l1map-rows/rebuild.py. Static only: nothing is executed from #115.
