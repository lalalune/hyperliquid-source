# RE-001 · node 115 · BTreeMap clone_subtree for maps keyed by or holding L1Map pairs (foundation, rust-alloc)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- 0x521f930, 0x52273c0, 0x522d510 and 0x5236aa0 are four 1,125-byte complete .text FDEs, byte-identical outside
  rip-relative and call displacements. Each is a recursive B-tree clone_subtree: leaf nodes of 0x2d0 bytes and
  internal nodes of 0x330 bytes (len at +0x2ca, parent at +0x2c0, edges from +0x2d0), keys of 0x40 bytes from +0,
  no value bytes. Every key is copied by an out-of-line 398-byte clone (0x514be50, 0x514c490, 0x514c620,
  0x514c300: registered RE-010-i3919 copies of the "pair of L1Maps" clone) and dropped on unwind by two
  out-of-line drops of equal code per copy.
- 0x521e020 and 0x521e620 are two 1,522-byte FDEs of the same kind for u64 keys and 40-byte values (leaf 0x220,
  internal 0x280, keys from +8, values from +0x60). The value is a flag byte at +0x20 (read first) and a 32-byte
  L1Map at +0: tag 0x8000000000000000 in the first word selects the tree form, which is cloned by calling one of
  the 1,125-byte functions above (0x521e020 calls 0x522d510, 0x521e620 calls 0x521f930); the ring form is cloned by
  the registered VecDeque clone 0x584a2e0 / 0x582d7b0.
- 0x5210640 and 0x5230e20 are two 1,771-byte FDEs of the same kind for u64 keys and 72-byte values (leaf 0x380,
  internal 0x3e0, values from +0x60): a 32-byte L1Map at +0 and a two-variant enum at +0x20 whose variant 0 carries
  32 bytes at +0x21 (copied only when the tag is 0, the tag rebuilt as 0 / 1). Both call the same registered inner
  clone_subtree 0x522afe0 (96-byte entries) and different registered VecDeque clones (0x5856880, 0x584e2e0).
  Option<[u8; 32]> and custom enums with derived Clone give 1,698 bytes; std Result<[u8; 32], ()> gives the
  node shape (scratch builds, not in offline.log).
- 0x5227db0 is a 1,674-byte FDE of the same kind for [u8; 20] keys (from +0x1c0) and 40-byte values (from +8; leaf
  0x2a0, internal 0x300, parent at +0). The value is a 32-byte L1Map at +0 whose tree form calls the registered inner
  clone_subtree 0x523b5b0 and whose ring form calls the registered VecDeque<([u8; 20], [u64; 3])> clone 0x58328b0, and
  a u64 at +0x20 that the node loads before the map clone. Stand-in VB { n: u64, m: L1Map<[u8; 20], [u64; 3]> }
  (the u64 declared first, laid out after) gives the node body; declaring the map first gives 1,690 bytes (scratch
  build, not in offline.log).
- Four more FDEs of the same kind (2026-12-23), each calling registered inner clones:
  0x5213f40 (1,674 B): [u8; 20] keys, the V40 value of 0x521e020 (flag byte at +0x20, L1Map<P2-like, ()> at +0; inner
  clone_subtree 0x52273c0 of this packet, VecDeque clone 0x584eee0).
  0x521bdc0 (1,961 B): [u8; 32] keys, the V72 value of 0x5230e20 (inner 0x521a4f0, VecDeque 0x58396d0).
  0x5220460 (1,958 B) and 0x5223ae0 (2,083 B): [u8; 32] and 64-byte keys, a 72-byte value with a Result-like enum at +0
  (tag byte, 8-aligned 32-byte payload at +8) and an L1Map with 96-byte entries at +0x28 (inner 0x5226870 / 0x5225e10,
  VecDeque 0x5849e20 / 0x5848700). Stand-ins W8 {o: Result<[u64; 4], ()>, a: L1Map<[u64; 4], P2>} and
  W8b {o: Result<[u64; 4], ()>, a: L1Map<[u32; 8], P2>}. In scratch builds (not in offline.log) the inner map key type
  and the set of other instances in the probe changed only the register allocation of the first loop (rbp / r13
  swapped, 214 and 424 differing bytes); the committed probe is one in which all eighteen windows compare equal, so
  the inner key types are probe choices, not recovered types.
- 0x52346e0 (1,625 B): u64 keys and 48-byte values (leaf 0x278) {L1Map<[u8; 32], V2> at +0, a 12-byte (i32, u32, u32) time at
  +0x20}; the unwind drops it calls carry registered alt_state_decode EpochState labels (0x51c1a00, 0x51b2b80), so this is
  the BridgeEpoch -> EpochState map layout. Stand-in ES {v: L1Map<[u8; 32], VS>, t: Tm} with the ValidatorState and Time
  layouts of RE-001-node115-p06-epochstate-collect and key BE(u64). The probe's inner clone_subtree of L1Map<[u8; 32], VS>
  (1,859 B) also compares equal with 0x523c910 and 0x39221a0, both registered elsewhere (not claimed here).
- Three more (2026-12-23): 0x5228440 (1,445 B), [u8; 20] keys and 32-byte values {BTreeSet<[u8; 20]> at +0, u64 at +0x18}
  (inner key-only clone_subtree 0x521b4d0, registered; the 968-byte probe instance equals it). Stand-in R1 {s, n}; a
  (BTreeSet, u64) tuple gives 1,349 B (scratch). 0x5235990 (1,486 B), [u8; 32] keys and 128-byte values cloned out of line
  (0x51f9480) and dropped by two equal 95-byte drops that free two byte buffers and a ring-or-tree map of 40-byte rows;
  0x5232e10 (1,336 B), [u8; 20] keys and 184-byte values cloned out of line (0x51d10d0) and dropped by functions labelled
  alt_state_decode trackers::Vault drops. Stand-ins PW and VT give these values a never-inlined Clone and compiler drop
  glue with the same owned fields; a value with a hand-written Drop impl instead gave 1,489 B for 0x5235990 (its unwind pads
  call Drop::drop on the wrong temporary; scratch), which is the clone temporary difference noted in earlier runs.
- One more (2026-12-23, run N+8): 0x5220c10 (1,624 B), leaf 0x198 / internal 0x1f8 with 24-byte entries at +8 and 12-byte
  entries at +0x110. The 24-byte entries are the values: rustc orders the LeafNode arrays by alignment, so an align-8 value
  array comes before an align-4 key array. Each value is a Vec of 32-byte, align-8 elements cloned one by one (a Clone that
  is not Copy: no memcpy specialisation), and each key is 12 bytes copied as a qword and a dword. The unwind drop 0x5248880 is
  a registered BTreeMap drop. Stand-in BTreeMap<K12([u32; 3]), Vec<W4([u64; 4])>> with derived Clone on W4. Declaring the
  Vec as the key instead gives 1,592 B, and a [u8; 32] element gives 1,566 B (scratch). The key and value types are not identified.
- owners.tsv.gz: all six are lead sysroot:alloc (library-location); their callers are sysroot generics as well.
- probe/ (src/main.rs) declares stand-ins with these layouts: `L1Map<K, V>` as in RE-010-i3919-exchange-l1map-row-clones
  (ring or tree, tag in the ring capacity), `P2 { a: L1Map<u64, u64>, b: L1Map<u64, [u64; 3]> }` and
  `V40 { b: bool, a: L1Map<P2, ()> }`, `V72 { o: Result<[u8; 32], ()>, a: L1Map<P2, [u64; 4]> }`, and clones
  `BTreeMap<P2, ()>`, `BTreeSet<P2>`, `BTreeMap<u64, V40>` `BTreeMap<u64, V72>` and `BTreeMap<[u8; 20], VB>` in
  never-inlined functions of a bin crate with jemalloc (vendored tikv-jemallocator 0.6.0 from src/).
- build.py --build (cargo build --release --locked --offline, thin LTO, overflow checks, codegen-units 8,
  v0 symbols) gives a 1,125-byte clone_subtree for `<P2, ()>`, a 1,522-byte one for `<u64, V40>` and a 1,771-byte
  one for `<u64, V72>`.
  build.py --register: each compares relocation-qualified (every byte outside relocation fields equal) with
  exactly the copies above and no other FDE of that length: 18 windows, 27,952 bytes, 25,368 raw-equal (8 of them,
  11,086 bytes, were registered by this packet before VB was added; 0x5227db0 next, then the four above, then 0x52346e0, then the three above, then 0x5220c10).
- Relocation destinations (windows.json) resolve to FDE starts. Inside every copy each compiled symbol reaches one
  address and each copy reaches its own clone / drop copies; the outer copies reach their inner clone_subtree
  (test_inner_clone_subtree_binding).
- Negative control: --units-control (codegen-units 1) leaves no separate `<P2, ()>` clone_subtree (no symbol matches).
  Earlier scratch builds at 2 units gave no 1,522-byte body; 3, 4, 8 and 16 units gave both bodies (not in offline.log).

## Inference and limits

- Credit is layout-equivalent. The V72 enum is shown to have the std Result clone shape, not to be a Result. The key type is not identified: the four copies call different key clones and drops,
  so they are four instantiations for four 64-byte key types whose clone code is equal; several of the key-drop
  copies carry registered labels from other packets (alt_state_decode ValueState / UniqueKeyState) that this packet
  does not check. V is zero-sized; whether the map is a BTreeSet or a BTreeMap<K, ()> is not distinguished.
- The codegen-unit count is a probe setting found by trial; it is not a claim about the original build flags.
- This is std alloc code (component foundation, dependency rust-alloc), not first-party credit. No gate change.

Files: probe/ (Cargo.toml, Cargo.lock, src/main.rs), build.py, bodies.bin + bodies.json, windows.json, offline.log,
MANIFEST.sha256. Registry shard: research/byte-windows/rust-alloc-l1map-set-clone-subtree.json
(ids node115-set-clone-subtree-*). Test: tests/test_alloc_l1map_set_clone_subtree_115.py.

## Reproduce from repository root

```sh
python3 research/work-items/RE-001-node115-alloc-l1map-set-clone-subtree/build.py --build --register
python3 tools/run_tests.py --only tests/test_alloc_l1map_set_clone_subtree_115.py
```
