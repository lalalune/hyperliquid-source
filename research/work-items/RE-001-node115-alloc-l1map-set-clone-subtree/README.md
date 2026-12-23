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
  exactly the copies above and no other FDE of that length: 9 windows, 12,760 bytes, 11,477 raw-equal (8 of them,
  11,086 bytes, were registered by this packet before VB was added).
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
