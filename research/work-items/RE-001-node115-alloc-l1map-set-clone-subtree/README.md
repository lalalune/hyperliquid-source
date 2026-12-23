# RE-001 · node 115 · BTreeMap clone_subtree for key-only maps of L1Map pairs (foundation, rust-alloc)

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
- owners.tsv.gz: all six are lead sysroot:alloc (library-location); their callers are sysroot generics as well.
- probe/ (src/main.rs) declares stand-ins with these layouts: `L1Map<K, V>` as in RE-010-i3919-exchange-l1map-row-clones
  (ring or tree, tag in the ring capacity), `P2 { a: L1Map<u64, u64>, b: L1Map<u64, [u64; 3]> }` and
  `V40 { b: bool, a: L1Map<P2, ()> }`, and clones `BTreeMap<P2, ()>`, `BTreeSet<P2>` and `BTreeMap<u64, V40>` in
  never-inlined functions of a bin crate with jemalloc (vendored tikv-jemallocator 0.6.0 from src/).
- build.py --build (cargo build --release --locked --offline, thin LTO, overflow checks, codegen-units 8,
  v0 symbols) gives a 1,125-byte clone_subtree for `<P2, ()>` and a 1,522-byte one for `<u64, V40>`.
  build.py --register: each compares relocation-qualified (every byte outside relocation fields equal) with
  exactly the copies above and no other FDE of that length: 6 new windows, 7,544 bytes, 6,716 raw-equal.
- Relocation destinations (windows.json) resolve to FDE starts. Inside every copy each compiled symbol reaches one
  address and each copy reaches its own clone / drop copies; the outer copies reach their inner clone_subtree
  (test_inner_clone_subtree_binding).
- Negative control: --units-control (codegen-units 1) leaves no separate `<P2, ()>` clone_subtree (no symbol matches).
  Earlier scratch builds at 2 units gave no 1,522-byte body; 3, 4, 8 and 16 units gave both bodies (not in offline.log).

## Inference and limits

- Credit is layout-equivalent. The key type is not identified: the four copies call different key clones and drops,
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
