# RE-001 · node 115 · drop glue of (prefix, L1Map<K, V>) layout variants (foundation, rust-core)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- The instruction-shape census of unregistered .text FDEs (immediates masked) puts 25 unregistered
  171-byte FDEs in the family of node115-nested-map-drop-1893f60 (RE-002-node115-l1map-nested-drops,
  drop of ([u8; 20], L1Map<u64, [u64; 11]>)) and 9 unregistered 155-byte FDEs in the family of
  node115-nested-map-drop-187fd60 (the same drop for a power-of-two element size: shl only, no lea), and 6 unregistered 297-byte
  FDEs in the family of node115-nested-map-drop-1886d40 (standalone drop_in_place::<L1Map<K, V>> where
  (K, V) has drop glue: both VecDeque slices go to an out-of-line slice drop, the tree form to an
  out-of-line IntoIter drop; element 0x68 bytes versus 0x58 in the canonical). Each body drops an L1Map
  stored after a byte prefix: the vector form frees cap * element-size bytes, the tree form loops over
  IntoIter::dying_next until it returns none; K and V need no drop. Members differ in the map offset
  (0x8, 0x10 or 0x18) and the element size (0x18, 0x20, 0x28, 0x30; shl/lea immediates).
- harness/bin/src/main.rs (build.py --generate) includes the foundation crate's own
  src/node115-base/src/l1_map.rs by path and instantiates drop_in_place::<([u8; P], L1Map<K, V>)> for
  P in 8, 16, 20 and five (K, V) pairs, plus drop_in_place::<L1Map<Key, Value<N>>> for N in 0, 2 with the
  droppable Key/Value carrier layouts of RE-002-node115-l1map-nested-drops (address-taken slice and IntoIter
  drops keep those out of line), with the compiler settings of RE-002-node115-l1map-nested-drops
  (rustc 1.95.0, edition 2024, opt-level 3, overflow-checks off, ThinLTO, codegen-units 2,
  tikv-jemallocator): 17 bodies, 12 of 171, 3 of 155 and 2 of 297 bytes.
- build.py --match: all 40 FDEs compare relocation-qualified with a compiled body of their length: 40 windows,
  7,452 bytes, 7,023 raw-equal (layouts ([u8; 20], L1Map<[u8; 20], [u64; 2]>) x12,
  ([u8; 16], L1Map<[u8; 20], [u64; 3]>) x11, two with (u64, [u64; 2]) elements, ([u8; 8], L1Map<u64, [u64; 3]>) x9, L1Map<Key, Value<2>> x6). The 49 registered
  members also compare and are controls only, with no new credit. A target fails against every body
  that is not itself equivalent to the matching one (test).
- Relocation destinations, per window: _rjem_sdallocx, and for the 297-byte kind
  _Unwind_Resume and panic_in_cleanup, equal those of the family canonical; dying_next, the slice drop and
  the IntoIter drop each resolve to a single complete FDE start per window.

## Inference and limits

- Credit is layout-equivalent: only the prefix size, the map offset and the element size are pinned. Real
  key/value types are not identified, and the dying_next callee (which depends on them) is checked only
  to start a complete FDE.
- Windows are dependency rust-core (compiler-generated drop glue over the foundation L1Map type) under the
  foundation lane, not first-party credit.

Files: build.py, harness/ (Cargo workspace), bodies.bin + bodies.json, windows.json, offline.log,
MANIFEST.sha256. Registry shard: research/byte-windows/foundation-l1map-drop-variants.json
(ids node115-l1mapdrop-variant-*). Test: tests/test_foundation_l1map_drop_variants_115.py.
