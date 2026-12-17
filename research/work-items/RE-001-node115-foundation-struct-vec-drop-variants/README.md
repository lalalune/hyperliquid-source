# RE-001 · node 115 · drop glue of {K plain words, Vec<T>} layout variants (foundation, rust-core)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- The instruction-shape census of unregistered .text FDEs (immediates masked) puts 11 unregistered
  195-byte FDEs in the family of node115-i3929-hse-1879dc0. 14 members are already registered (RE-002
  i3929 same-extent census). Each body drops a Vec<T> stored after K plain words (Vec at 0x10 or 0x18):
  a loop calls one out-of-line drop on the field at 0x10 of every element, a landing pad keeps dropping the
  rest if that drop unwinds, then the buffer is freed. Members differ in the Vec offset and the element
  size (0x148, 0x160, 0x168).
- harness/bin/src/main.rs (build.py --generate) instantiates drop_in_place::<S<K, 2, N>> for
  S = repr(C) ([u64; K], Vec<E<2, N>>), E = ([u64; 2], D, [u64; N]) with D::drop inline(never) and able to
  panic. build.py --build compiles it with rustc 1.95.0 by the recipe of
  RE-001-node115-foundation-vec-drop-variants (bin crate, ThinLTO, codegen-units 1, tikv-jemallocator):
  3 bodies of 195 bytes.
- build.py --match: 11 FDEs compare relocation-qualified with exactly one compiled layout each
  (vec 0x10/element 0x148, vec 0x18/element 0x160, vec 0x10/element 0x168): 11 windows, 2,145 bytes,
  1,911 raw-equal. Every target fails against the other two layouts (test). The 14 registered members
  also compare and are controls only, with no new credit.
- Relocation destinations, per window: _rjem_sdallocx and panic_in_cleanup (GOT slots) and _Unwind_Resume
  equal the canonical's; both field-drop calls go to one function that starts a complete FDE.

## Inference and limits

- Credit is layout-equivalent: S and E stand for the real types, which are not identified; the field drop
  callee is checked only to start a complete FDE, not to be the matching monomorphization.
- Windows are dependency rust-core (compiler-generated drop glue) under the foundation lane, not
  first-party credit.

Files: build.py, harness/ (Cargo workspace), bodies.bin + bodies.json, windows.json, offline.log,
MANIFEST.sha256. Registry shard: research/byte-windows/foundation-struct-vec-drop-variants.json
(ids node115-structvecdrop-variant-*). Test: tests/test_foundation_struct_vec_drop_variants_115.py.
