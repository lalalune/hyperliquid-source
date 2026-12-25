# RE-001 · node 115 · small rust-alloc monomorphizations from layout probes (foundation, rust-alloc)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

A collecting packet for small std/alloc monomorphizations whose element layout can be read from the target
body. probes.rs holds one layout-equivalent stand-in per entry of build.py PROBES; each entry names the
symbol tokens of the compiled body, the anchor FDE it was solved for and, where a caller chain identifies it,
the real row type.

## Observations

- 0x57be970 (171-byte complete .text FDE) is `<VecDeque<T>::shrink_to::Guard as Drop>::drop`: element stride
  62 from the `shl 6` / `sub 2x` multiplies, two memmove-style calls through the GOT (copy and tail copy).
  Its only caller is VecDeque<T>::shrink_to at 0x580c320 (registered, node115-btl-580c320), which is called
  from L1Map::from_iter 0x4d56400 (registered; 20-byte key, 42-byte value, so a 62-byte row).
- build.py --build (rustc 1.95.0, staticlib, thin LTO, overflow-checks, codegen-units 256, pie) compiles
  `VecDeque<Row62>::shrink_to` with `Row62([u8; 62])`; the Guard drop body is 171 bytes.
- build.py --register: the body compares relocation-qualified with 0x57be970 (165 of 171 bytes raw-equal; the
  6 others are the two GOT displacements). No other 171-byte complete .text FDE qualifies.
- build.py --units-control (codegen-units 1) gives the same 171-byte body: this function does not depend on
  the unit split, so that run is a reproducibility check, not a negative control. The test flips one
  non-relocation byte as the negative control.

## Inference and limits

- Credit is layout-equivalent: Row62 stands for the 62-byte L1Map row; the Guard drop moves bytes only, so
  any 62-byte element of alignment 1 or 2 gives these bytes. The key and value types are not identified here.
- Windows are dependency rust-alloc (upstream std code) under the foundation lane; not first-party credit.
- build.py imports Image and obj_functions from RE-001-node115-foundation-vecdeque-insert-variants/build.py
  (pinned by that packet MANIFEST).

## Unsolved, recorded for the next probe (not registered)

- 0x59d1a70 (236 B) `<vec::IntoIter<E> as Drop>::drop`, E 0x58 bytes = enum { P((Vec<row 0x278>, L1Map)),
  S(Option<String>-like at +8) } (niche i64::MIN in word 0; payload drop 0x5946950, E drop 0x594daf0).
  A scratch probe (jemalloc bin, codegen-units 5, extra users of drop_in_place::<P>) reproduces
  drop_in_place::<E> at 0x594daf0 exactly (33 B) and the IntoIter drop at 220 B: it differs only in the tag
  test (`xor r12d,r12d; cmp r12,[r14]; jno` against #115 `movabs r12,i64::MIN; cmp [r14],r12; jne`).
  Variant order and String vs Option<String> did not change that test. Not committed as evidence.

Files: Cargo.toml, Cargo.lock, rust-toolchain.toml, probes.rs, build.py, bodies.bin + bodies.json, windows.json,
offline.log, MANIFEST.sha256. Registry shard: research/byte-windows/rust-alloc-layout-probes.json
(ids node115-allocprobe-*). Test: tests/test_alloc_layout_probes_115.py.
