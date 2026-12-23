# RE-001 · node 115 · VecDeque<T>::insert_mut with a field drop at an offset (foundation, rust-alloc)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- Four unregistered 286-byte .text FDEs (0x57e9ce0, 0x57ebc00, 0x57eca70, 0x57ed390) differ from the
  282-byte insert_mut family of RE-001-node115-foundation-vecdeque-insert-variants in the cleanup pad:
  before the element drop call they add a constant to the element pointer (add rbx, 8 or add rbx, 0x18).
  Element sizes from the imul / memcpy-length immediates: 0x268 (three FDEs, drop at +8) and 0xc8 (drop at +0x18).
- harness/probe.rs (build.py --generate) instantiates VecDeque<O<P, N>>::insert_mut with
  O<P, N> = repr(C) ([u64; P], E<N>) and E<N> = (D, seven Vec<String>, [u64; N]), where D::drop may unwind.
  keep::<E<N>>() gives drop_in_place::<E<N>> a second call site. Without it (scratch probes, not committed)
  the E drop glue was inlined into drop_in_place::<O<P, N>>, which then stayed out of line: 282 bytes, no
  offset add. A field type with an inline(never) Drop impl gave 287 bytes (call through the GOT; not committed).
- build.py --build (rustc 1.95.0, pic rlib, opt-level 3, overflow-checks, codegen-units 16, ThinLTO driver,
  the recipe of the sibling packet) gives two 286-byte bodies. build.py --scan masks relocation fields, both
  size immediates and the offset immediate: exactly these 4 of the 110 complete 286-byte .text FDEs are members.
- build.py --register: all 4 compare relocation-qualified with the body of their own size and offset.
  The three 0x268/+8 FDEs (0x57e9ce0, 0x57ebc00, 0x57eca70) are already registered by
  RE-002-node115-rust-core-l1map616-driftsort (ids node115-l1map616-driftsort-*, compiled from source), so
  they are kept only as already_registered_controls here. Newly registered: 1 window (0x57ed390), 286 bytes,
  254 raw-equal. Negative control: codegen-units 1 gives 291/295-byte bodies.
- Relocation destinations (windows.json): memcpy, panic_fmt, panic_in_cleanup, _Unwind_Resume, the
  "index out of bounds" message and the Location library/alloc/src/collections/vec_deque/mod.rs:2431:9
  are the same for all four. grow, wrap_copy and the field drop resolve to FDE starts that already carry
  registered windows (relocation_destinations[].registered_window_at_destination).

## Inference and limits

- Credit is layout-equivalent: O<P, N> stands for the real element type, a struct whose only drop glue is a
  field at +8 / +0x18. The callee labels at the drop destinations (0x57e28b0, 0x57e1f80) come from other
  packets and are not re-checked here. 0x57e9ce0 and 0x57eca70 share one wrap_copy but call different grow
  functions, so they are distinct monomorphizations.
- Windows are dependency rust-alloc (upstream std code) under the foundation lane, as in the sibling packet;
  not first-party credit.
- build.py imports Image, obj_functions, resolve and fixed from the sibling packet build.py (pinned by its MANIFEST).

Files: build.py, harness/probe.rs, bodies.bin + bodies.json, windows.json, offline.log, MANIFEST.sha256.
Registry shard: research/byte-windows/rust-alloc-vecdeque-insert-offset-variants.json (ids node115-vdinsert-offset-*).
Test: tests/test_alloc_vecdeque_insert_offset_variants_115.py.
