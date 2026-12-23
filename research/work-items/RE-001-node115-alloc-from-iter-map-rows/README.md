# RE-001 · node 115 · Vec<U>::from_iter over Map<vec::IntoIter<T>, F> rows (foundation, rust-alloc)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- Eight unregistered .text FDEs are the generic SpecFromIterNested::from_iter of a TrustedLen map over a consumed
  vec::IntoIter<T> (T 0x48 bytes, buffer freed with sdallocx(cap * 0x48)). From the size arithmetic
  (count * 0x70 via the exact-division inverse of 9; count * 0xa8) and the dangling pointer (0x10 or 8), the output
  element U is 0x70 bytes with align 16 at 0x5b2f4f0, 0x5b30160, 0x5b321f0, 0x5b32350 (342 B each) and 0xa8 bytes
  with align 8 at 0x5b304d0, 0x5b30830 (333 B each). 0x5b2f290 and 0x5b30f30 (285 B each) consume a vec::IntoIter of
  0x148-byte elements with drop glue (the consumed iterator is dropped through IntoIter::drop) into 0x168-byte U2. The fold is out of line and the partial Vec<U> drop is an
  invoke with a panic_in_cleanup pad sharing the resume tail.
- src/main.rs reproduces both with stand-ins: U = (u128, String, D, [u64; 8]) and U8 = (String, D, [u64; 17]),
  where D::drop may unwind; the 342-byte form maps an Enumerate adapter with a 5-word closure (the iterator copy
  keeps the count word apart), the 333-byte form maps the IntoIter directly with a 6-word closure. The 285-byte form
  (build2) uses T2 = (String, [u64; 38]) and U2 = (String, D, [u64; 41]) with a 1-word closure whose body is heavy
  enough to keep the fold out of line.
  Scratch probes (not committed) that differed: U 0x90 (allocation size folded to bytes * 2), no Enumerate
  (330 B), a U without unwinding drop glue (the Vec<U> drop became a call with a duplicated resume tail).
- build.py --build (cargo, rustc 1.95.0, thin LTO, overflow checks, codegen-units 16, tikv-jemallocator 0.6.0)
  gives bodies of 342, 333 and 285 bytes. build.py --register scans every complete .text FDE of those lengths: exactly
  the eight compare relocation-qualified; 8 windows, 2,604 bytes, 2,402 raw-equal (the two 285-byte windows are new
  in this revision: 570 bytes, 522 raw-equal; the other six were already registered by this packet).
  Negative control: codegen-units 1 leaves no out-of-line from_iter body.
- Relocation destinations (windows.json): raw_vec::handle_error, _rjem_malloc, panic_in_cleanup, _Unwind_Resume and
  _rjem_sdallocx are the same in all windows that use them (build2 has no sdallocx call). The fold callees (0x58655d0, 0x5864c60, 0x5862ea0, 0x5864200,
  0x58636e0, 0x58662a0) are distinct FDE starts with no registered window. The Vec<U> drops are FDE starts with
  registered windows: 0x5b0c670 for the 0x70 form, 0x5b24900 (a Vec drop of 0xa8-byte elements) for the 0xa8 form.
  For the 285-byte form the folds are 0x5866cb0 (unregistered) and 0x5863ab0 (registered), the Vec<U2> drop is
  0x5b26500 and the IntoIter<T2> drop is 0x59d02b0 (both registered by other packets; labels not re-checked here).

## Inference and limits

- Credit is layout-equivalent: T, U and the closures are stand-ins. That the 342-byte form maps an Enumerate is
  inferred from the iterator copy order, not proved; another 5+1-word adapter state would compile the same.
- Owner not established: the callers (0x5562092, 0x55657c2, 0x55621ab, 0x55658db for the 0x70 form; 0x58ea6be,
  0x58eb16e for the 0xa8 form; 0x54845a7, 0x5483e87 for the 0x168 form) are inside unregistered functions. The windows are registered as dependency
  rust-alloc under foundation, not as first-party credit. The label of the registered drop at 0x5b0c670 (ABCI batch
  input vector) comes from another packet and is not re-checked here.
- build.py imports Image and obj_functions from RE-001-node115-foundation-vecdeque-insert-variants/build.py.

Files: Cargo.toml, Cargo.lock, rust-toolchain.toml, src/main.rs, build.py, bodies.bin + bodies.json, windows.json,
offline.log, MANIFEST.sha256. Registry shard: research/byte-windows/rust-alloc-from-iter-map-rows.json
(ids node115-fromiter-rows-*). Test: tests/test_alloc_from_iter_map_rows_115.py.
