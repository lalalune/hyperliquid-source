RE-002 / issue 11390 · node 115 · compiler drop glue matched with layout-equivalent stand-in types (rust-core-p07)
==================================================================================================================

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only: the captured binary is read and never executed. [offline.log](offline.log) holds the raw
commands and outputs behind every number here. Worker: rust-core-p07 (part list rust-core-p07).

Result
------

| #115 FDEs | Bytes | Raw-equal | Compiled body | Relocations |
| --- | ---: | ---: | --- | --- |
| 0x4f31440, 0x562c570, 0x5a47a80 | 3 x 366 = 1,098 | 1,028 | `drop_in_place::<JobResult<(Option<E>, Option<E>)>>` (stand-in E) | 7 per window, all resolve equal |

Each window equals one rustc 1.95.0 body outside its 4-byte relocation fields (`tools/relmatch.py`: 7 equal,
0 differing, 0 unverified per window; the fields are GOT loads of `_rjem_sdallocx` and the `_Unwind_Resume` call).

Observations
------------

- Each #115 copy reads a tag byte at 0x0. Tag 0x2f returns, tags 0x31 and above drop a boxed trait object at
  0x8/0x10 through its vtable (drop slot null-checked, then `_rjem_sdallocx` with the vtable size and alignment
  flags), and the dataful case drops two 0x48-byte fields at 0x0 and 0x48. Each field is skipped on tag 0x2e; tag
  0x10 frees byte buffers at +0x8 and +0x20, tags 0x13 and 0x20 free one at +0x8.
- Direct callers (`callers.py`, in offline.log): 0x4f31440 is called from three `std::thread::LocalKey::with`
  instances, 0x562c570 from six rayon_core `StackJob::execute` instances, 0x5a47a80 from three
  `Registry::in_worker_cross` instances (labels of their registered windows).

Inference
---------

- The outer enum is `rayon_core::job::JobResult<T>` (`None`, `Ok(T)`, `Panic(Box<dyn Any + Send>)`): it has that
  layout and drop, and its callers are rayon job paths that own a `JobResult` (the `LocalKey::with` callers fit
  the rayon cold path, `LOCK_LATCH.with`). The value type T is a pair of `Option<E>`, which is what a `join` of two
  closures returning `Option<E>` stores. This is not proved further.
- E is not identified. The stand-in is a 46-variant enum with the drop-relevant layout only. The variants with
  small payloads (`u8`, `u32`) are needed for the byte-wide tag load; they are a build device.
- Build device: `drop_in_place::<E>` must have its own address taken (variant `keep_e`). Without it (variant
  `only`, negative control in the same build) the compiled outer drop is 352 B and does not test tag 0x2e before
  the inner switch; it matches nothing.

Method
------

1. drops.rs: stand-in types and a tikv-jemallocator-style global allocator calling `_rjem_sdallocx` (header from
   RE-002-i3929-rust-core-drop-layouts).
2. build.sh (copied from that packet): rustc 1.95.0, edition 2021, opt-level 3, overflow checks, ThinLTO,
   codegen-units 16; keeps the codegen-unit objects. Nothing is linked.
3. pack.py runs tools/relmatch.py (copied from RE-002-i3929-rust-core-drop-layouts/tools, the rust-core lane
   matcher) and keeps each start in select.json whose best body is the selected type with no contradicted
   relocation. It writes bodies.bin, bodies.json, windows.json and the shard
   research/byte-windows/dep-rust-core-p07-drops.json, and pins the evidence digests.

Limits
------

- Credit is layout-equivalent only: offsets, tags, buffer element sizes, drop order and the relocation targets are
  pinned; E and T are not identified.
- Component `foundation`, dependency `rust-core` (compiler drop glue for a rayon_core type over an unidentified
  payload); no first-party credit and no gate change.

Reproduce
---------

```sh
sh research/work-items/RE-002-i3929-rust-core-p07-drops/build.sh "$TMPDIR/p07drops"
python3 research/work-items/RE-002-i3929-rust-core-p07-drops/pack.py "$TMPDIR/p07drops"
python3 research/work-items/RE-002-i3929-rust-core-p07-drops/callers.py
python3 tools/run_tests.py --only tests/test_rust_core_p07_drops_115.py
```
