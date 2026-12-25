RE-001: node 115 `drop_in_place::<Result<VecDeque<(K, V)>, BTreeMap<K, V>>>` for more entry strides
====================================================================================================

- Component ID: foundation, dependency `rust-core` (was `rust-alloc`; retagged by [RE-002-node115-core-owner-corrections-3](../RE-002-node115-core-owner-corrections-3): drop_in_place glue is core) (generic drop glue of a capacity-niche "deque or map" value)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (byte comparison against independently compiled bodies) plus explicit unknowns
- Registry: 68 new windows, 7,402 bytes, in the shard `research/byte-windows/foundation-dequemap-variants.json` (ids `node115-dequemap-variant-*`). None overlaps a window registered before this packet.

Question
--------

Registered windows `node115-rsc-1886a70` (108 bytes) and `node115-rsc-1888640` (110 bytes) drop `Result<VecDeque<T>, BTreeMap<K, V>>` where `Err` is the `VecDeque` capacity niche: `Err` tail-calls the map drop; `Ok` calls the out-of-line `<VecDeque<T> as Drop>::drop` and frees `cap * size_of::<T>()`. The two lengths differ only in how the element size is multiplied (`imul` against `shl` + `lea`). A masked shape census over the FDE index found unregistered complete `.text` FDEs of these two shapes that differ only in the element size. Does rustc 1.95.0 reproduce them for the same element size?

Method
------

`harness/` is a project-authored workspace (MIT) following the pattern of `RE-002-node115-sysroot-residual-census/harnesses/rsc5_dequemap_g` (same profile and `tikv-jemallocator =0.6.0` global allocator; lib + bin crates, release, opt-level 3, overflow checks, ThinLTO, default codegen units). `build.py --generate` writes `harness/lib/src/lib.rs` with one module per entry stride S in `STRIDES`: entries `(u64, (D, [u64; M]))`, S = 16 + 8M, align 8, where `D::drop` is `inline(never)`, may panic and lets `&mut self` escape through `black_box`. Each module takes function pointers to the drops of `VecDeque<..>`, `R<M>`, `(VecDeque<u64>, R<M>)`, `Vec<..>`, `BTreeMap<..>`, `btree_map::IntoIter<..>` and `IntoIter::next`, so `VecDeque::drop` and the map drop have several callers and stay out of line. `build.py --build` (save-temps) extracts the 12 `drop_in_place::<R<M>>` bodies and their relocations into `bodies.bin` and `bodies.json`.

`build.py --match` (or `--register`) first recompares registered windows of the same lengths; the 110 that are relocation-qualified against a compiled body give the allowed bindings (`_rjem_sdallocx` GOT slot and `_Unwind_Resume`). It then compares every unregistered complete `.text` FDE with each compiled body of the same length using `tools/byte_progress.compare`. A window is accepted only if:

1. the comparison is relocation-qualified: every byte outside the five recorded four-byte relocation fields is equal;
2. the GOT and `_Unwind_Resume` fields resolve to exactly the destinations of one of those registered windows (body length included);
3. both direct call fields (`VecDeque::drop` and the `BTreeMap` drop) resolve to a `.text` FDE start.

Result
------

See `offline.log` for the commands and raw output.

| Metric | Value |
| --- | ---: |
| Strides compiled / bodies extracted | 12 / 12 |
| Registered windows reproduced by this harness | 110 |
| Accepted new windows (108 B / 110 B) | 68 (39 / 29) |
| Bytes compared | 7,402 |
| Raw-equal bytes | 6,147 |
| Relocation fields bound to a registered window | 204 |
| Direct call fields (identity unverified) | 136, to 42 distinct FDE starts |
| Candidates rejected on a destination check | 0 |

`offline.log` also lists every complete `.text` FDE that is relocation-qualified against a compiled body, by registry id prefix: 68 accepted here, 59 registered by another packet (`node115-alt-decode2-*`) while this one was prepared, and 51 registered earlier (50 `node115-rsc-*`, 1 `node115-fp-i3921-save-l4-l1map-drop`). Two clean builds produced the same `bodies.bin` SHA-256 (both recorded in `offline.log`).

Inferences
----------

- Each window is the drop of a capacity-niche `Result<VecDeque<T>, BTreeMap<K, V>>` (or a layout-equal wrapper such as `Reverse<..>`) whose deque element `T` has the recorded size, alignment 8 and out-of-line drop glue. `(u64, (D, [u64; M]))` is a layout-equivalent representative, not the original element type.

Unknowns and limitations
------------------------

- The original element and map types and the identity of the 42 direct callees are not established. Those fields count as relocation-qualified bytes only.
- Caller-based ownership is not established. The windows carry the foundation component with the `rust-core` dependency tag; a matching generic library body is not foundation completion.
- No gate is requested. The foundation `identity` gate remains false.

Reproduce
---------

```sh
make fde-index
python3 research/work-items/RE-001-node115-foundation-dequemap-variants/build.py --generate --build --match
python3 -m unittest tests/test_foundation_dequemap_variants_115.py
```

`--build` needs the rustc 1.95.0 toolchain and the crates in `harness/Cargo.lock` (output in `work/dequemap-target`). The test needs only the committed files and the target.
