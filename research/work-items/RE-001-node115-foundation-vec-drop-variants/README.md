# RE-001: node 115 `Vec<T>` and `vec::IntoIter<T>` drop-glue layout variants

- Component ID: foundation, dependency `rust-core` (generic `core::ptr::drop_in_place` glue instantiated for `Vec<T>`)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (byte comparison against independently compiled bodies) plus explicit unknowns
- Registry: 324 new windows in the shard `research/byte-windows/foundation-vec-drop-variants.json` (ids `node115-vecdrop-variant-*`). None overlaps another registered window; matching FDEs already covered by other packets are skipped.

## Question

The registered window `node115-w3-thinlto-rust-core-171b650` (0x171b650, 194 bytes) is the drop glue of a `Vec<T>` whose element has out-of-line drop glue: one call per element, an unwinding path that keeps dropping the rest, then `sdallocx(ptr, cap * size, 0)`. Unregistered complete FDEs of the same length repeat that instruction sequence with other element sizes in the `lea` stride and `imul` immediates. A second registered window of the same length, `node115-zforks-w4-rust-core-23130f0` (0x23130f0), has the same loop but drops a field at a nonzero offset (`lea rdi, [rbx + F]`); its unregistered siblings vary F and the element size. Registered windows `node115-rsc-36cee50` (195 bytes), `node115-rsc-36cdb40` (172 bytes) and `node115-rsc-4deda60` (198 bytes) are the same loop where the size multiply or the field offset changes the encoding length. `node115-rsc-2827840` (194 bytes) is the drop of `alloc::vec::IntoIter<T>`: the same element loop over the remaining range, whose count comes from an exact division by the element size, then the deallocation. Does rustc 1.95.0 reproduce those FDEs when the element type has the same size and alignment?

## Method

`harness/` is a project-authored crate (MIT). `E<P, N>` is `repr(C)` `([u64; P], D, [u64; N])`: 8P + 8 + 8N bytes, align 8, with the dropped field at offset F = 8P. `D::drop` is `inline(never)`, may panic and lets its `&mut self` escape through `black_box`, so the element drop stays an out-of-line call that receives the element pointer. `keep::<Vec<E<P, N>>>()` takes a function pointer to `drop_in_place::<Vec<E<P, N>>>` for each of 37 layouts (`LAYOUTS` in `build.py`), and `keep::<std::vec::IntoIter<E<0, N>>>()` for 15 element sizes (`INTO_ITER_SIZES`; `build.py --generate` writes `harness/bin/src/main.rs`). The crate uses `tikv-jemallocator =0.6.0` as global allocator (deallocation is a GOT call to `_rjem_sdallocx`), release profile, opt-level 3, overflow checks, ThinLTO, one codegen unit, `-C save-temps`.

`build.py --build` compiles the harness with rustc 1.95.0 and extracts the 52 function bodies (172 to 198 bytes) and their relocation records from the post-LTO object into `bodies.bin` and `bodies.json`. `build.py --match` (or `--register`) compares every unregistered complete `.text` FDE of the same length as a compiled body against that body with `tools/byte_progress.compare`. A window is accepted only if:

1. the comparison is relocation-qualified (every byte outside the six recorded four-byte relocation fields is equal);
2. the four allocator, unwind and panic fields (`_rjem_sdallocx` twice, `_Unwind_Resume`, `core::panicking::panic_in_cleanup`) resolve to the address the same symbol has in the canonical window 0x171b650;
3. both element-drop call fields resolve to one `.text` FDE start.

## Result

See `offline.log` for the commands and raw output.

| Metric | Value |
| --- | ---: |
| Compiled bodies: Vec drop (field offset 0 to 0x38, element size 0x38 to 0x510) / IntoIter drop (0x98 to 0x3e0) | 37 / 15 |
| Accepted windows (Vec / IntoIter) | 324 (297 / 27) |
| Bytes compared | 62,401 |
| Raw-equal bytes | 55,269 |
| Layouts with at least one window | 48 |
| Binding fields equal to the canonical binding | 1,296 |
| Element-drop fields (identity unverified) | 648, to 100 distinct FDE starts |
| Candidates rejected on a destination check | 0 |

Two clean builds produced the same `bodies.bin` SHA-256 (both recorded in `offline.log`).

## Inferences

- Each window is `drop_in_place::<Vec<T>>` (or the drop of `vec::IntoIter<T>`) for some `T` whose size equals the recorded element size, with alignment 8, whose only drop work is an out-of-line drop of the field at the recorded offset. The harness type is a layout-equivalent representative, not the original `T`.

## Unknowns and limitations

- The original element types and the identity of the 100 element-drop callees are not established. Those fields count as relocation-qualified bytes only.
- Caller-based ownership is not established. The windows are attributed to foundation with the public `rust-core` dependency tag; a matching generic library leaf is not foundation completion.
- No gate is requested. The foundation `identity` gate remains false.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-001-node115-foundation-vec-drop-variants/build.py --generate --build --match
python3 -m unittest tests/test_foundation_vec_drop_variants_115.py
```

`--build` needs the rustc 1.95.0 toolchain and the crates in `harness/Cargo.lock` (build output goes to `work/vecdrop-target`). The test needs only the committed files and the target.
