# RE-001: node 115 `drop_in_place::<Vec<T>>` layout variants

- Component ID: foundation, dependency `rust-core` (generic `core::ptr::drop_in_place` glue instantiated for `Vec<T>`)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (byte comparison against independently compiled bodies) plus explicit unknowns
- Registry: 192 new windows in the shard `research/byte-windows/foundation-vec-drop-variants.json` (ids `node115-vecdrop-variant-*`). None overlaps a window registered before this packet.

## Question

The registered window `node115-w3-thinlto-rust-core-171b650` (0x171b650, 194 bytes) is the drop glue of a `Vec<T>` whose element has out-of-line drop glue: one call per element, an unwinding path that keeps dropping the rest, then `sdallocx(ptr, cap * size, 0)`. Unregistered complete FDEs of the same length repeat that instruction sequence with other element sizes in the `lea` stride and `imul` immediates. Does rustc 1.95.0 reproduce those FDEs when the element type has the same size and alignment?

## Method

`harness/` is a project-authored crate (MIT). `E<N>` is `repr(C)` `(D, [u64; N])`: 8 + 8N bytes, align 8. `D::drop` is `inline(never)`, may panic and lets its `&mut self` escape through `black_box`, so the element drop stays an out-of-line call that receives the element pointer. `keep::<Vec<E<N>>>()` takes a function pointer to `drop_in_place::<Vec<E<N>>>` for each of 21 element sizes. The crate uses `tikv-jemallocator =0.6.0` as global allocator (deallocation is a GOT call to `_rjem_sdallocx`), release profile, opt-level 3, overflow checks, ThinLTO, one codegen unit, `-C save-temps`.

`build.py --build` compiles the harness with rustc 1.95.0 and extracts the 21 function bodies and their relocation records from the post-LTO object into `bodies.bin` and `bodies.json`. `build.py --match` (or `--register`) compares every unregistered complete `.text` FDE of the canonical length against the body for each element size with `tools/byte_progress.compare`. A window is accepted only if:

1. the comparison is relocation-qualified (every byte outside the six recorded four-byte relocation fields is equal);
2. the four allocator, unwind and panic fields (`_rjem_sdallocx` twice, `_Unwind_Resume`, `core::panicking::panic_in_cleanup`) resolve to the same address as the same field in the canonical window 0x171b650;
3. both element-drop call fields resolve to one `.text` FDE start.

## Result

See `offline.log` for the commands and raw output.

| Metric | Value |
| --- | ---: |
| Compiled bodies (element sizes 0x98 to 0x510) | 21 |
| Accepted windows | 192 |
| Bytes compared | 37,248 |
| Raw-equal bytes | 33,012 |
| Element sizes with at least one window | 21 |
| Binding fields equal to the canonical field | 768 |
| Element-drop fields (identity unverified) | 384, to 57 distinct FDE starts |
| Candidates rejected on a destination check | 0 |

A clean rebuild reproduced the same `bodies.bin` SHA-256 (recorded in `offline.log`).

## Inferences

- Each window is `drop_in_place::<Vec<T>>` for some `T` whose size equals the recorded element size, with alignment 8 and drop glue that is not inlined. The harness type is a layout-equivalent representative, not the original `T`.

## Unknowns and limitations

- The original element types and the identity of the 57 element-drop callees are not established. Those fields count as relocation-qualified bytes only.
- Caller-based ownership is not established. The windows are attributed to foundation with the public `rust-core` dependency tag; a matching generic library leaf is not foundation completion.
- No gate is requested. The foundation `identity` gate remains false.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-001-node115-foundation-vec-drop-variants/build.py --build --match
python3 -m unittest tests/test_foundation_vec_drop_variants_115.py
```

`--build` needs the rustc 1.95.0 toolchain and the crates in `harness/Cargo.lock` (build output goes to `work/vecdrop-target`). The test needs only the committed files and the target.
