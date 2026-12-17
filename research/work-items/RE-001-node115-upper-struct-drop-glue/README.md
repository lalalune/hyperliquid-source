# RE-001: node 115 drop glue of first-party structs (six layout classes), upper half of `.text`

- Component ID: foundation, dependency `rust-core` (compiler-generated `core::ptr::drop_in_place` glue; the structs themselves are first-party but unidentified)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Issue: #3929 (denominator growth, upper half of `.text`, at or above 0x3c04e80)
- Claim status: observation (byte comparison against independently compiled bodies) plus explicit unknowns
- Registry: 82 windows, 9,743 bytes (65 in the first commit, 17 class `SF` windows added after it), in the shard `research/byte-windows/foundation-struct-drop-glue.json` (ids `node115-structdrop-*`). None overlaps another registered window (`overlaps.py` prints nothing).

## Question

A masked shape census of unregistered complete FDEs in the upper half of `.text` (call and RIP displacements masked, immediates kept) found many classes of identical drop glue with no registered member. Six of them have a layout that can be read from the bytes. Their field offsets, row sizes (from the `shl`/`lea` size computation passed to `_rjem_sdallocx`) and drop-call order are all visible:

| Class | Example | Bytes | Layout read from the target |
| --- | --- | ---: | --- |
| `SA` | 0x5b16590 | 58 | byte buffers at 0x0 and 0x18, tail call to a BTreeMap drop at 0x38 |
| `SB` | 0x5b25a20 | 205 | byte buffer at 0x0, L1Map at 0x30 whose rows need drop (out-of-line VecDeque and BTreeMap drops), then byte buffer at 0x18 |
| `SC` | 0x3d10f10 | 52 | byte buffer at 0x0, buffer of 16-byte rows at 0x18 |
| `SD` | 0x3f437c0 | 62 | buffer of 8-byte rows at 0x30, optional (capacity-niche) buffer of 32-byte rows at 0x58 |
| `SE` | 0x3cf0380 | 94 | buffer of 192-byte rows at 0x0 whose element loop is an out-of-line `<Vec<T> as Drop>::drop` |
| `SF` | 0x3d10d00 | 194 | two plain words, then six optional (capacity-niche) byte buffers at 0x10, 0x28, 0x40, 0x58, 0x70 and 0x88 |

Does rustc 1.95.0 reproduce each member of these classes from a compiled layout-equivalent type?

## Method

`harness/bin/src/main.rs` (project-authored, MIT) defines one stand-in type per class (`SA` to `SF`; `repr(C)` where the offsets require it, default layout for `SB`, whose drop order a, l, b differs from its field offsets), uses `tikv-jemallocator =0.6.0` as global allocator and takes function pointers to each `drop_in_place`. The out-of-line callees get a second user (a function pointer to `drop_in_place::<BTreeMap<..>>`, `VecDeque`, `Vec<RowE>`) so LLVM keeps them as calls, as in the node. `build.py --build` compiles the harness with `CARGO_PROFILE_RELEASE_CODEGEN_UNITS` 16 and 1 (release, opt-level 3, overflow checks, ThinLTO, `-C save-temps`) and extracts the 10 distinct `drop_in_place::<hl_sdg_bin::S*>` bodies with their relocation records. Two builds into fresh target directories produced the same `bodies.bin` SHA-256 (`offline.log`).

`build.py --match` (or `--register`) compares every unregistered complete `.text` FDE that starts at or above the `.text` midpoint and is at least 16 bytes long with each compiled body of the same length (`tools/byte_progress.compare`). Shorter bodies are bare tail-call thunks; a `jmp` to any FDE start would qualify, so they prove nothing about identity and are not searched. (A 5-byte codegen-units-1 copy of `SE` is such a thunk; it is in `bodies.bin` but matches nothing.) A window is accepted only if:

1. exactly one compiled body is relocation-qualified against it (every byte outside its four-byte relocation fields is equal);
2. each import field resolves to the address already bound by a canonical window: `_rjem_sdallocx` to 0x64df4a0 (the canonical destination recorded in the RE-001-node115-upper-l1map-drop-variants packet), and `_Unwind_Resume` to 0x63f0a50 and `core::panicking::panic_in_cleanup` to 0x64df4c0 (the canonical destinations recorded in the RE-001-node115-foundation-vec-drop-variants packet);
3. each internal call field resolves to a `.text` FDE start. When that start is a registered window and the compiled callee is a BTreeMap, `VecDeque` or `Vec` function, the registered label must name the same collection.

## Result

See `offline.log` for the commands and raw output.

| Metric | Value |
| --- | ---: |
| Compiled bodies (6 classes, two codegen-units profiles, distinct) | 10 |
| Accepted windows: `SA` / `SB` / `SC` / `SD` / `SE` / `SF` | 8 / 15 / 15 / 11 / 16 / 17 = 82 |
| Bytes compared | 9,743 |
| Raw-equal bytes | 8,363 (every other byte is in a relocation field) |
| Import fields equal to the canonical bindings | all (`_rjem_sdallocx`, `_Unwind_Resume`, `panic_in_cleanup`) |
| Internal call fields | 54, to 10 distinct FDE starts |
| Internal call fields reaching a registered window whose label names the same collection | 46 (BTreeMap drop 23, `VecDeque` drop 15, `Vec` drop 8; per-destination counts in `offline.log`) |
| Internal call fields reaching an unregistered FDE start (callee unverified) | 8 (`SE` row-drop loops 0x3da62a0 and 0x5b4ceb0) |
| Candidates rejected | 0 |

## Inferences

- Each window is the drop glue of a struct with the recorded field layout. The `SA` and `SB` tail calls reach functions that other packets registered as BTreeMap and `VecDeque` drop glue, which supports the collection reading of those fields. `SB` has the L1Map layout of packet RE-001-node115-upper-l1map-drop-variants, nested in a larger struct.
- The stand-in types are layout-equivalent representatives. The payload types of the buffers (beyond their row size and whether rows need drop) are not determined by these bytes.

## Unknowns and limitations

- The original struct types, their owning crate and component, and the callers are not established. The windows are attributed to foundation with the public `rust-core` dependency tag, as for the other drop-glue packets. This is not foundation completion.
- 8 internal call fields go to unregistered functions; their identity is unverified. Relocation fields count as relocation-qualified bytes only. No window is raw-equal.
- The lower half of `.text` has more members of these classes. They are outside this lane and were not compared here.
- No gate is requested. The foundation `identity` gate stays false.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-001-node115-upper-struct-drop-glue/build.py --build --match
python3 -m unittest tests/test_upper_struct_drop_glue_115.py
```

`--build` needs the rustc 1.95.0 toolchain and the crates in `harness/Cargo.lock`. Build output goes to `work/structdrop-target-cgu16` and `-cgu1` (`SDG_TARGET` overrides the prefix). The test needs only the committed files and the target.
