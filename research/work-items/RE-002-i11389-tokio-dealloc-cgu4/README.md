# RE-002 #11389: 14 partial tokio `raw::dealloc` windows reproduced at four codegen units

- Component ID: `foundation`, dependency `vendored-crates` (tokio 1.53.1 generic task-cell deallocation, one copy per spawned future type and scheduler)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: harness reused from `research/work-items/RE-001-node115-foundation-tokio-cell-variants/harness` (project-authored, MIT) with `codegen-units = 4` and one added future type `O1`; tokio 1.53.1 and tikv-jemallocator 0.6.0 from the offline cargo registry (lockfile in `harness/Cargo.lock`, unchanged)
- Claim status: observation (byte comparison against an independently compiled body) plus stated inferences and unknowns
- Scope: 14 of the 16 registered partial `vendored-crates` windows labelled `tokio unmatched same-extent candidate: ...raw7dealloc...` in `RE-002-i3929-harness-same-extent-wave2` (12 of 346 bytes, 2 of 355 bytes). Excluded: the two 352-byte `dealloc` windows (0x15e4920, 0x15e4a80) and the other tokio partials (see Unknowns).

## Question

The 14 windows were not relocation-qualified: their candidate body came from a harness whose spawned futures had other sizes, so the trailer displacements were 8 bytes off and 7 to 9 non-relocation bytes differed in each. The 357/379-byte cell bodies of RE-001-node115-foundation-tokio-cell-variants inline the `Box<dyn Any>` release in the unwind path; these 346-byte node bodies call it out of line (`call 0x15e7650`). Which build reproduces that shape, with the trailer layout of each window?

## Method

1. `build.py --build` compiles `harness/` (rustc 1.95.0, release, opt-level 3, overflow checks, ThinLTO, **4 codegen units**, `-C save-temps`) and extracts every `tokio::runtime::task::raw::dealloc` body from the post-ThinLTO `hl_tcell_bin` objects with its relocations (`bodies.bin`, `bodies.json`: 38 bodies of 346 bytes for the 19 `F<N>` sizes and 2 of 355 bytes for `O1`, one per future type and scheduler). `O1` is `enum O1 { Run(I1), Done }` over `#[repr(C)] struct I1(D, [u64; 12], bool)`: 0x70 bytes, with `Done` stored as the value 2 of the bool at offset 0x68. Its drop is the one-byte guard the 355-byte node bodies inline (`cmp byte [rbx+0xa0], 2; je`).
2. `build.py --match` compares every registered node #115 window of a compiled length with each compiled body (`tools/byte_progress.compare`). A window becomes a replacement only if (a) it is not relocation-qualified against its own registered source, (b) it is relocation-qualified against a compiled body, (c) it is a complete `.text` FDE, (d) every GOT field resolves to the slot of the same callee (`Arc::drop_slow`, `_rjem_sdallocx`, `panic_in_cleanup`, `_Unwind_Resume`) in the relocation-qualified windows of RE-001-node115-foundation-tokio-cell-variants, and (e) every direct call lands on an FDE start. It also scans unregistered complete `.text` FDEs of the same length (none qualified).
3. `build.py --register` rewrites the 14 rows in `research/byte-windows.json` to this body, keeping the replaced row as `prior_candidate`.

Development builds of the `F<N>`-only harness at 1, 2, 5, 8, 12 and 32 codegen units produced no 346-byte `dealloc` (68-byte out-of-line `dealloc` at 1 and 2 units; 379-byte inlined form at 5 to 32 units). Only the 4-unit build is committed.

## Result

| Metric | Value |
| --- | ---: |
| Partial windows now relocation-qualified | 14 (12 x 346 B, 2 x 355 B) |
| Bytes | 4,862 |
| Raw-equal bytes | 4,107 |
| Non-relocation differences removed (old candidate) | 104 |
| GOT fields bound to a qualified window's slot | 140 |
| Direct call fields (land on FDE starts) | 56 |
| New windows | 0 |
| Rejected on a destination check | 0 |
| Clean rebuilds with equal `bodies.bin` SHA-256 | 2 (`7014f02b1ebf1a89d4a76ae0db0091a260d183b2e00277b26a74e1be9b482263`) |

| Window | Trailer hooks | Future size | Cell size | Future drop callee |
| --- | ---: | ---: | ---: | --- |
| 0x15e41c0, 0x15e5330 | 0xa8 | 0x50 | 0x100 | 0x15dc550 (unregistered) |
| 0x15e3820, 0x15e4d40 | 0xd0 | 0x78 | 0x100 | 0x15ddf00 |
| 0x15e4be0, 0x15e5490 | 0xd0 | 0x78 | 0x100 | 0x15dcde0 (unregistered) |
| 0x15e3ae0, 0x15e4320 | 0xf0 | 0x98 | 0x100 | 0x15dd6a0 |
| 0x15e51d0, 0x15e5750 | 0x118 | 0xc0 | 0x180 | 0x15e0270 (unregistered) |
| 0x15e3980, 0x15e3da0 | 0x2e0 | 0x288 | 0x300 | 0x15dcca0 |
| 0x15e36b0, 0x15e46c0 (355 B, guard byte at future+0x68) | 0xc8 | 0x70 | 0x100 | 0x15d9d30 |

Corroboration from the callee fields (the compiled symbol at each call site against the window registered at the node destination): all 14 call `<Box<T, A> as Drop>::drop` at 0x15e7650 (registered `node115-fde-twin-15e7650`, "Box release"), `drop_in_place::<Trailer>` at 0x15ded90 (registered `node115-w20-unattributed-a-15ded90`, same symbol), and a `drop_in_place::<CoreStage<..>>` that is a registered tokio `CoreStage` drop window.

Controls (`verify.py`): each 346-byte window rejects the 36 compiled bodies with another trailer layout (432 rejections); a one-byte change of the trailer displacement in the matched body is rejected (14); each replaced candidate is still not relocation-qualified, with the recorded difference count.

## Inferences

- Each window is `raw::dealloc` for a future type of the listed size (alignment at most 8, output `()`); `F<N>` and `O1` are layout-equivalent representatives, not the original futures. For 0x15e36b0/0x15e46c0 the original future has a byte at offset 0x68 whose value 2 means nothing to drop (a niche-encoded empty state); `O1` reproduces that layout, not the type.
- The two windows of each row differ only in the scheduler `Arc::drop_slow` GOT slot (0x64dfdb8 against 0x64dfdc8): the same future type deallocated for two scheduler handle types. Which slot is which handle is not established here.
- The cleanup shape (out-of-line `Box<dyn Any>` release) depends on codegen partitioning. The node mixes the 346-byte and the 379-byte forms, so it does not identify the node's own `codegen-units` value.

## Unknowns and limitations

- The original future types, and the identity of the future drop callees (0x15dc550, 0x15dcde0, 0x15e0270 are unregistered), are not established; those fields count as relocation-qualified bytes only.
- Exception tables are not compared.
- Still partial among tokio windows: `dealloc` 352 B (0x15e4920, 0x15e4a80), whose future drop is guarded by `cmp dword [rbx+0x38], 2; ja` before calling the 774-byte inner drop 0x15db000 with the whole future. Development stand-ins (`Option`-like enums over a `#[repr(u32)]` three-variant inner enum, one or two empty outer states) gave either `cmp dword [rbx+0x38], 3; jae` with the payload drop at +8 (3 differing bytes: offsets 46, 47, 52) or a 230-byte `dealloc`; none is committed. Also still partial: `spawn`, `bind_new_task`, `Core::poll`, `Tx::send`, `spawn_blocking` and several drops.
- No gate is requested.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-002-i11389-tokio-dealloc-cgu4/build.py --build --match   # rustc 1.95.0, offline registry
python3 research/work-items/RE-002-i11389-tokio-dealloc-cgu4/verify.py                  # committed files + pinned binary only
```

`--build` writes to `work/tdc-target`. Raw output: [offline.log](offline.log).

Next question: which future shape gives the 352-byte guard `cmp dword [fut], 2; ja` with an out-of-line drop of the whole inner enum (0x15db000 tests `cmp dword [rdi], 2; jne` first)?
