RE-001: node 115 tokio task `Cell<F, S>` drop glue and `raw::dealloc` for more future sizes
=========================================================================================

- Component ID: foundation, dependency `vendored-crates` (tokio 1.53.1: generic task cell destruction instantiated once per spawned future type)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (byte comparison against independently compiled bodies) plus explicit unknowns
- Registry: 78 new windows, 28,550 bytes, in the shard `research/byte-windows/foundation-tokio-cell-variants.json` (ids `node115-tokiocell-variant-*`). None overlaps a window registered before this packet.

Question
--------

Registered windows `node115-w20-unattributed-a-15f15a0` (357 bytes, `drop_in_place::<Cell<F, S>>`) and `node115-conc-w17-146c650` (379 bytes, `tokio::runtime::task::raw::dealloc` with the cell drop inlined) drop a task cell: the scheduler `Arc` at 0x20, the `Stage<F>` (running future at 0x38, or a finished `Result<(), JoinError>` whose panic payload is a `Box<dyn Any>`), then the trailer waker and the optional hooks `Arc`, and free the cell with `sdallocx(.., size, MALLOCX_LG_ALIGN(7))`. A masked shape census over the FDE index found 78 unregistered complete `.text` FDEs (46 of 357 bytes, 32 of 379 bytes) that repeat those bodies and differ only in the trailer displacements and the cell size, that is, in the size of `F`. Does rustc 1.95.0 reproduce them when `F` has the same size?

Method
------

`harness/` is a project-authored crate (MIT) using `tokio =1.53.1` (`rt-multi-thread`) and `tikv-jemallocator =0.6.0` as global allocator. `F<N>` is `repr(C)` `(D, [u64; N])`, 8N + 8 bytes, align 8, a future that is ready at once. Its only drop work is `D::drop` at offset 0, which is `inline(never)`, may panic and lets `&mut self` escape through `black_box`. `main` spawns one `F<N>` for each of the 17 trailer layouts the census needs (`HOOKS` in `build.py`; future size = hooks offset - 0x58). The release profile is opt-level 3, overflow checks, ThinLTO and **16 codegen units**. During development a one-codegen-unit build kept `<Box<dyn Any> as Drop>::drop` out of line in the cleanup path and produced no matching cell drop; that trial is not part of the committed evidence. `build.py --build` extracts every `drop_in_place::<Cell<F<N>, S>>` and `raw::dealloc` body of at least 64 bytes and its relocations from the post-LTO objects into `bodies.bin` and `bodies.json`.

`build.py --match` (or `--register`) first recompares registered windows of the same lengths. The 12 that are relocation-qualified against a compiled body give the allowed bindings: the destinations of the GOT calls (`Arc::drop_slow` for scheduler and hooks, `_rjem_sdallocx`, `panic_in_cleanup`) and `_Unwind_Resume`. It then compares every unregistered complete `.text` FDE with each compiled body of the same length using `tools/byte_progress.compare`. A window is accepted only if:

1. the comparison is relocation-qualified: every byte outside the recorded four-byte relocation fields is equal;
2. all GOT and `_Unwind_Resume` fields resolve to exactly the destinations of one of those registered windows (body length included);
3. every direct call field (the future drop, `CoreStage`/`Stage` drop and `Trailer` drop) resolves to a `.text` FDE start.

Result
------

See `offline.log` for the commands and raw output.

| Metric | Value |
| --- | ---: |
| Future sizes compiled / bodies extracted | 17 / 68 |
| Registered windows reproduced by this harness | 12 |
| Accepted new windows (cell drop 357 B / dealloc 379 B) | 78 (46 / 32) |
| Bytes compared | 28,550 |
| Raw-equal bytes | 24,776 |
| Relocation fields bound to a registered window | 766 |
| Direct call fields (identity unverified) | 234, to 85 distinct FDE starts |
| Candidates rejected on a destination check | 0 |

The accepted windows are exactly the 78 FDEs of the census for these two shapes. Two clean builds produced the same `bodies.bin` SHA-256 (both recorded in `offline.log`).

Inferences
----------

- Each window is the task cell destruction for some spawned future type whose size equals the recorded future size (alignment at most 8, output `()`), on a scheduler whose `Arc` drop matches one of the four registered binding windows. `F<N>` is a layout-equivalent representative, not the original future.

Unknowns and limitations
------------------------

- The original future types and the identity of the 85 direct callees (future drop, stage drop, trailer drop) are not established. Those fields count as relocation-qualified bytes only.
- Caller-based ownership is not established. The windows carry the foundation component with the `vendored-crates` dependency tag; a matching generic library body is not foundation completion.
- No gate is requested. The foundation `identity` gate remains false.

Reproduce
---------

```sh
make fde-index
python3 research/work-items/RE-001-node115-foundation-tokio-cell-variants/build.py --generate --build --match
python3 -m unittest tests/test_foundation_tokio_cell_variants_115.py
```

`--build` needs the rustc 1.95.0 toolchain and the crates in `harness/Cargo.lock` (output in `work/tcell-target`). The test needs only the committed files and the target.
