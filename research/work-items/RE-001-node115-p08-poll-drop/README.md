# RE-001 node #115: Poll/JoinError result drop at 0x562d700 (part rust-core-p08)

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The complete `.eh_frame` FDE `0x562d700` (204 bytes) equals one compiled
`core::ptr::drop_in_place::<Poll<Result<Result<Vec<[u8; 20]>, ThinError>, JoinError>>>` outside its 4 relocation fields
(192 bytes raw-equal), and all 4 fields (`_rjem_sdallocx` through the GOT and `_Unwind_Resume`) resolve to the same
destination as in the build (`offline.log`). `ThinError` and `JoinError` are the layout stand-ins of
`RE-002-node115-alloc-partials` (the anyhow thin error pointer; the tokio `Cancelled | Panic(Box<dyn Any + Send>)` repr
with a `NonZeroU64` id). The window is tagged `dependency: rust-core` (compiler drop glue; the owner table says
`lead crate:tokio`, rule `callers-dependency`).

## Observations

- Word `+0` is the `Poll`/`Result` tag: 2 returns, 1 drops the `Option<Box<dyn Any + Send>>` at `+0x10`/`+0x18`
  (vtable slot 0, then a free with size `+8` and align `+0x10`), 0 drops the inner result at `+8`.
- In the inner result the capacity niche `MIN` selects the error: the thin pointer at `+0x10` is dropped through slot 0
  of the vtable it points to; otherwise a `Vec` of 20-byte, 4-aligned items (`cap * 20` bytes) is freed.
- On unwind from the boxed value drop, node 115 frees the box inline in the landing pad.

## Change and negative result

`probe/`, `build.sh` and `tools/` are copies from `RE-002-node115-alloc-partials`; `probe/main.rs` adds one `keep`
line for this type, and `packet.json` names only `0x562d700`. The other instances in the probe are that packet's and
are already registered, so `--write` takes none of them.

The same types written into the single-crate probe of `RE-001-node115-p08-small-drops` (allocator in the final crate)
give 173 bytes: the landing pad calls `<Box<T> as Drop>::drop` instead of freeing inline. With the stand-in types and
the allocator in the upstream `dep` crate, as here, the body is the node body (scratch build, not logged).

## Reproduce

From the repository root, rustc 1.95.0:

    q=research/work-items/RE-001-node115-p08-poll-drop
    bash $q/build.sh SCRATCH
    python3 -B $q/tools/packet.py $q --rebuild --objects SCRATCH/objects
    python3 -B $q/tools/packet.py $q --check

`--write --lib SCRATCH/lib` instead of `--rebuild` registers the window. `offline.log` is the raw output of a clean run.
