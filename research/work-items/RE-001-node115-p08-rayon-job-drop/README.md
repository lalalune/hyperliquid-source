# RE-001 node 115: rayon StackJob drop at 0x5623bb0 and 0x5a3eb50 (part rust-core-p08)

Issue 11390. Node 115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The complete `.eh_frame` FDEs `0x5623bb0` and `0x5a3eb50` (369 bytes each, 738 in all) equal one compiled
`core::ptr::drop_in_place::<SJ5623bb0>` outside their 8 relocation fields (714 bytes raw-equal), and all 8 fields
(`_rjem_sdallocx` through the GOT, `_Unwind_Resume`, `panic_in_cleanup`) resolve to the same destination as in the
build (`offline.log`). No stand-in functions are used. `SJ5623bb0` is a layout-equivalent stand-in for a rayon_core
`StackJob`; the labels describe the layout, not the node's type names. Both windows are tagged
`component: foundation, dependency: vendored-crates` like the other rayon job windows; the owner table says
`crate:rayon_core` (rule `callers-dependency`, three callers each: 0x544ad10, 0x544d480, 0x544df40 and
0x59deaf0, 0x59e1120, 0x59e1ab0).

## Observations (from the node bytes)

- Word `+0` is the `Option` tag of the closure. When it is set, the drained slice producer at `+0x18`/`+0x20` is
  replaced by an empty slice whose pointer is 1 (byte-aligned items) and nothing is dropped, so the items have no
  drop glue.
- Word `+0x40` is the `JobResult` tag: 0 returns, 1 drops the `Ok` value, anything else drops a
  `Box<dyn Any + Send>` at `+0x48`/`+0x50` (vtable slot 0, then a free with the vtable's size and align).
- The `Ok` value at `+0x48` is read as (start, _, initialized length at `+0x58`), the rayon `CollectResult`
  shape: it drops `initialized` items of 0x88 bytes in place and frees nothing itself. Each item owns a `Vec` at
  `+0x18` of 0x90-byte rows (`cap * 0x90` bytes freed), each row a byte buffer at `+0x20`.
- On unwind from the boxed value drop, the box is freed inline in the landing pad.

## Inferences and unknowns

- The closure type, the latch and the item and row types are not known; only the owned fields that the drop touches
  are modelled. The two copies differ only in their callers.

## Build and negative results

`build.sh`, `tools/` and `probe/dep.rs` (the allocator, trimmed to it) come from `RE-001-node115-p08-poll-drop`.
With the same types in the single-crate probe of `RE-001-node115-p08-small-drops` (allocator in the final crate) the
body is 338 bytes: the landing pad calls the `Box` deallocation out of line. A second probe type sharing the same
`JobResult` instance keeps that drop out of line (31 bytes, a tail jump), and items of `u64` give a dangling pointer of
8 instead of 1 (scratch builds, not logged).

## Reproduce

    p=research/work-items/RE-001-node115-p08-rayon-job-drop
    bash $p/build.sh SCRATCH
    python3 -B $p/tools/packet.py $p --rebuild --objects SCRATCH/objects
    python3 -B $p/tools/packet.py $p --check

`offline.log` holds the commands and outputs, including the `--write` that registered the windows in
`research/byte-windows/rust-core-p08-rayon-job-drop.json`.
