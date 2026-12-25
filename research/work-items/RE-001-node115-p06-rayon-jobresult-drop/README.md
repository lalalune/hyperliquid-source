# RE-001 node 115: rayon JobResult drop at 0x36d6d40, 0x3d03a40 and 0x3f349c0 and StackJob drop at 0x3cef670 (part foundation-p06)

Issue #3906. Node 115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The complete `.eh_frame` FDEs `0x36d6d40`, `0x3d03a40` and `0x3f349c0` (233 bytes each, 699 in all)
equal one compiled `core::ptr::drop_in_place::<JR<(Half, Half)>>` outside their 15 relocation fields (639 bytes
raw-equal), and all 15 fields (`_rjem_sdallocx` through the GOT and `_Unwind_Resume`) resolve to the same
destination as in the build (`offline.log`). `JR` is a layout-equivalent stand-in for `rayon_core::job::JobResult`
and `Half` (`Option<Result<String, String>>`) for its two Ok halves; the labels describe the layout, not the
node type names. The three windows are tagged `component: foundation, dependency: vendored-crates`, like the
other rayon job windows.

**StackJob drop.** The FDE `0x3cef670` (252 bytes) equals one compiled `drop_in_place::<SJ>` outside its 6
relocation fields. `SJ` stands for a `rayon_core::job::StackJob` whose first 0x40 bytes (latch and closure) need
no drop; its JobResult at `+0x40` (0 None, 1 Ok, else Panic) holds a rayon `CollectResult` (start `+0x48`,
initialized length `+0x58`) of 0x28-byte items, each with a `BTreeSet<[u8; 32]>` at `+0x10`. Four of its six
fields resolve equal (allocator, `_Unwind_Resume`, `panic_in_cleanup`). The two calls to `0x392ffe0` resolve only to
the registered window `node115-rsc-392ffe0` (drop of a `BTreeMap<[u8; 32], SetValZST>` representative); the callee
compiled by the probe is the same length but differs in 14 bytes, so that destination is not shown by compilation here.
The caller `0x3b8716a` is in a fee-scale search join window.

Packet total: 4 functions, 951 bytes, 867 raw-equal, 0 differences outside 21 relocation fields (19 equal,
2 registered).

**Registration after rebase.** Two more StackJob copies, `0x36ce220` and `0x3cee850` (194 bytes each, layout
`SJ([u64; 8], JR<Half>)`), matched outside relocations as well, but `RE-001-i3929-stack-tail-selector` registered the
same extents (compiled) first, so they are left to that packet and not included here.

## Observations (from the node bytes)

- The three bodies are byte-identical outside rip-relative displacements.
- Word `+0` carries the JobResult tag in the niche of the first half: 3 returns (None), 4 drops a
  `Box<dyn Any + Send>` at `+8`/`+0x10` (vtable slot 0, then a free with the vtable size and align, also inline in
  the landing pad), anything else is Ok.
- Ok drops two 32-byte halves at `+0` and `+0x20`. Each has a tag word; tag 2 owns nothing, the other two
  states own a byte buffer (capacity at `+8`, pointer at `+0x10`, freed with `cap` bytes and flags 0).
- Callers: `0x3b8fd5c`, `0x3b90338`, `0x3b90918` lie in `rayon_core::registry::Registry::in_worker_cross`
  windows, `0x371b5e7`, `0x371be56` in `StackJob::execute` windows, `0x3f138cb`, `0x3f13c77` in
  `LocalKey::with` windows; `0x3717180` and `0x3f14567` are in fee-scale search windows that run the join.

## Inferences and unknowns

- The halves could be any three-state enum with one owned byte buffer in two states (for example
  `Option<Result<String, String>>`, or a `Result` whose error owns one buffer). The node names are not known.
- Two other layouts were compiled in scratch and not kept (not logged): a three-variant enum with two `String`
  arms has the same size but differs in 4 non-relocation bytes; `(Option<String>, Option<Vec<u8>>)` is 241 bytes.

## Reproduce

    p=research/work-items/RE-001-node115-p06-rayon-jobresult-drop
    bash $p/build.sh SCRATCH
    python3 -B $p/tools/packet.py $p --rebuild --objects SCRATCH/objects
    python3 -B $p/tools/packet.py $p --check

`build.sh`, `tools/` and `probe/dep.rs` are copied unchanged from `RE-001-node115-p08-rayon-job-drop`.
`offline.log` holds the commands and outputs, including the `--write` that registered the windows in
`research/byte-windows/p06-rayon-jobresult-drop.json`.
