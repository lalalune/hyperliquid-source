# RE-001 node 115: FlatMap drop glue at 0x3d8d210, 0x3d8d720 and 0x3d8e4e0 (part foundation-p06)

Issue #3906. Node 115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The complete `.eh_frame` FDEs `0x3d8d210` (208 bytes), `0x3d8d720` (602) and `0x3d8e4e0` (233), 1,043 bytes
in all, each equal one compiled `core::ptr::drop_in_place::<FlatMap<..>>` outside their 25 relocation fields (944 bytes
raw-equal). 17 fields resolve to the same destination as in the build (allocator, `_Unwind_Resume`,
`panic_in_cleanup`). 8 call fields resolve only to registered windows: the callees compiled from the stand-in types
differ from the node callees (`offline.log` and `records.json` give each case), so those destinations are not
shown by compilation here. All key, value and element types are layout-equivalent stand-ins; the map closures are
zero-sized, as the iterator offsets require.

| FDE | Iterator | Inner rows |
| --- | --- | --- |
| `0x3d8d210` | L1Map owning iterator, 40-byte rows; drops out of line (VecDeque `0x458dcb0`, B-tree `0x393dc20`) | front/back `vec::IntoIter` of 0x148-byte elements, drop `0x3d65210` |
| `0x3d8d720` | L1Map owning iterator, `[u8; 20]` keys, `Vec<48-byte row>` values, row drops inline, B-tree `dying_next` `0x3904b80` | 48-byte Copy rows |
| `0x3d8e4e0` | fused `vec::IntoIter` of 80-byte items with a `Vec` of 72-byte rows at `+0` | 72-byte Copy rows |

## Observations (from the node bytes)

- L1Map arms: word 0 = 3 is the fused `None`, 2 is the VecDeque arm (buffer freed with cap times the row size), other values
  are the B-tree front handle. Front and back inner iterators sit at `+0x48` and `+0x68`, after the 0x48-byte B-tree
  iterator. This is the iterator enum of `RE-010-i3912-l1map-iterator-drops/README` wrapped in `FlatMap`.
- 0x3d8e4e0: the outer iterator is at `+0` (32 bytes, so the closure is zero-sized; a `fn` pointer moves it to `+0x40`).
- Callers: 0x3d8d210 from the collector 0x3d6c090 (called from 0x3bed8a0); 0x3d8d720 from 0x3dad900 (called from 0x451e9b0);
  0x3d8e4e0 from 0x3d6fbe0 (called from 0x44770f0). None of these callers is registered.

## Inferences and unknowns

- Owners: the two L1Map windows are tagged foundation because they are drop glue of an adaptor over the `base/src/l1_map`
  owning iterator; the consuming callers are unregistered and their owners are not established. 0x3d8e4e0 is tagged assets
  because its only caller chain ends in 0x44770f0, which lies between the RE-004 assets windows (0x4477930, 0x4478670).
- 0x3d8d210: the body fixes only a 40-byte row with an align-1 key; `[u8; 12]` is one choice.
- 0x3d8d720 matched with `[u8; 20]` keys; `[u64; 3]`, `[u8; 24]`, `[u32; 6]` and `(u64, [u8; 16])` keys were compiled in scratch
  and differ in 174 bytes (not logged).

## Reproduce

    p=research/work-items/RE-001-node115-p06-flatmap-drops
    bash $p/build.sh SCRATCH
    python3 -B $p/tools/packet.py $p --rebuild --objects SCRATCH/objects
    python3 -B $p/tools/packet.py $p --check

`build.sh`, `tools/` and `probe/dep.rs` are copied unchanged from `RE-001-node115-p08-rayon-job-drop`. `offline.log` holds the
commands and outputs, including the `--write` that registered the windows in `research/byte-windows/p06-flatmap-drops.json`.
