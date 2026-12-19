# RE-001 node #115: `Vec` drop of the 0xa8-byte record item (part rust-core-p08)

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** Two complete `.eh_frame` FDEs of 148 bytes, `0x51b4350` and `0x51c5fa0`, equal one compiled
`drop_in_place::<Vec<E2abefc0>>` outside its 4 relocation fields (280 of 296 bytes raw-equal), and all 4 fields
(`_rjem_sdallocx` through the GOT, twice each) resolve to the same destination as in the build (`offline.log`).
The element type is a layout-equivalent probe type, so the label names the layout, not the node type.

## Observations

- Each FDE drops a `Vec` (pointer at `+8`, length at `+0x10`) of 0xa8-byte items: a `String` at item `+0x10`, then at
  `+0x78` an owner whose capacity is tested with `test; js; je` before the free, then frees `cap * 0xa8`.
- Both are called once, from `0x51fd0d0` (the rolling record writer path; the owner table says `lead component:bridge`,
  rule `callers-first-party`).
- `RE-002-node115-rust-core-drop-glue` already registered the single-item drop of this layout (`0x51c3020`,
  `0x2439fc0`) with the probe type `E2abefc0(U<2>, String, U<10>, S4, U<3>)`, `S4 = { S(String), B, C, D }`.

## Change

`probe/main.rs` is that packet probe with one more kept type: `P1 Vec<E2abefc0>` in the `keep!` list. Nothing
else differs. `tools/` and `build.sh` are copies; `packet.json` has its own id prefix, shard and one type description.

## Negative results (not committed, scratch builds)

A cargo crate with `tikv-jemallocator =0.6.0` as global allocator and the same repr(C) layout gives 146 bytes: the
capacity test becomes one `jle` instead of `js` + `je`. That held for `Option<String>`, `Option<Option<String>>`,
`Option<Vec<u8 or u16 or u64 or bool>>`, `Cow<str>`, `OsString`, `CString`, `VecDeque<u8>`, the 4- and 5-variant string
enums, with or without separate users of the item drop. The probe of the drop-glue packet (its own `GlobalAlloc` calling
`_rjem_sdallocx`, plain `rustc`) gives `js` + `je` and the node bytes. Why the allocator wrapper changes that test is
not known.

## Unknowns

- The node type of the item and of the field at `+0x78` (any owner with the String capacity niche and three empty
  variants fits).
- `0x51fd0d0` itself (6,301 bytes) is not compared.

## Reproduce

From the repository root, rustc 1.95.0:

    p=research/work-items/RE-001-node115-p08-vec-item-drop
    bash $p/build.sh SCRATCH
    python3 -B $p/tools/packet.py $p --rebuild --objects SCRATCH/objects
    python3 -B $p/tools/packet.py $p --check

`--write` instead of `--rebuild` registers the windows. `offline.log` is the raw output of a clean run.
