# Drop glue of one record layout in node #115 (rust-core p01, #11390)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static and offline: the node is never run.

## Result

Two complete functions, `0x2aa2510..0x2aa2685` and `0x2c8e280..0x2c8e3f5` (373 bytes each, 746 in all), equal
`drop_in_place` glue compiled by Rust 1.95.0 from one layout model, outside their relocation fields. 623 bytes are
equal as they stand; the other 123 lie in 32 relocation fields (`offline.log`). Not registered: RE-002-node115-rust-core-p04-drops registered both extents first, compiled from source
(`node115-p04-drop-2aa2510`, `node115-p04-drop-2c8e280`), so this packet is an independent second comparison and
lists both in `withdrawn.json`. Drop glue is core code, so such windows carry the `rust-core` dependency tag. The owner table
(RE-001-node115-function-owners) leads both to `component:node-runtime`: each has one caller, `0x2aef53f` and
`0x2cbac1b`, in larger functions that the table assigns to node-runtime.

## What is modelled

`probe/node.rs` holds a layout, not recovered source. `R<T1>` reproduces the offsets, empty cases and drop order
seen in the target; field names and meanings are unknown, and so are fields that need no drop.

Observed in the target (both copies):

- `+0x6c0` is dropped first: an optional value that is empty when the word at `+0x6c0` is `0x8000000000000000`
  (the capacity niche of a string). Its strong count at `+0x6e0` is decremented first (`lock dec`; the slow path is
  a GOT call), then the string buffer at `+0x6c0`/`+0x6c8` is freed (`_rjem_sdallocx` with flags 0).
- Then a string at `+0x20`, one GOT call on `+0x140`, two direct calls to `0x2a931a0` on `+0x168` and `+0x410`,
  and last the optional record at `+0x38`, the `A97` layout of RE-001-node115-foundation-drop-layouts (empty when the
  32-bit field at `+0x138` is 1,000,000,000). Its glue is inlined on the normal path (hash table of 48-byte
  buckets at `+0xf0`, tail call of `0x2ab4880` on `+0x40`) and called out of line, `0x2ac80c0`, on the unwind path.
- The landing pads drop the remaining fields in the same order.

Model devices, not claims about the node: `Tg` (a two-variant `repr(u64)` enum at offset 0) gives the record its
largest niche at offset 0, so rustc keeps the start-biased field order; the bools inside the opaque fields `Ex` and
`X` and the `UnsafeCell` around `T` and the strong count rank the fields by niche size, which sets the layout while
the declaration keeps the drop order. Fields whose drop is a call are opaque stand-ins (`U`, `Ex`, `Al`); the match
shows that a function is called there and whether it can unwind, not which type it drops.

## Not solved

`R<T2>` in the same probe models the sibling glue `0x2a9e9b0` / `0x2c8b790` (679 bytes; same record, with an L1Map
whose small form is a ring of 40-byte rows and a plain-value BTreeMap at `+0x6c0`). Its offsets match, but no build
tried so far inlines both `VecDeque::drop` and the BTreeMap `IntoIter` drop the way the target does, so it is not in
`spec.json` and has no window.

Unwind tables are not compared. No gate changes.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-p01-pair-drop-layouts/rebuild.py --check
python3 -B research/work-items/RE-001-node115-p01-pair-drop-layouts/rebuild.py --recorded
```

`rebuild.py` is the script of RE-001-node115-foundation-drop-layouts, unchanged; `probe/base.rs` and `probe/hl.rs`
are copied from that packet too.
