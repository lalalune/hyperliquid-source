# Drop glue of one record layout in node #115 (rust-core p01, #11390)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static and offline: the node is never run.

## Result

Three complete functions (the third is registered, see below): two, `0x2aa2510..0x2aa2685` and `0x2c8e280..0x2c8e3f5` (373 bytes each, 746 in all), equal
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

## Third function: 0x5a3ded0 (registered)

`0x5a3ded0..0x5a3e03d` (365 bytes) equals `drop_in_place::<s5::S5<s5::P5<u64>>>` compiled from `probe/s5.rs`
outside its relocation fields: 307 bytes are equal as they stand, the other 58 lie in 19 relocation fields, and
every field resolves to a complete #115 function or the same import (`records.json`, record 2). Registered as
`node115-rust-core-p01-s5-drop-5a3ded0` in `research/byte-windows/rust-core-p01-pair-drop-layouts.json`, component
`node-runtime`, dependency `rust-core`. The owner table gives the function no owner of its own; its callers are
`0x5a6bfb0` (node-runtime, node/src/node.rs:608) and `0x5a8e4c0`, the `Arc::drop_slow` of a 0xb28-byte `ArcInner`.

Observed in the target:

- It is the S<P> record of RE-002-node115-rust-core-p04-drops (0x2aa2510 family) with a 16-byte head instead of
  32 bytes, so every base field sits 0x10 lower: Vec<u8> `@0x10`, lock registration `@0x130` (GOT 0x64e1088 ->
  0x15516f0), two values `@0x158`/`@0x400` (glue 0x5a39fb0), optional A97 record `@0x28` (None when the u32
  `@0x128` is 1,000,000,000; hash table of 48-byte buckets inlined, then a tail call of 0x5a4d200 on `@0x30`;
  the landing pad calls the out-of-line record glue 0x5a5b1e0).
- P is dropped first: the word `@0xb00` is passed by value to 0x5a52a00, then a strong count `@0xb08` whose slow
  path is the GOT call to 0x5a8c0f0 (it frees a 0x18-byte `ArcInner`, so the payload is 8 bytes and needs no
  drop), then `@0x6b0` through 0x5a4bb80.
- The `Arc` slow-path call has no landing pad; every other call that can unwind has one.

Model devices, not claims about the node: `P5 = { x: Xp, a: Arc<u64>, y: Opn<5, 136> }` behind `std::sync::Mutex`
(the 8-byte gap `@0x6a8`); `Opn` carries a 253-value niche at offset 0 so it is placed first while declared last.
`Arc<u64>::drop_slow` loses its landing pad only when it is defined in the same codegen unit as the glue and the
glue is in a library crate (the call stays a GOT call, but LLVM can infer that it does not unwind): that is the
`-Ccodegen-units=1` rlib `s5`. `units.py` shows that 2, 4 and 16 units give 370 bytes (`offline.log`); in those
builds the slow-path call keeps a landing pad. `dq` gives the `Opq` glue a second caller so that, with one unit, it
stays out of line and the A97 glue can be inlined on the normal path; in the node 0x5a4d200 has several callers.
`Lk` lives in the upstream crate `s5up` so its Drop is a GOT call, as in the p04 model. Names, payload types and
callee bodies are stand-ins.

Not compared: unwind tables, and the callees 0x5a52a00, 0x5a4bb80, 0x5a39fb0, 0x5a4d200, 0x5a5b1e0.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-p01-pair-drop-layouts/rebuild.py --check
python3 -B research/work-items/RE-001-node115-p01-pair-drop-layouts/rebuild.py --recorded
python3 -B research/work-items/RE-001-node115-p01-pair-drop-layouts/units.py 1 2 4 16
```

`rebuild.py` is the script of RE-001-node115-foundation-drop-layouts, unchanged; `probe/base.rs` and `probe/hl.rs`
are copied from that packet too.
