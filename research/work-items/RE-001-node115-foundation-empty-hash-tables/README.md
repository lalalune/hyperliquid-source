# RE-001 #3906: six empty std `HashMap` tables that foundation code copies from `.data.rel.ro`

- Component: `foundation` (issue #3906), data closure. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Claim status: observation for the 32 bytes and the relocation layout of each object, and for the two 16-byte
  rip-relative reads in the first foundation referrer. Inference for the type (empty hashbrown `RawTable` behind
  `std::collections::HashMap/HashSet::new`). Registers 6 `.data.rel.ro` data windows (192 bytes), tagged
  `dependency: rust-std`. No code window, denominator or gate change. Partial: the data closure stays open.

## Why these were open

The [foundation data closure](../RE-001-node115-foundation-data-closure/README.md) listed each object twice: the start as
"pointer and word" and the second half (+16) as "vtable-shaped, no drop, not listed". The +16 rows are not vtables: the
code loads the object as two 16-byte halves (`movups xmm, [rip+X]` and `[rip+X+16]`). 0x649d620 (56 foundation
referrers) was the largest open vtable-shaped row and is one of these halves.

## Method

[tables.py](tables.py) reads the targets in [targets.tsv](targets.tsv) (open closure rows whose only relocation is
`R_X86_64_RELATIVE` to 0x450150) and requires, for each:

- the 32 file bytes equal the compiled `HashMap::new` empty table that
  [RE-006-i3915-pointers](../RE-006-i3915-pointers/README.md) built with rustc 1.95.0 (`probe.bin` offset 464; all
  zero, because the ctrl word is a zero-filled relative relocation);
- the only dynamic relocation is at +0, addend 0x450150, which starts the registered 16-byte window
  `node115-i11363-dobj-w1-450150` holding sixteen 0xff bytes (hashbrown `Group::static_empty`).;
- the first foundation referrer reads exactly offsets +0 and +16;
- no other data window overlaps.

[offline.log](offline.log) is the replay: 6 tables, 192 bytes, none refused. Orderbook registered the same object shape
earlier (`ob-pointers.json`, 0x641f960 and 0x649a358).

## Unknowns

- std `HashMap` and the crates.io `hashbrown` produce the same 32 bytes and share the one empty group, so the
  `rust-std` tag rests on the std `HashMap` reading of the referrers (for example `fx-keyed-map`, a std map with an
  Fx hasher) and is not proven per object.
- About 50 more objects of this shape in `.data.rel.ro` are referenced only by other components and are not registered
  here.
