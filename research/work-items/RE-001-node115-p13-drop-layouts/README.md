# Drop glue of one 0x6c8-byte record in node #115, three copies (vendored-crates-p13, #11389)

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static and offline.

## Result

Three complete functions of 336 bytes each, at 0x2a9d3c0, 0x2c8a8e0 and 0x5a41320 (shape de5f56cf2e),
equal one drop_in_place glue compiled by Rust 1.95.0 from the layout model A336, outside their relocation
fields. Of the 1,008 bytes, 834 are equal as they stand; the other 174 lie in 48 relocation fields. None of
the three had a window before. Drop glue is core code, so the windows carry the rust-core dependency tag.

## What is modelled

probe/node.rs holds a layout, not recovered source. The framework (opaque payloads U, UP, Ul, the record
A97 and the allocator in probe/base.rs) is copied from RE-001-node115-foundation-drop-layouts, and so is
rebuild.py. Names and meanings of the fields are unknown.

Observations (from the target bytes and the rebuilt layout):

- The record is 0x6c8 bytes. Fields are dropped in this order: a vector of 120-byte rows at +0x6b0 (its
  Vec::drop is out of line and can unwind), a String at +0x10, a field at +0x130 whose Drop is one call
  through the GOT, two 680-byte fields at +0x158 and +0x400 (out-of-line glue), and an optional A97 record
  at +0x28 (inline on the normal path, out of line on the unwind path).
- rustc places these fields only if the field at +0x0 (16 bytes, no drop) has a niche larger than a Vec
  capacity, the vector at +0x6b0 has no niche and an 8-byte field without a niche is declared before it
  (it lands at +0x6a8), and the fields at +0x130, +0x158 and +0x400 each have a pointer niche. The const
  asserts in probe/node.rs pin every offset.
- Callees: the rows vector drop is 0x23297e0 (0x5b4d2c0 in the third copy); the 680-byte fields are dropped
  by 0x2a931a0, 0x2c820f0, 0x5a39fb0 (registered as consensus drops of a struct with a Box<dyn Trait>);
  the GOT slot of all three copies holds 0x15516f0 (registered as the foundation lock registry removal);
  the A97 glue is 0x2ac80c0, 0x2caaef0, 0x5a5b1e0 and its inner field 0x2ab4880, 0x2c9a120, 0x5a4d200.
  These destinations are recorded in records.json; their bodies are not compared here.

## Attribution

Component consensus: the sole caller of 0x5a41320 is first-party consensus code (owners table, rule
callers-first-party), and the two 680-byte fields are consensus types. For 0x2a9d3c0 and 0x2c8a8e0 the
owners table says unknown (callers with different owners); they are the same type's glue, so they are
put under the same component. Dependency tag rust-core.

## Build dependence

drop_in_place::<U<20>> and drop_in_place::<Vec<Ul<5, 15>>> need users of their own (keep2, keep3), as in
the source packet; without the first, the A97 inner field is dropped through a wrapper glue. The rows must
unwind and their glue must be inlined into Vec::drop: in session builds, non-unwinding rows lost the
landing pad of the Vec::drop call, and rows whose glue stayed out of line (U<14>, or Ul with 12 calls) let
Vec::drop be inlined into the record glue. Those builds are not committed and give no evidence here.

Unwind tables are not compared. No gate changes.

## Reproduce

    python3 -B research/work-items/RE-001-node115-p13-drop-layouts/rebuild.py --check
    python3 -B research/work-items/RE-001-node115-p13-drop-layouts/rebuild.py --recorded
