RE-007 · node #115 drop of a consensus record ending in an optional hash-table record (1 function)
=================================================================================================

- Component ID: consensus drop glue (rust-core dependency), issue 11390 (rust-core part p03).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14) standard library and tikv-jemallocator 0.6.0, locked in
  probe/crec/Cargo.lock; own probe code in [probe/crec/src/main.rs](probe/crec/src/main.rs), built on the devices of
  [RE-007-node115-p03-record-map-drops](../RE-007-node115-p03-record-map-drops/).
- Claim status: observation for the byte comparison, field offsets, drop order and callees; inference for the stand-in
  types. Partial, no gate change.

Registered (282 bytes, 233 raw-equal)
-------------------------------------

| Address | Bytes | Probe function |
|---|---|---|
| 0x24ab6a0 | 282 | `drop_in_place::<R>` (one codegen-unit context, 16 units, `build.sh`) |

`offline.log` holds the build, an independent rebuild and the offline check: 0 differences outside 14 relocation
fields; 13 one-bit and 1 one-byte-shift controls rejected. Every relocation field reaches the address the node uses:
8 stand-ins named after their node callee, 6 equal (allocator, `_Unwind_Resume`, `panic_in_cleanup` and the
cleanup callee 0x24b6bb0, whose bytes equal the probe's own `drop_in_place::<Option<A97i>>`; that window is already
registered by RE-001-node115-foundation-drop-layouts and is not credited here).

Observations (from the #115 bytes)
---------------------------------

- Drop order, read from the four landing pads: the field at +0x6c0 (call 0x24b3f00), a byte vector at +0x20
  (capacity +0x20, pointer +0x28, freed with alignment 1), +0x140 (call through the GOT slot 0x64e1088, which holds
  0x15516f0), +0x168 and +0x410 (both call 0x24a9f30), then the optional record at +0x38.
- The optional record is inlined on the normal path and called (0x24b6bb0) in the cleanup path: it is empty when the
  32-bit field at +0x138 is 1,000,000,000; otherwise its 48-byte-bucket table at +0xf0 is freed (alignment 16) and
  the field at +0x40 is dropped by a tail call to 0x24b3bd0.
- The only direct caller is 0x24b89fc in 0x24b8900.

Inferences
----------

- The layout is a model: rustc 1.95 sorts same-alignment fields by niche size (largest first, ties in declaration
  order), so the probe reaches the node offsets with a no-drop prefix with a capacity niche (+0x00), NonZero niches
  on the +0x140/+0x168/+0x410 stand-ins and a NonZero word at +0x6b8, and no niche on the +0x6c0 stand-in. Field
  names, contents and the types behind 0x24b3f00, 0x15516f0 and 0x24a9f30 are not recovered.
- The optional record `A97i` is laid out with its table first in drop order and its `Duration` last (rustc's
  end-biased niche placement), giving 0x108 bytes with the nanoseconds at +0x100.
- Owner: consensus, from the callees (0x24b3f00 consensus 4-map drop; 0x24a9f30 and 0x24b3bd0 exact copies of
  consensus drops). Drop glue is core code, so the window carries the rust-core dependency tag.

Reproduce
---------

    research/work-items/RE-007-node115-p03-consensus-record-drop/build.sh $TMPDIR/crout
    python3 -B research/work-items/RE-007-node115-p03-consensus-record-drop/tools/packet.py         research/work-items/RE-007-node115-p03-consensus-record-drop --rebuild --objects $TMPDIR/crout/objects
    python3 -B research/work-items/RE-007-node115-p03-consensus-record-drop/tools/packet.py         research/work-items/RE-007-node115-p03-consensus-record-drop --check
