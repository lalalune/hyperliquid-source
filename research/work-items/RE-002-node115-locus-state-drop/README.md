RE-002 · node #115 drops of the fee tracker and the exchange state that owns it (9 functions)
============================================================================================

- Component ID: rust-core drop glue in foundation state code (issues 3929 and 11390); owner foundation.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14) standard library, indexmap 2.7.1, hashbrown 0.15.2,
  tikv-jemallocator 0.6.0, all locked in [probe/Cargo.lock](probe/Cargo.lock); own probe code in [probe/](probe/).
- Claim status: observation for the byte comparisons, offsets, drop order and callees; inference for the stand-in
  types and for every field name. Partial for both issues, no gate change.

Registered: 9 windows, 25,618 bytes
-----------------------------------

| Functions | Bytes | Value dropped |
|---|---:|---|
| 0x2ab4c70 0x2c9a340 0x2df9de0 0x4df62a0 0x5a4d410 | 1,553 each | 0x190-byte fee tracker, schedule drop inlined |
| 0x4de94a0 | 4,783 | 0x27a8-byte exchange state (HyperEvm instance), locus drop inlined |
| 0x563e6b0 | 4,803 | 0x4e38-byte exchange state (block-building instance), locus drop inlined |
| 0x5a52a00 | 4,816 | the same through a by-value box, which frees 0x4e38 bytes |
| 0x5642360 | 3,451 | 0x42c8-byte block-building instance, locus drop called, no box free |

The probe also compiles both bodies of the locus drop itself without a difference outside relocation fields: 1,379
bytes (0x18a9570 0x1db6da0 0x2ac4810 0x2ca7bc0 0x2e03b20 0x487d520 0x56410d0 0x5a58ba0) and 1,299 bytes (0x3031ba0
0x3d13b50 0x3f44450). Those eleven addresses are registered by
[RE-010-i3919-exchange-locus-drop](../RE-010-i3919-exchange-locus-drop/) and
[RE-001-node115-locus-drops](../RE-001-node115-locus-drops/), so no window is claimed for them here.

Observations
------------

Drop order of the locus state, with offsets checked by compile-time assertions in the probe: a Vec of 0x510-byte
elements at +0x7c0 (element drop 0x230f810), +0x80 (0x2ac0ff0), the fee tracker at +0x7d8 (0x2ab4c70), an IndexMap
with 0x60-byte buckets at +0x968, a ring-or-tree map with 0x30-byte rows at +0x9f8, +0x670 (0x2ab1850), a B-tree set
of 20-byte keys at +0xb78, an IndexMap with 0xe8-byte buckets at +0x9b0, ring-or-tree maps with 0xd0-byte rows at
+0xa18 and 0x20-byte rows at +0xa38. In the block-building instance the locus is 0x1710 bytes: 0xb70 more bytes at
+0x7c0, dropped last by 0x5a4ac60 or 0x56305d0. This is field +0x0 of the 30-field struct that
[RE-002-node115-perpdex-owner-drop](../RE-002-node115-perpdex-owner-drop/) rebuilt; its probe types are reused for
the other 29 fields. That packet named 0x2ac4810 as the next stand-in to resolve.

The fee tracker repeats the field offsets of [RE-004-fees-tracker-drop](../RE-004-fees-tracker-drop/) (0x3f3c160)
in another inlining context: the schedule drop and the string-key ring are inline, and the ring of the builder rows
is inline up to the slice drop 0x24ac010.

Inference and unknowns
----------------------

Names (locus, clearinghouse, fee tracker, pool) come from the registered callees and from the earlier packets, not
from these bodies. Only layout, niche order, drop order and callees are established. Plain bytes, signedness and the
original type identities are not. The probe reproduces the inlining contexts by type choices and extra map consumers;
it does not recover the node's crate graph or codegen-unit split.

Relocation outcomes are in [records.json](records.json): 720 fields, of which 421 equal (callee bytes or data),
187 stand-ins and 112 calls to a registered window. A stand-in is a function named after one node callee; for the
other codegen-unit copies the destination is another copy of that field drop and the record says which one.
Destinations without a window yet: 0x4dfba20, 0x5a55f50. For "registered" fields the probe's own element drop differs, so the callee is identified by
the registry, not by this build. The two hashbrown panic locations (raw/mod.rs 2489:9 and 169:43) agree in line,
column and file name; build.sh remaps the crate directory to the vendor path that the node's own strings contain, so
the directory part of that name is an input, not a finding.

Controls
--------

`packet.py --check` rejects 1,342 one-bit changes outside the relocation fields and nine one-byte shifts. Negative
results kept from the search: with the global allocator in the probe's root unit the two exchange bodies are 35 bytes
short, because `<Box<dyn _> as Drop>::drop` stays a call in one landing pad; with a by-value consumer of the 0xd0-byte
rows the locus drop is 1,475 bytes; with referrer rows of a String and a map, and no other consumer of the
`u64 -> u64` tree, the fee tracker is 1,392 bytes.

Reproduce
---------

    bash research/work-items/RE-002-node115-locus-state-drop/build.sh OUT
    python3 -B research/work-items/RE-002-node115-locus-state-drop/tools/packet.py research/work-items/RE-002-node115-locus-state-drop --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-002-node115-locus-state-drop/tools/packet.py research/work-items/RE-002-node115-locus-state-drop --check

The build needs the locked crates in the cargo cache and downloads nothing. tools/ is copied unchanged from
RE-002-node115-perpdex-owner-drop. Raw output: [offline.log](offline.log).
