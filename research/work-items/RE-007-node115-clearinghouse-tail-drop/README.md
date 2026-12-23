RE-007 · node #115 drop of the clearinghouse value at +0x148 (3 functions)
==========================================================================

- Component ID: risk state, rust-core drop glue (issues 3916 and 3929); owner risk.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14) standard library and tikv-jemallocator 0.6.0, locked in
  [probe/Cargo.lock](probe/Cargo.lock); own probe code in [probe/](probe/).
- Claim status: observation for the byte comparisons, offsets, drop order and callees; inference for the stand-in
  types. Partial, no gate change.

Registered: 0x230d930 and 0x5954a10 (1,208 bytes each) and 0x26b26d0 (1,230 bytes), 3,646 bytes.

Observations
------------

0x230f810, the drop of a slice of 0x510-byte clearinghouse elements registered by
[RE-010-i3919-exchange-house-drop](../RE-010-i3919-exchange-house-drop/), calls 0x230d930 for the value at +0x148.
That packet left 0x230d930 open. The other two are called the same way from 0x5955ab0 and 0x26b3800, which have no
window. The probe lists the fields in drop order; assertions check the total size 0x190 and offsets +0xb0 and +0xf0:

| Offset | Value | Drop |
|---|---|---|
| +0x0 | Vec, 0x60-byte elements | freed |
| +0x18 | ring (0x48-byte rows) or tree | 0x24fb480 or 0x247ce70 |
| +0x38 | ring (0x20-byte rows) or tree | inline, dying_next 0x2441210 |
| +0x58 | ring (0x38-byte rows) or tree, then 0x18 plain bytes | inline, dying_next 0x24500a0 |
| +0x90 | ring (0x30-byte rows) or tree | tree 0x2471a30 |
| +0xb0 | ring (0x38-byte rows) or tree, then 0x20 plain bytes | tree 0x2470760 |
| +0xf0 | ring (0x38-byte rows) or tree | tree 0x2470760 |
| +0x110 | ring (0x10-byte rows) or tree | tree 0x246fde0 |
| +0x130, +0x150 | ring (0x10-byte rows) or tree | inline, dying_next 0x24465c0 |
| +0x170 | ring (0x30-byte rows) or tree | tree 0x2471a30 |

The function has two separate abort blocks for a panic during cleanup (+0x4ac and +0x4b2). In its exception table the
cleanup calls for +0x38, +0x58 and +0x90 go to the first and those from +0xb0 on go to the second. With all fields in
one struct rustc emits one such block and the probe is 6 bytes short (1,202). With the fields up to +0x90 in a nested
struct it emits both and matches. So the value starts with a nested 0xb0-byte struct. Whether that struct begins at
+0x0 or at +0x18 is not decided: both forms compile to the same 1,208 bytes.

The two bodies differ in how the capacity is tested. The probe gives 1,208 bytes with 2 or 4 codegen units and 1,230
bytes with 6, 8, 11 or 16, from the same source.

Inference and unknowns
----------------------

No field name is recovered here. Keys and values are fixed only by row size and by the callee that runs. The unit
count is a build condition of the probe, not a finding about the node's crate graph. The probe's second user of the
0x48-byte ring drop and its iterating map consumers only keep those callees out of line.

Relocations are in [records.json](records.json): 35 fields per function, of which 24 equal, 6 stand-ins and 5 calls to
a registered window where the probe's own callee has a different element type and body. For 0x230d930 and 0x26b26d0
each stand-in destination is exactly the address in its name; for 0x5954a10 it is another registered copy, named in
the record.

Controls: `packet.py --check` rejects 192 one-bit changes outside the relocation fields and three one-byte shifts.
Not matched with the same types: 0x2308660 (1,148 bytes; the probe gives 755, 833, 1,029 or 1,156 depending on the
unit count and on the other drops in the unit). No window is claimed for it.

Reproduce
---------

    bash research/work-items/RE-007-node115-clearinghouse-tail-drop/build.sh OUT
    python3 -B research/work-items/RE-007-node115-clearinghouse-tail-drop/tools/packet.py research/work-items/RE-007-node115-clearinghouse-tail-drop --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-007-node115-clearinghouse-tail-drop/tools/packet.py research/work-items/RE-007-node115-clearinghouse-tail-drop --check

The build needs the locked crates in the cargo cache and downloads nothing. tools/ is copied unchanged from
RE-002-node115-perpdex-owner-drop. Raw output: [offline.log](offline.log).
