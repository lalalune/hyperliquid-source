RE-007 · node #115 drop of the 0x5f0-byte spot clearinghouse state (5 functions)
================================================================================

- Component ID: risk state, rust-core drop glue (issues 3916 and 3929); owner risk.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14) standard library, indexmap 2.7.1, hashbrown 0.15.2,
  tikv-jemallocator 0.6.0, locked in [probe/Cargo.lock](probe/Cargo.lock); own probe code in [probe/](probe/).
- Claim status: observation for the byte comparisons, offsets, drop order and callees; inference for the stand-in
  types and every field name. Partial, no gate change.

Registered: 5 windows, 14,782 bytes. 0x2ac0ff0, 0x2ca4860 and 0x2e011c0 drop the whole state (3,602 bytes each);
0x4872980 and 0x5631ab0 drop its nested market table alone (1,988 bytes each, placement copies).

Observations
------------

0x2ac0ff0 is the drop of field +0x80 of the locus state (0x2ac4810 passes that address). The probe lists the fields in
the node's drop order and rustc places them at the node's offsets (compile-time assertions check nine of them):

| Offset | Value | Drop |
|---|---|---|
| +0x10 | Vec, 0x20-byte elements | freed |
| +0x28 | Vec, 0x158-byte elements | 0x23093f0 each |
| +0x278 | ring (0x18-byte rows) or tree | tree 0x246e040 |
| +0x40 | Vec, 8-byte elements | freed |
| +0x298 | ring (0x10-byte rows) or tree | inline, dying_next 0x24465c0 |
| +0x338 | tree set | inline, dying_next 0x2444c50 |
| +0x2b8 | ring (0x30-byte rows, string first) or tree | inline both ways |
| +0x2d8 | ring (0x18-byte rows) or tree | tree 0x24726c0 |
| +0x350 | tree set | inline, dying_next 0x2444c50 |
| +0x2f8 | ring (0x10-byte rows) or tree | tree 0x246f370 |
| +0x58 | 0x1d8 bytes | 0x2abf280 |
| +0x318 | ring (0xa8-byte rows) or tree | 0x2501550 or 0x24799d0 |
| +0x230 | IndexMap, 0x38-byte buckets with a string key | inline |
| +0x370 | IndexMap, 0x70-byte buckets | 0x22fa010 each |
| +0x4d0 | ring (0x18-byte rows) or tree | tree 0x2470e10 |
| +0x4f0 | ring (0x60-byte rows) or tree | 0x24fef20 or 0x246f1d0 |
| +0x510, +0x530 | ring (0x10-byte rows) or tree | inline |
| +0x5c8 | tree set of 20-byte keys | inline, dying_next 0x2447f90 |
| +0x550 | ring (0x38-byte rows) or tree | slices 0x24ac010 or tree 0x247a9b0 |
| +0x570 | ring (0x20-byte rows) or tree | inline, dying_next 0x244dbc0 |
| +0x590 | ring (0x30-byte rows) or tree | 0x2500da0 or by-value iterator 0x2481490 |
| +0x3b8 | 0x118 bytes | tail call 0x2a92e30 |

The fields from +0x10 to +0x370 are dropped together and are laid out as one nested value (their offsets restart the
niche order), so the probe makes them one 0x360-byte struct.

0x4872980 drops that nested struct as a value of its own: offsets are 0x10 lower than in the table above, the callees
are the copies placed in the upper half of `.text`, and one field differs in inlining: the tree of the 0xa8-byte rows
(+0x308 here) goes through the by-value iterator drop 0x5255470 instead of a BTreeMap drop. The probe gets this from a
second row type whose map has iterating consumers. This independently confirms that the first 0x360 bytes of the
spot state behind its header are one nested type.

Relation to earlier work: [RE-007-risk-spot-clearinghouse-drop](../RE-007-risk-spot-clearinghouse-drop/) matched
0x18a7e30, the 1,730-byte drop of the same value where the nested 0x360 bytes are dropped by a call to 0x189e820. The
three functions here are the context with that call inlined. Its serde type model supplied the hint that +0x590 and
+0x3b8 are separate members; offsets, order and callees were read again from 0x2ac0ff0.

Inference and unknowns
----------------------

Field and type names are labels. Key and value types are fixed only as far as the drop shows them (row size, whether
a string is freed, which callee runs); three plain words at +0x5b0 and two at +0x5e0 are not explained. The probe
uses extra map consumers to keep iterator functions out of line; that is a build condition, not the node's graph.

Relocations are in [records.json](records.json): for each 3,602-byte function 95 fields, of which 64
equal, 12 stand-ins whose node destination is exactly the address in the name, and 19 calls to a registered window
where the probe's own callee has a different element type and body; for each 1,988-byte function 49 fields, of which
35 equal, 7 stand-ins whose destination is another registered copy of that field drop (the record names it), and 7
registered callees. The two hashbrown panic locations (raw/mod.rs 2489:9, 169:43)
agree in line, column and file name; build.sh maps the crate directory to the vendor path found in the node's strings,
so the directory part is an input.

Controls: `packet.py --check` rejects 794 one-bit changes outside the relocation fields and five one-byte shifts.
The sibling functions 0x4dfba20 and 0x5a55f50 (3,682 bytes) drop the same offsets but inline the tree of +0x318 as a
by-value iterator (0x5255470); this build does not match them and no window is claimed.

Reproduce
---------

    bash research/work-items/RE-007-node115-spot-state-drop/build.sh OUT
    python3 -B research/work-items/RE-007-node115-spot-state-drop/tools/packet.py research/work-items/RE-007-node115-spot-state-drop --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-007-node115-spot-state-drop/tools/packet.py research/work-items/RE-007-node115-spot-state-drop --check

The build needs the locked crates in the cargo cache and downloads nothing. tools/ is copied unchanged from
RE-002-node115-perpdex-owner-drop. Raw output: [offline.log](offline.log).
