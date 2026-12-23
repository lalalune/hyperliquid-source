RE-006 · node #115 book user state writers for MessagePack (4 functions)
=========================================================================

- Component ID: orderbook (issue 3915).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14), serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14 from the vendored crates in
  src/ (probe/Cargo.toml); own probe code in [probe/](probe/). `probe/l` is the map model of
  [RE-001-node115-l1map-serialize-s208](../RE-001-node115-l1map-serialize-s208/), unchanged.
- Claim status: observation for bytes, offsets, key order, tags and callees; inference for the source shape and types.
  Partial, no gate change.

Registered (4,536 bytes)
------------------------

| Address | Bytes | Clone called | Conversion called | Cleanup called | Market |
|---|---|---|---|---|---|
| 0x23f9980 | 1,134 | 0x2454d90 | 0x2399e30 | 0x243a590 | spot |
| 0x23fa1f0 | 1,134 | 0x2454c10 | 0x2399fa0 | 0x243a4f0 | perp |
| 0x38cef40 | 1,134 | 0x3916060 | 0x3877640 | 0x38fe710 | perp |
| 0x38cfd70 | 1,134 | 0x39161e0 | 0x38774d0 | 0x38fe7b0 | spot |

The market follows [RE-006-book-convert-3877250](../RE-006-book-convert-3877250/), which assigns 0x38774d0 to spot and
0x3877640 to perp; the other two rows call bodies registered as copies of those two conversions.

Observations
------------

- The function clones the 0x58-byte state (tree set, ring, map), converts the clone by value into a 0x78-byte wire value
  and writes that. The wire value is dropped on every path, also when writing fails or panics.
- The writer is `rmp_serde::Serializer<Vec<u8>>` by value: buffer at +0x0, flag byte for named fields at +0x1b. A named
  struct starts with 0x84 (map of 4), an unnamed one with 0x94 (array of 4).
- Keys in order: `b` (wire +0x60, tree set of 8-byte items, 0x224b440), `r` (wire +0x0, ring of 8-byte items, 0x2213fe0),
  `U` (wire +0x40), `u` (wire +0x20).
- `U` is optional: first word i64::MIN+1 writes nil (0xc0), i64::MIN is a B-tree, anything else a ring with 0xe0-byte
  entries. `u` is a map with 0xd0-byte entries whose writer (0x2d56200 class) stays out of line.

Inference and unknowns
----------------------

The source shape is a `Serialize` impl equal to serde's `#[serde(into = ...)]`: clone, `From`, then the derived writer
of the wire struct. Key and entry types are stand-ins fixed only by size (8-byte key with 200 and 216 bytes of value).
The probe's clone and conversion are not the node's: they have the same signatures and layouts and hide their results
from the optimizer. The node bodies of both are already registered. Whether `U` is a legacy form is an inference from
the conversion packet, not shown here.

Relocations are in [records.json](records.json): 84 fields, 54 equal, 30 calls to a registered window. The second group
is identified by the window at the destination only; the probe's own callee compiles to a different body there (clone,
conversion, cleanup, the `collect_seq` and `collect_map` forms, and `write_str` for the two high addresses).

Controls
--------

`packet.py --check` rejects one-bit changes outside the relocation fields and one-byte shifts; counts in
[offline.log](offline.log). Code generation matters: with the default unit count (and with 4, 8 or 10 units) the body
matches; with 2, 3, 5, 6, 12 or 14 units its size is 932, 1,111, 611, 1,381, 1,107 or 1,107 bytes. With a clone and a
conversion that are not generic, the two calls go through the global offset table and the body has 1,136 bytes.

Reproduce
---------

    bash research/work-items/RE-006-node115-book-user-writers/build.sh OUT
    python3 -B research/work-items/RE-006-node115-book-user-writers/tools/packet.py research/work-items/RE-006-node115-book-user-writers --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-006-node115-book-user-writers/tools/packet.py research/work-items/RE-006-node115-book-user-writers --check

tools/ is copied unchanged from RE-007-node115-clearinghouse-tail-drop.
