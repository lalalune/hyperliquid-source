RE-005 · Data referenced by the serialization codecs (inventory, no data window registered)
==========================================================================================

- Component: `serialization` (#3907, audit #3929). Identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.

Question: which data objects do the 192 serialization codecs use, and which are already compared?

[refs.py](refs.py) disassembles the 192 serialization-owned windows of the
[codec-closure inventory](../RE-005-node115-serialization-codec-closure/inventory.tsv) with capstone and
collects every RIP-relative memory operand. It does not use the relocation records of the code packets, so
it is an independent count. [references.tsv](references.tsv) lists each destination with its users, the
instructions, the `.rela.dyn` RELATIVE addends stored in it and its leading bytes.

Observations ([offline.log](offline.log))
------------------------------------------

| Section | Destinations | Covered by a registered data window |
| --- | ---: | ---: |
| `.rodata` | 113 (58 start with printable text, 55 do not) | 113 |
| `.data.rel.ro` | 27 (13 vtable-shaped, 13 with a `.rodata` pointer in slot 0, 1 other) | 27 |
| `.got` | 44 (42 used by `call`, 2 only by `mov`) | 0 (code pointers and imports, see below) |
| `.text` | 21 (function addresses taken with `lea`) | code windows, not data |

The original [offline log](offline.log) predates the data registrations.
The [fork CGU comparison](../RE-005-node115-serialization-fork-cgu-data/)
covered 30 read-only and 14 .data.rel.ro destinations. The
[dispatch comparison](../RE-005-i3907-serialization-dispatch-tables/)
added 24 tables and 26 other read-only objects. The
[diagnostic comparison](../RE-005-i3907-serialization-diagnostic-objects/)
covers the remaining 33 read-only destinations, 12 panic Locations
and the 48-byte PadAdapter vtable. All three updates used
`refs.py --write` to refresh only the `covered_by` column. The check compares every column except
`covered_by`, so a later data window elsewhere no longer fails it; the last
block of the offline log is the check on 2026-12-22 (113 of 113 .rodata and
27 of 27 .data.rel.ro destinations covered).

The 44 `.got` slots are not data objects: the
[call-target closure](../RE-005-node115-serialization-call-target-closure/README.md) resolves 42 through
`R_X86_64_RELATIVE` to function starts that all have windows, and 2 are the glibc imports `memcpy` and `memcmp`.

Inferences at the initial inventory
------------------------------------------

- The vtable-shaped `.data.rel.ro` objects have no drop pointer, size and align 8 (one 16/8, one 1/1) and a
  function in slot 3: `&dyn Debug` vtables of the fork error formatting (users 0x16087a0, 0x1609100).
- The objects with a `.rodata` pointer, a length (0x24 to 0x5f) and two 32-bit numbers are
  `core::panic::Location` records (file, line, column).
- The text destinations include fork error variant and field names (`UnexpectedVariant`, `LimitExceeded`,
  `InvalidCharEncoding`) and type_name strings such as `core::option::Option<node::gossip_rpc::GossipSta...`.

Limits of the inventory
----------------------

- A reference supplies an address. The linked comparison packets establish the measured extents.
- No data window is registered by this packet. Each object needs a compiled source (a rustc object holding
  the same literal, vtable or Location) before it can be compared; the 21 `.text` and 44 `.got`
  destinations depend on the linker, not on serialization source.

Reproduce: `python3 -B research/work-items/RE-005-node115-serialization-data-references/refs.py` (fails if
references.tsv differs).
