RE-010-i3919-member-find-map
============================

Status: node 115 FDE 0x543f480 (384 B) is relocation-qualified against a rebuilt body: 376 / 376 bytes equal
outside 2 relocation operands, two builds agree. The body is the Rust 1.95.0 generic Iterator::find_map over a
two-variant small-map iterator (B-tree or VecDeque of rows), returning the first value whose 20-byte user is in
a BTreeSet<[u8; 20]>. One new window, component consensus, dependency rust-core (upstream generic, not
first-party credit). Partial: the key and value types are stand-ins with the observed sizes and offset only.

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py; raw output in offline.log)
--------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x543f480 | 384 | 376 / 376 | 2 | 0x5ab7c75 in FDE 0x5ab7c60 (unregistered) | node115-i3919-member-find-map-543f480 (new) |

- Iterator: tag 2 at +0 selects the VecDeque variant (two slices at +8/+0x10 and +0x18/+0x20, swapped when the
  first runs out); other tags call the out-of-line B-tree step 0x5135280 (registered dep-rust-alloc-01). Rows are
  0x70 bytes; the value starts at row +0x18 and its user at value +0x3c.
- The closure holds &BTreeSet<[u8; 20]> and searches it with memcmp of 20 bytes (keys at node +8, length u16 at
  +0xe6, edges at +0xe8). A hit returns the value pointer; a miss takes the next row.
- Operands: 0x5135280 (direct) and the memcmp GOT slot (dynamic symbol). The table in operands.json was read
  from the linked #115 bytes; verify.py checks each rebuilt relocation against it by offset, kind and symbol.
- Byte controls: each of the 384 linked bytes flipped is rejected (376 as instruction mismatch, 8 as linked
  operand); renaming either source symbol is rejected.

Inferences
----------

- Owner: the caller 0x5ab7c60 (a filter step reading the result's user and a word at its own +0x50) is called
  twice from the Vec from_iter 0x5b95f50, whose only caller is 0x5b2aa70 (1,760 B, reached through GOT slot
  0x64e5bf0 from node-runtime connection code and consensus code, and built from BTreeSet<[u8; 20]> and
  consensus map helpers). These three are on the consensus, serialization and rust-alloc part lists. The window
  goes to consensus like its sibling 0x543ec80 (RE-008-i3926-unjailed-stake-find-map, the same SmallMapIter
  shape with the opposite set test). This owner is an inference from the call chain.

Build
-----

probe/ is a cdylib (edition 2024) with the SmallMapIter and force_find_map of RE-008-i3926-unjailed-stake-find-map:
Rust 1.95.0, opt-level 3, ThinLTO, 16 codegen units, overflow checks off (the sibling packet's settings). With
the user at value +0x24 instead of +0x3c the body differs in that one displacement (exploration, not archived).

Unknowns
--------

- The real key and value types and what 0x5b2aa70 builds.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-member-find-map/verify.py
