# RE-009 · #11359 · Delayed vectors and map columns

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Indices 3 and 4 emit a dword from the tail of each 16- or 20-byte
element before the leading eight or sixteen bytes. Index 13 walks two
untagged sets with keys of 20 and four bytes. Each sequence or set
contributes one count per occurrence even when it is empty.

The map at index 9 has 32-byte keys and 72-byte signature values.
Iterator 0x37c5530 uses the same split columns as the tracker map
at 0x51373b0. Index 10 instead uses 0x37c3960 with 20-byte keys and
24-byte set headers. In 0x47188a0 the first word 2^63 + 2 selects a
dword at 8. Otherwise 0x45132f0 reads an optional map. A value of
2^63 + 1 selects absence. Exactly 2^63 identifies the tree layout.

Run `python3 -B research/work-items/RE-009-node115-delayed-map-columns/replay.py`.
The offline interpreter compares 37 groups, including equal encoded
trees and digests for equivalent wrapping rings and tree leaves in
both maps. The separate iterator sweep checks 480 rings and eight
trees. The Rust tests also remove each of 32 synthetic backing buffers
in turn. Each truncated allocation must leave the slot unavailable.

See `offline.log` for the failing baseline and passing Linux runs.
The cases cover five more actions for a cumulative 77/92. Native
checkpoint and whole-node acceptance remain open.
