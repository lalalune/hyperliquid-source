# RE-009 · #11359 · Delayed action 68

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Word 202 enters 0x37bac60 at offset eight. Its byte dispatch fills
38 possible payload positions and index 38 for the logical tags. The
last arm enters 0x37bd740, where a leading high-bit word plus seven
selects a map. The other path visits an address at +88 followed by
0x37bdfe0 at +0. Its low words belong to a vector in arm five. That
visitor is 0x37168c0, the same one used by delayed action 14.

The two 56-byte lists 0x472eb60 and 0x4732150 differ in the final
visitor at +52. The former reads a raw byte and the latter a three-way
ordinal. In the 22-byte vector the first projected field starts at
offset one. The first eight input bytes select a nested ordinal under
tag 15, then bytes 8 through 22 select tags 0 through 14.

Five map visitors have separate descriptors. At 0x37cd530 and
0x37cad30, the values precede the keys in native tree nodes. Their
value strides are 16 and 32, while ring rows use strides 40 and 56.
The reader keeps key uniqueness local to each map and retains the
row order across calls. The replay checks 1,200 ring layouts and
20 trees. Nine ring and tree pairs have equal complete results.

Run `python3 -B research/work-items/RE-009-node115-delayed-action-68/replay.py`.
The interpreter reads #115 as data and records each selected child,
offset, descriptor and method. The 129 cases include every arm of
the three tables and all 23 member spellings. The compact Rust tests
compare encoded bytes and roots and invalidate the slot on each of
306 shortened buffers and six malformed choices. See `offline.log`.

This is the last of 92 logical action indices at slot 41 with a
positive fixture. Index 20 still requires the low-word encoding.
The tests retain rejection of its explicit spelling, raw word 0x61,
the first out-of-range index and the maximum word. This inventory
does not exhaust inputs, validate a native checkpoint or prove a
byte-identical node.
