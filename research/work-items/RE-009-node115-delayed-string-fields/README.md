# RE-009 · #11359 · Owned buffers in slot 41

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Another 25 action indices visit length-prefixed buffers. A string here
is a byte sequence. Inputs include embedded zero and 0xff. The seven-
and nine-list visitors at 0x459c300 and 0x44f3a50 each visit six
buffers. Six one-field wrappers (6, 8, 15, 19, 22, 26) produce a
single leaf under a branch. Action 8 has 32 resident bytes, of which
the buffer header occupies the first 24.

The existing VTG field visitors also describe these fields. Their
checked list reduction keeps distinct children in visitor order. It
discards the branch on a missing or ill-shaped input. One exceptional
visitor is 0x4436c80. A capacity of 2^63 selects tag 1 without payload.
A present buffer, including an empty one, writes tag 0. This reverses
the option convention used by indices 1, 31 and 74.

Run `python3 -B research/work-items/RE-009-node115-delayed-string-fields/replay.py`.
The script reuses the two earlier #115 action probes, captures field
lists and compares 100 individual, 25 repeated and 12 interleaved
inputs. The direct wrappers are recorded separately from list calls.
Each Rust comparison checks the encoded tree and digest. Negative
controls cover absent, short and shared backing storage and invalid
ordinals in 49 and 74. See `offline.log` for the before and after runs.

These cases bring the tested action count to 54/92. They do not prove
other resident layouts, validity of arbitrary transactions or the
native state root.
