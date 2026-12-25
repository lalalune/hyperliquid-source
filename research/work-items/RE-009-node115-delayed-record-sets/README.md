# RE-009 · #11359 · Delayed records and stored signature fields

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Actions 16, 30, 41, 86 and 87 visit a stored signature through
0x153e250. It sends two 32-byte fields and one byte to 0x14bbf10.
The seven trailing bytes are outside those lists. This is an offline
serialization comparison using synthetic bytes. Signature verification
and transaction validity are outside the comparison.

Indices 30 and 46 also call 0x459c9b0. The native set at offset zero
visits 48-byte keys through 0x3b69e10, followed by its count stream.
The parent pointer is at 0x210 after eleven slots. An initial layout
placing it at zero put a zero word into the first key. The iterator
at 0x450eda0 instead uses offsets 0x218, 0x21a and 0x220 for parent
index, length and child pointers, with the first key at zero.
Each key contributes one word and two addresses. Both actions also
visit the word at offset 24 after the set.

Run `python3 -B research/work-items/RE-009-node115-delayed-record-sets/replay.py`.
This replays 39 groups, including empty sets, one and three keys, full
leaves, and internal nodes with two six-key leaves. The script checks
the raw signature columns and in-order set streams. The Rust tests
check complete encodings and digests and reject missing pages, bad
counts, cycles and broken parent and edge links. See `offline.log`.

The six actions bring positive coverage to 72/92 at slot 41. This is
partial reconstruction of the compact checkpoint reader.
