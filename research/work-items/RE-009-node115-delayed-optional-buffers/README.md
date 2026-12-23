# RE-009 · #11359 · Nested optional buffers in delayed actions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

At index 24 the two map lists precede two independently optional
buffers. Index 25 instead starts with a vector of 48-byte pairs.
Visitor 0x364d3a0 passes the two elements into one list and writes
the constant two for each pair. The vector count belongs to the
parent branch. A missing pair list has no inner count stream.

Index 36 tests the same leading word twice. 2^63 + 1 suppresses the
outer 56-byte record. In present records 2^63 suppresses the 32-byte
inner field. At index 79 visitor 0x3b6a5b0 maps the three negative
sentinels to tags 0 through 2 and ordinary capacities to 3. Index 89
selects one of two buffer streams using a dword at offset zero.

Run `python3 -B research/work-items/RE-009-node115-delayed-optional-buffers/replay.py`.
The offline interpreter compares 34 single and 14 grouped inputs.
The pairs include absent, present empty and present nonempty buffers.
The Rust checks compare encoded trees and digests. All 26 inputs
with selected allocations become unavailable when their backing
storage is removed. The before and after runs are in `offline.log`.

The five new cases raise tested action coverage to 82/92. The
remaining action projections and full state-root acceptance are open.
