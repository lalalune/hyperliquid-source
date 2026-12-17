# RE-010 #3914 — Tag 95 ordering inside alternate tracker lookup

Component l1-shared, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3d1b09d512de82ed81f160006aa35a02b18ad263.

## Evidence

Change types: non-ui

Proof of change: tag95-search previously stopped at the alternate call.
The five call sites in [0x57fa7e0,0x57fa991) use 0x57d5580.
It ranks RSI (stored key) against RDI (query). On matching 95,
slot 75 at 0x935244 + 300 selects 0x57d5eea. Both pointers advance
eight bytes and swap before the tail jump. Thus the inner comparator
is stored payload first, opposite to the tree search. Zero RAX from
lookup takes 0x53787d5 to 0x537890a, also the tree hit exit.

Runtime logs: offline.log records FDEs, VA bytes, slot and relocation
checks, compiler, duplicate builds and focused tests. Text file offsets
are VA minus 4096. Table file offsets equal VA. From repository root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-queue-order/check.sh`.
Only local reconstruction and offline fixtures execute.

## Implementation and comparison

The existing tag95-order/probe.rs compiles tag95_order.rs unchanged.
New component candidate [0x5820060,0x58200e4) is a distinct FDE
and distinct dispatch table from the tree comparator. See candidate.json
for compiler section bytes, input hashes and offsets. Of 132 bytes,
121 match raw. Applying three compiler relocations gives 132/132
with no masks. All six signed offsets (24 bytes at 0x935b84) match.
The library variant still produces 133 bytes with indirect dispatch.
Single-bit controls at entry, every relocation and every table cell
are detected. The memcmp slot is imported and 0x4e02ca0 is a separate
collection implementation. Neither body counts toward this extent.

Test results: 31 debug and 31 release tests passed, Clippy and fmt passed.
No full gate. Other tags, collection closure and deployment ABI remain
open. Next compare the entire alternate queue lookup and validate
logical indices at the wrap boundary.
