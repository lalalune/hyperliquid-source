# RE-005 #3912 Borrowed delayed broadcaster field

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4a170a680675102d30a382ff4db605be01e51cf2.
Independent MIT Rust ABI projection in bridge.rs, using the existing
src/action-wire delayed writer implementations and locked release build.

## Reproduce

From root run
`bash research/work-items/RE-005-node115-delayed-action-wire/broadcaster-call-placement/test.sh`
with Python assertions enabled. tests.log records tools, source and lock
hashes, raw relocations and results. Only locally compiled check.rs runs.
The placement shared object is inspected offline and never loaded.

## Evidence

Change types: non-ui

Runtime logs: target.log includes raw target bytes and exact ELF VA FDEs.
The borrowed writer calls 0x282f570 from 0x2755c23. With serializer
byte +11 set, 0x282f593 passes the borrowed serializer and 11 bytes
at 0x5f6ec5 to 0x25e8750. RAX=2 continues. Other modeled values 0,1
produce the high bit followed by RAX,RDX in the result slot. At
0x282f5ac a tail jump forwards the result, record+293 and serializer
to 0x22ec540. Its variant branches call the single-entry map writer at
0x22ec563 or 0x22ec5b3. probe.py follows those edges in the existing
static model and injects register or map-result errors one at a time.

Proof of change: promoted.log preserves the earlier 115-byte failure
with private helpers and a shared key entry. LLVM split the serializer
argument. Keeping both functions addressable preserves the borrowed
boundary. The explicit output slot is an ABI model. Original Rust types,
error variant names and reserved flag semantics remain unknown.

Test results: two rustc PIE builds and GNU ld placements reproduce all
92 bytes at [0x282f570,0x282f5cc). Object bytes differ before linking.
result.json gives compiler and placed hex, source digest and relocation
offsets. No normalization or target byte inputs to compilation or linking.
Moving each linker destination by 16 changes only its displacement and
breaks equality. Single-bit changes at all 92 positions are rejected.
Each Rust build checks 8/8 successful suffixes against both the static
field and prior parent traces, 8/8 key failures and 8/8 variant failures
including prefixes and returned words. Only the active success tag matters.

## Limits and handoff

Propose one first-party placed window, 0x282f570 size 92. The literal also
matches. The key and variant adapters are placed at their observed entries
but differ in extent and bytes. Their action-wire append imports remain
dynamic in the placement object and are resolved in the separate Rust
test executable. Neither helper nor the parent is a registration here.
No whole-ELF, runtime equivalence or gate claim. Next compare the 234-byte
variant body at 0x22ec540 with both payload calls.
