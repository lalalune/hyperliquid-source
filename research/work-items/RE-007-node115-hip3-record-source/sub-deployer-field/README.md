# RE-010 #3920 HIP-3 sub_deployers field

Component dex-registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7ad2d9eb2d89454f3f0bf297882941b4e25e7e59. Static analysis only.

## Evidence

Change types: non-ui

Proof of change: The previous row iterator excluded nonempty outer trees.
The new write_sub_deployers in src/node115-hip3-disabled-record now joins
the association header, pair headers, key dispatch and address sequences.
ELF VAs 0x2bc1765 and 0x2bc1772 select schema +80. At 0x2cea80b
serializer +11 controls the sub_deployers label. The wrapper at 0x2d578d0
uses negation overflow to select the tree, leaves a null root empty and
otherwise takes the count at +24. It passes iterator state to 0x2255a40.

The ordinary known-length path calls 0x23896a0 at 0x2255c38 for trees.
The cursor uses parent index +0x110, count +0x112 and edges at +0x120.
Its return at 0x2389861 computes RAX = node + 0x114 + i and RDX =
node + 8 + 24*i. This places eleven separate tags after eleven values
and two u16 fields. The caller preserves both addresses in R15/R13 and
passes them to 0x2bc8a50 and 0x2296e80 after writing a pair header.
Rust gathers those spans into the same logical row as a ring entry.
No process pointers are followed. The writer trusts valid tree order,
checks structural bounds and requires discarding output on failure.

## Reproduce

Test results: From root run
`bash research/work-items/RE-007-node115-hip3-record-source/sub-deployer-field/replay.sh`.
Repeat sibling sub-deployer-keys, sub-deployer-values and schema-rings
replay.sh with bash and parent verify.py with python3 -B.
Rust 1.95.0, Python 3.12.3, Capstone 5.0.7, GNU Binutils 2.42. Two identical locked release
builds, 14 tests, formatting and Clippy passed. The oracle uses the
sibling key table replay and generates expected addresses in logical
order before splitting storage. Counts 0 through 23, all 23 ring heads,
one tree per count and two modes give 1,152 matches. Eighteen malformed
inputs failed locally. Changing only an empty value's root initially
produced identical bytes because count zero skips iteration. The final
control changes a live root. Invalid native behavior remains unknown.

Runtime logs: [Offline comparison](offline.log) preserves five full
FDEs and source bytes for the batch-8 wrapper and RE-010 loop. Raw
equality was 214/218 and 1217/1284. Placing the one and nineteen
PC-relative fields from the prior census at checked call, GOT and data
destinations yields 218/218 and 1284/1284. No other masks. Each field
fails a one-bit mutation. The concrete standalone Rust iterator probe
produced 502 bytes against 534 at 0x23896a0. Retain that extent failure
separately from the existing catalogue sysroot comparison. No new
registration, full gate or compiled identity for the field API claimed.
Buffered paths, error cleanup, allocator, vtables and whole-ELF identity
remain open. Next check tuple finalization at 0x22997f0.
