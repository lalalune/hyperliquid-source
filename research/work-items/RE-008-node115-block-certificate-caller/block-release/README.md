# RE-008 #3926 retained block release through parent and proof

Consensus Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9c9bd1ca9ff520c1594cb9b57f6177d309f9d828. Independent MIT projection.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/block-release/check.sh`.
[Offline log](offline.log) includes tools, source hashes, full VA disassembly,
static ELF checks, debug and release caller builds, and prior adapter replay.
No target execution. The harness replaces only the allocator declaration in
the existing writer-depth cleanup experiment with a recording System allocator
and adds a main function. It runs the Rust destructor on constructed values.
No uninitialized object bytes read. No new compiler identity claim or masks.

## Observations and implementation

Previously BlockContents stopped at the last strong decrement. At 0x5b2b57e
slot 0x64e4f98 selects 0x5a8d7c0. It releases 32-byte elements then visits
+40 and +392 before weak release. At 0x5a59df0 signed negation overflow
skips the entire proof. Zero capacity skips only the vector. The second
parent starts at +416 and the final QC at +768. Both parents call through
0x5a4fc50, where 2^63+1 selects simple at +8 or skips the optional QC at
+144. Otherwise 0x5a4c3b0 visits primary then timeout at +104. Capacities
scale by 96 and 104 respectively. Tree branches reach 0x51dda90 and
0x524e570. All four full FDE hashes and lengths are in the log. The
catalogue already credits this generic dependency glue.

src/node115-certificate-caller/src/retained.rs projects these ordered events
from initialized snapshots. tests/block_release.rs connects header rejection,
shared ownership, transfer and validation unwind to attachment and weak
release order. Each profile matched 1,596 independent Rust drops for all
simple/composite and proof combinations with each buffer empty or reserved.
Each first capacity bit mutation diverged. Allocator internals, tree page
release beyond the recorded handoff, invalid native layouts, concurrency
and panics during destruction remain outside this result. No gate or
registration requested. Next resolve tree drain order and allocation sizes.
