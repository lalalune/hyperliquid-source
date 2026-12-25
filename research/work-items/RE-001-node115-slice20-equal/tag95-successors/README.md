# RE-010 #3914 — Tree successor and record handoff on both sides

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e8b94e1fe98af09250912967eec52ea37a9a4819. MIT.

## Evidence

Change types: non-ui

Proof of change: tag95-initial-cursors ended at the height tests.
Follow both successors of every branch from those tests to the next
dispatch, key comparison or call. The table uses hex offsets from
target FDE / optimized Rust symbol, exclusive stops. Includes separate
remainder-zero blocks outside the linear ranges.

|Side|Start|Stop|Extra block|Target / Rust bytes|Identical / paired instructions|
|---|---|---|---|---|---|
|same left|2b5 / 235|372 / 2f2|3d3 / 353|207 / 207|42 / 48|
|same right|423 / 3f3|4e2 / 4b2|521 / 4ee|206 / 206|33 / 47|
|order left|1f2 / 1e2|2c5 / 2b5|409 / 38d|229 / 229|48 / 51|
|order right|466 / 434|530 / 500|562 / 532|217 / 219|32 / 50|

Runtime logs: from root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-successors/check.sh`.
offline.log gives versions, inputs, duplicate builds, full hashes,
caller bytes and every paired instruction. Target ELF VA minus 4096
gives file offset. Branch operands are relative to each function base.
The calls at 0x4e07b61 and 0x4e02e2d enter [0x4e55ff0,0x4e56693)
and [0x4e5c5a0,0x4e5cc94). Static only.

## Implementation and comparison

The native Entries probe uses the sysroot BTreeMap iterator. At zero
height retain the node and increment index. Otherwise load the child
at node + 328 + 8*index and continue down offset 320, processing
height modulo eight then eight loads per loop. Reset index to zero.
Both paths clear height, set tag 1 and decrement the count once.
The original node supplies key address node + 96 + 20*index and
value address node + 8 + 8*index. Equality loads only the left value
here. Order stores values at rsp+64 and rsp+56 and passes length 20.

Test results: 155 of 196 instructions identical. All 196 pair by
opcode, operand widths, addressing and CFG including backedges. Compare
branch destinations by paired PC, ignore nop operands. Swap RDX/RDI
for equality and R12/R15 for right order. A uniform equality swap
failed at right +470. At +470..+49e target RDX is instead scratch
for seven loads and the eighth source. Rust RDX holds that chain and
then the eighth result (target RDI). The preceding remainder is dead
and +4b2 clears the next index. All 232 individual branch inversions,
jump shifts and immediate or displacement low-bit flips detected.

Assumes matching live inputs at ready and valid stable storage.
No masks or whole-function matches. Extents remain 1699 vs 1619
and 1780 vs 1699. No registration or gate. Next compare the key and
value decision paths through loop reentry. Panic, import bodies and
global layout remain outside scope.
