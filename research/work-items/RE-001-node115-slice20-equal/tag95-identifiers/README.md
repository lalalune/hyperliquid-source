# RE-010 #3914 — Select and update the identifier pair on a retained hit

Component l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2dbfed8d8527170928243c91db6319adc4305861.

## Evidence

Change types: non-ui

Proof of change: tracker.rs previously returned just an outer record.
update_retained carries the inner tree value offset or logical queue
index into the update. It borrows exactly 64 bytes, dispatches the
identifier and reports whether replacement follows.

Runtime logs: offline.log includes compiler, Python and Capstone versions,
source and duplicate probe hashes, GNU readelf FDEs, static disassembly
with bytes (ELF VA minus 4096 for file offset), trace digest, selected
raw traces and mutation results. Run from repository root

    bash research/work-items/RE-001-node115-slice20-equal/tag95-identifiers/check.sh
    bash research/work-items/RE-001-node115-slice20-equal/tag95-occupied/check.sh

## Implementation and comparison

The extra comparisons from 0x5378939 converge on 0x5378a20. Calls
0x542ddb0, 0x4dcc0a0 and 0x4da6910 prepare the query, locate the
entry and return its value. Occupied queue stores at 0x4dcc194 and
tree stores at 0x4dcc31e write tag 135 and the slot at +24. The tree
index in RBP increments after comparing each 240-byte key. The
accessor shifts it by six for a non-null node. For a queue the
accessor bounds checks, adds head and subtracts capacity once if
needed, then multiplies by 304 and adds 240 to reach the value.

The replay supplies these occupied descriptors at 0x4da691c and
follows decoded operands to the epilogue, then 0x5378a57 to either
0x5378b27 or 0x5379d60. Only the Rust probe runs. Callees are modeled
with a two-bit predicate response stream and observable header marks.
Event 1 records both first bytes at check time, 2 or 3 records the
20 or 32 input bytes. The final 64 bytes and decision follow.
The short path copies 16+4 and addresses the second header. The
long path copies 16+16 and addresses the first. Only low dword 134
permits a check. The update always runs on a hit. Replacement
requires false before and true after.

Test results: 528/528 traces agree across 11 slots, tree and wrapped
queue, three outer words including nonzero high bits, two identifier
widths and four check sequences. Other slots remain intact and a miss
emits no callbacks. Inverting 0x5378a64, 0x5378a90, 0x5378af9 and
0x5378b21 changes 528, 528, 528 and 176 traces. Both optimized builds
agree. 31 debug and release tests, Clippy, formatting and prior
1646 outer reads with 1506 occupied returns passed.

## Limits

Stable storage, pure comparison and an order-preserving clone allow
reuse of the original hit. No claim on duplicate lookup side effects,
vacancy, ownership, allocation, callee internals, compiled placement
or full gates. Next resolve how 0x4dd7410 changes the short header
and how the predicate consumes the modified pair.
