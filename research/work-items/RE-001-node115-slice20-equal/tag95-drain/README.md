# RE-010 #3914 — Tag 95 iterator state and release ordering

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7814433aeb5b3240c46317926ed7bf227e2b7d7e stopped at the call
from 0x53dc156 (see ../tag95-tracker/offline.log). Independent Rust
in src/node115-slice20-equal/tag95_drain.rs now takes one step.

## Evidence

Change types: non-ui

Proof of change: From repo root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-drain/check.sh`.
Runtime logs: [offline.log](offline.log) records toolchain, inputs,
full FDE disassembly, object symbol, JSON result and compiler hex
at section offset 0. Only synthetic Rust fixtures executed.
Static Capstone operand replay uses the sibling tag95-records
digest check. VA minus 4096 gives text file offset.

Observed [0x51dcbd0,0x51dcf7a) decrements remaining before the
low-dword kind check. A zero cursor descends first children at
+320. At slot >= u16(+318), ascend via +0 and u16(+316), releasing
each exhausted node via 0x64df4a0 (320 bytes at level zero, else
416, third argument zero). A missing parent here still releases
the root before 0x51dcf63. Invalid kind takes 0x51dcf72. Both
use 0x64df830. Success returns node, level and slot and advances
to the next leaf slot or the first leaf under child slot+1.
When remaining is zero, take the full kind word, clear it, release
through the root for kind 1, and clear only output[0].

## Implementation and comparison

Test results: 442/442 equal across entire state, three output
words, ordered arguments and error call site. Includes synthetic
inconsistent heights, counts and flags, plus 7 detected operand
mutations. 222/225 decoded PCs visited. The skip at 0x51dced4
requires nonzero height divisible by eight below eight. Both UD2
sites follow error calls, where replay stops. 27 tests each debug
and release, Clippy, fmt and two identical optimized objects.
The image bounds and cyclic link budget are offline safeguards.
No allocator or panic effects beyond calls, no node execution.

The catalogue already identifies node115-w20-sysroot-mono-51dcbd0
as rust-alloc IntoIter::dying_next with 938/938 bytes. No new
dependency credit. Our guarded observer spans 1295 bytes against
938, raw unequal, no masks or placement proposed. No gate.
Next compare the full tag 95 caller at 0x53dc0b0 using rustc.
