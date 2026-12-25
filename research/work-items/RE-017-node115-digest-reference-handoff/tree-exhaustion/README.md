# RE-009 #3923 ABCI ordinary history exhaustion

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 6f4c5183de0d0cd6555363cb39df9d6193a3db2c. Static ELF VAs.

## Reproduce

From the repository root with work/ present, Python 3.12.3, Capstone
5.0.7, GNU binutils 2.42 and rustc 1.95.0. Compile only, no Cargo.

    set -eo pipefail
    p=research/work-items/RE-017-node115-digest-reference-handoff/tree-exhaustion
    python3 -B "$p/check.py" | diff -u "$p/results.log" -

## Evidence

Change types: non-ui
Runtime logs: results.log includes tree-release, its FDE, object command,
input and function digests, visited instructions and controls.
Proof of change: tree-release stopped at the missing-parent arms.
This follows the non-null iterator result from 0x525061e through
the two values to 0x525064e before the next advance. The index
from rsp+32 selects a 64-byte pair. The high-bit-only tag selects
a tree. A null root skips that field. For a non-null root and zero
count, the loops descend by the height via +0x488 or +0x400,
then read parents via +0x160 or +0 until null. At 0x5250ba6 and
0x5250c76 subtracting one from zero sets borrow on the first
iteration. This selects the smaller size exactly once. With no
parent the direct arms select the same smaller size. Later nodes
including the final root use 96 additional bytes. Calls via r13
use the slot at 0x64df4a0 with relative addend 0x635de30. After
the first tree the code restores the tag and second leaf size.
The flat cases skip zero capacity or release capacity times 104
and 96 respectively. Layout names are inferred.

## Implementation and comparison

Test results: two clean tree-release builds and a third object
with the same helper bytes. The independent Rust layout comes from
history-iterators and tree-advance. Nine GOTPCREL release fields
are checked in the 1737-byte helper. Its final release may be a
tail jump. No masks or whole-body byte credit against the 1920-byte
owner. A restricted static evaluator compares ordered non-stack reads
and (pointer,size,flags) calls, checking the latter against the
fixture too. It models only visited instructions, ignoring padding
and volatile return values. Each slot independently takes a null
tree, flat capacity 0/1/11 or a zero-count chain of height
0/1/2/7/8/9/15/16/17/33. All 11 indices and 196 pairs agree
(2156 cases, 36960 calls per side). Eleven one-bit changes to
slot, stride, tree loads, conditional moves, sizes and dispatch
were rejected by trace checks or reads outside the fixture.

## Results and limitations

Synthetic chains isolate traversal and need not be valid populated
B-trees. No captured execution, allocator internals, unwind execution,
registration or gate. Next check the nonempty transition from the
last occupied slot into the same release loops.
