# RE-008 #3928 Validator tree and snapshot destructor branches

Staking. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e825a142f37750885535f0350133b554d9b40171. MIT offline comparison.

## Evidence

Change types: non-ui

Proof of change: delegation-snapshot left two unequal Rust sections.
Follow the paired writer through insert to the history slice and tree,
then their validator tree and snapshot drop calls. The sibling replay
checks target E8 calls at ELF VAs 0x4536954 and 0x3932f90 and full FDEs.
The current two-CGU build emits 1049 vs 1065 bytes at 0x3934c80 and
1261 vs 1277 at 0x38f6d60. Both differences persist.

The new walk accounts for every non-padding instruction from entry,
including both successors at conditional jumps. For the tree, depth zero
branches from +339 to +484 in the target and +397 in Rust. The target
duplicates the length check at +491 after clearing EBX before moving RAX
to RDI. The Rust path jumps to the common clearing sequence at +478.
The two independent 32-bit zeroings give the same registers and defined
flags, and the following compare overwrites flags. The multiple-of-eight
path moves from +402 to +747. The unsigned tests at Rust +393 and +409
reverse polarity and exchange successors. Both paths still descend by
eight child loads at displacement 320 and read length at 318. Add 80
to each offset for the snapshot. See offline.log for both branch maps.

Test results: two identical logs. 228 and 275 paired steps respectively,
including grouped zeroing sequences. The walk follows direct jumps,
skips NOPs and compares other instruction bytes exactly after checking
all 6 and 13 signed S-4-P fields at corresponding target PCs. No byte
mask or aligned-window score. The trailing trap and snapshot cleanup
outside the entry walks compare separately by suffix after placement.
Flipping conditions, a child displacement, zeroing register, length
displacement or any entry-walk reference fails. No allocator behavior,
exception routing, formal equivalence or whole-ELF claim. Next compare
the emitted LSDA ranges and landing pads across these layouts.

Runtime logs: offline.log contains raw sections, operands, addresses,
controls and the epoch-cleanup-placement replay digest. That comparison
checks delegation-snapshot's independent Rust builds and synthetic tests.
No captured execution. No registry or acceptance change.

## Reproduce

From repository root, Python 3.12.3, capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0. Sibling delegation-snapshot/offline.log records compiler
flags and generated source hashes. Use the locked sibling dependencies.

~~~bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$p/signer-error-dispatch/prepare.sh"
d=$p/validator-drop-flow
python3 -B "$d/check.py" >work/i3928/flow25
cmp "$d/offline.log" work/i3928/flow25
sha256sum -c "$d/MANIFEST.sha256"
~~~
