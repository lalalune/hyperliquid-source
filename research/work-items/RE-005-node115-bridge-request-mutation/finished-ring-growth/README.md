# RE-005 #3917 finished withdrawal growth

Bridge, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 91813c337d3192c046892472d8d0cb34ee96a70e.

## Reproduce

From repository root, with rustc 1.95.0 and the locked bridge dependencies

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/finished-ring-growth
bash "$d/run.sh" >/tmp/growth.log && cmp /tmp/growth.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: src/bridge/src/state.rs now resumes insertion after growth. The zero-capacity case in tests/withdrawal_followups.rs formerly stopped after both removals. It now writes row three and returns the present payload.
- Test results: 51 tests in each locked offline profile. tests/finished_flat.rs compares all 87,360 full nonempty capacity, head and rank combinations below conversion with a 48-byte VecDeque and a separate physical head prediction. Empty growth, full hit, conversion stop and poisoned previous-value tails checked separately.
- Runtime logs: offline.log includes versions, hashes, xrefs, FDEs, complete insert and growth disassembly, seven rejected mutations and the prior caller replay with current Rust traces. Only reconstructed Rust runs. Initial make verify passed, catalogue-check reported stale shared README.md.

## Observations and interpretation

ELF text file offsets are VA less 4096. The prior finished-withdrawal-flat
checks tie 0x3ce0d6c to 0x4549930. Equal length and capacity at 0x4549951
take the GOT edge to 0x455eba0 and then 0x43bc3d0. For length below 64,
the latter requests max(4, 2 * capacity), alignment eight, stride 48.
On success the descriptor is updated before the segment checks.
At full capacity the low segment length equals head. The additional
space always fits it. With nonzero head the unsigned setbe at 0x455ebd3
therefore selects memmove to the new end when the high segment is
shorter or equal, updating head. Otherwise memcpy moves the low rows
above the old end. The caller reloads geometry before shifting.

The first fixture incorrectly rotated a normalized clone, changing its
logical order. Rebuilding physical slots and rotating left fixes this,
with the starting split checked separately. An initial mutation changed
an opcode escape into an undecodable instruction. The recorded control
instead changes setbe to seta. Prior logs are preserved at their bases.
No padding, allocator errors, panic, tree conversion, byte comparison,
masks or gate claimed. Next verify compiled insert including panic data.
