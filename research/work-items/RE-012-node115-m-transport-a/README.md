# RE-012 #3911 | Rejected channel messages in three #115 senders

Can Rust move the tail before the niche word on all three rejection paths
while preserving publication and rollback? Transport, Linux x86-64, base
45bdeafe4ff102700e1fd6186ba8396f6b380345. Static input artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Scope and prior work

The local transport inventory and RE-012-i3911-metered-send (including
stored/) identify these three unregistered functions. The prior packet
compared complete bodies but left all three rejected argument copies in
the opposite order. The current catalogue also lists five transport extent
mismatches including 0x4772530 (1203 vs 1212). No closure of those five
is claimed. The technical gap remains valid. Issue ownership and tracker
state are unverified offline.

The MIT probe roots and sender skeleton adapt the stored/ probe and its
parent channel.rs. New code in channel.rs takes ownership of the Result
without automatic drop, borrows its rejected payload and moves its complete
representation in two disjoint parts into MaybeUninit before dropping
there. The source is never used again. This compile-only experiment uses
the prior message types, Tokio 1.53.1 and the locked frame sender build.
The size restriction applies only to these three monomorphizations.
The split follows the observed one-byte or eight-byte discriminant carrier.
This is an inferred implementation strategy. The original source spelling,
atomic order and actual release flags remain unknown.

## Observations

| FDE | Native / built | Raw equal at same index | Native / built start of final copy | Matching suffix length |
|---|---:|---:|---:|---:|
| 0x2ceda40..0x2cedc4d | 525 / 528 | 342 | 410 / 413 | 115 |
| 0x2cedc50..0x2ceddf8 | 424 / 424 | 343 | 330 / 330 | 94 |
| 0x2cedf60..0x2cee106 | 422 / 422 | 355 | 330 / 330 | 92 |

The raw column counts equal pairs only through the shorter length.
The suffix comparison begins at the first instruction preparing the
rejected argument. The listener copies the last word then vector chunks
then RCX. Execution copies 168 bytes before storing R12. The mempool
stores at 32, 17, 1 and 0 in that order, including the overlap at 32.
Each suffix now agrees through the final cleanup instruction after
normalizing only four-byte PLT32/GOTPCREL call displacements. This includes
the direct release before counter rollback and the second release on
unwind. The verifier checks opcode, relocation kind, addend -4, prior
stable symbol, native endpoint and zero object field. It checks the
memcpy import and relative abort and cleanup slots. Dynamic wake stays
unmasked. The five caller instructions and source locations are re-read
from the authenticated ELF, with FDE bounds from native unwind records.

The new copies cost a different success layout. The native wake branches
and the niche hit share one return of 5. Rust duplicates the assignment,
preloads AL before the niche test and branches directly to the epilogue
on a hit. This also changes scratch registers for the listener and
execution tests. The listener needs a longer jump. check.py validates both
branch graphs separately, compares the preceding instructions with checked
branch destinations, and compares the closed-path staging copy separately.
These diagnostics do not count as aligned matches. The older candidates
have higher raw agreement. None is superseded or proposed for registration.
The next open question is how to share that success block while retaining
the new move order. No helper body, LSDA, CFI, linked layout, live channel
behavior, concurrent interleaving or full node equivalence is claimed.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc +1.95.0 (59807616e), Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32, GNU objdump 2.42. make doctor passed.
make verify passed imported files then failed on the preexisting
tools/elf_index.py packet digest. Shared checks and gates unchanged.

Proof of change: Run from the repository root. replay.sh and build.sh
contain the exact offline dependency, rustc ThinLTO and comparison commands.

    bash research/work-items/RE-012-node115-m-transport-a/replay.sh

Runtime logs: offline.log retains both whole bodies, old rejection bytes,
call fields and 24 rejected controls. Each function is checked with damage
to wake, staging, success value, predicate branch, payload move, relocation,
last byte and with truncation. No target or rebuilt executable runs.
