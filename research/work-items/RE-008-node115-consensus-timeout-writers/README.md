# RE-008 · How are the timed signer rows serialized?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local
[attachment reader comparison](../RE-008-node115-consensus-attachment-reader/README.md).

## Evidence

Change types: non-ui

Test results: [Offline build and test log](validation.txt). The [new cases](cases.rs)
exercise round widths 1, 3, 5 and 9 at both sides of each transition, a
nonzero counter prefix, different signature limbs, a changed recovery byte,
overflow during the marker, payload or recovery, and exact capacity. The
existing queue tests cover empty and wrapped storage and repeated keys.

Proof of change: [Source object excerpts](bodies.bin) and [full records](records.json)
bind five complete Rust functions to five entire FDEs. The [replay](replay_timed.py)
builds the earlier independent writer and queue sources with the changes
described below, including the [round entry points](rounds.rs). It retains
the earlier [negative comparisons](../RE-008-node115-consensus-writer-depth/timeout.json)
unchanged. The first three rows replace those failed candidates for this
comparison. The last two are below the direct reference inventory.

| Writer | #115 entry | Calling instruction | Raw equal | RELAs |
| --- | --- | --- | ---: | ---: |
| Queue to bytes | 0x58263c0 | 0x4de66bf | 511/525 | 4 |
| Queue to size | 0x58267a0 | 0x4de668f | 472/489 | 5 |
| Queue to borrowed size | 0x5827c90 | 0x4de665f | 463/480 | 5 |
| Round and signature to size | 0x542c7d0 | 0x5200810 + 0x249 | 170/176 | 2 |
| Round and signature to borrowed size | 0x542cb90 | 0x5200e60 + 0x250 | 170/176 | 2 |

Runtime logs: [validation.txt](validation.txt). Run
`python3 -B research/work-items/RE-008-node115-consensus-timeout-writers/replay_timed.py`
from the checkout. Only the local Rust harness executes. The target is
read statically. No captured execution, network, keys or chain operations.

## Observations and reconstruction

The queue writers encode the length and walk two spans with a 104-byte
stride. A row starts with 20 address bytes. The round at +24 precedes
the signature at +32. Its two 32-byte fields are copied into the temporary
view and the recovery byte at +96 is passed by reference. The map writers
at 0x5200810 and 0x5200e60 process the address before calling a separate
round encoder. Those callbacks receive the 80-byte value without the key.
The two direct callers at 0x4de6682 and 0x4de6652 are also checked.

Returning the final tuple encoder's result directly preserves its error.
In the signature initializer the recovery reference is formed between
the two array reads. In the borrowed variant the u64 is loaded before
borrowing the writer. This reproduces the observed register order in
two separate Rust 1.95.0 builds with the same asserted member offsets.
Both use PIE, one codegen unit, optimization level 3, overflow checks,
layout seed 10 and the cold inlining threshold from the signing packet.
The borrowed build disables mutable noalias. These are comparison
conditions. Neither declaration order nor the original compiler settings
can be inferred uniquely.

The count at 0x5822b90 checks for a full counter at 0x5822bc2, then
stores the marker increment at 0x5822bcc before checking payload space
at 0x5822bcf. For round 251 with two bytes of room the marker is counted
and the payload overflows. The tests check the state after the panic.

## Binding and scope

The only mask is the four-byte operand of each validated object RELA.
All 1,774 other bytes match. Resolving the 18 operands at the stated
addresses reproduces all 1,846 bytes. The replay rejects an opcode change
per function and a displaced operand at every site. Both size paths check
the full 24-byte overflow location at 0x64b0ef0, its relocated path
`z_forks/bincode-fork/src/enc/write.rs` at line 78 column 9, and slot
0x64df520 resolving to 0x1681da0. It separately rechecks all eight
registered callee windows. The local compact implementations have
644/149/146 bytes versus 640/180/180, and the local borrowed signature
writer has 314 versus 299. These builds establish the call sites without
establishing one linked implementation of all callees.

Of the fixed 300 direct helper entries, 279 now compare across 105,816
of 121,063 bytes. The two nested callbacks add no direct credit. The
parent maps, 19 other direct entries, broader helper and data closure,
and whole-module and ELF identity remain open. No progress gate changes.
