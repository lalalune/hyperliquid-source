# RE-012 #3927 · Who owns the restart timer across suspension?

Component node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base and comparison records at b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5.
The [parent](../README.md) ends at construction. This extends
`src/node115-restart-delay/src/lib.rs` with async wait and adds tests/poll.rs.
The timer implementation is supplied by the caller.

## Reproduce

From the project root run
`bash research/work-items/RE-015-node115-restart-delay-timer/restart-poll-ownership/replay.sh`.
Use normal Python assertions. See [offline.log](offline.log) for compiler,
platform, binutils, source and lock hashes, raw comparisons and both locked
offline Cargo profiles. No captured program runs. ELF image VAs equal file
offsets in the first LOAD and exceed them by 4096 in executable code.

## Evidence

The FDEs in check.py bound the caller at 0x2aeaef0 (22372 bytes), poll at
0x2a90a50 (955) and drop at 0x2abccf0 (126). Disassembly covers selected
blocks. At 0x2af0157 the caller initializes D = frame+0x150 and D+0x90.
State 4 at table 0x604294 skips initialization and enters 0x2af016e.
The call at 0x2af017d supplies D and context. Nonzero AL selects 0x2af022d
and saves nested 4, outer 3. Within poll, numeric zero returns AL=0
before construction. Seven 16-byte stores install the constructor output
at D+0x18. The poll through 0x64e0858 receives this address and context.
Nonzero AL writes 3 to D+0x88 and D+0x90. Both state-3 table entries
lead back to polling without reinstallation. Ready releases the reference
and D+0x28 field and writes 1, bypassing the caller's double-3 cleanup.

The LSDA distinguishes construction failure (0x2a90dcc, skips timer drop)
from poll failure (0x2a90dd8, drops D+0x18). Both paths mark state 2
before propagation. Caller unwind invokes 0x2abccf0, which requires both
tags 3 for cleanup. Its two last-reference calls share pad 0x2abcd51
and still drop D+0x28. These observations support a pinned await with
single destruction. Cancellation is inferred from the suspended drop
guards. External scheduling and all enclosing cancellation paths remain open.

## Implementation and comparison

Previously only WaitPlan was executable. Now a non-Unpin synthetic timer
checks stable address, event order, ready and cancellation after 0–32
pending returns. Controls distinguish true zero from rounded zero,
conversion overflow, constructor panic and poll panic. Seven tests pass
in each profile. The async API uses Rust's panicking Duration conversion
for out-of-range finite inputs. Exact panic text is outside scope.

Static results: 5 caller/poll LSDA lookups plus 2 drop lookups, 4 relative
relocations, 17 signed operands with 544 single-bit perturbations rejected.
All 9 existing placed images (3729 bytes) match raw, no masks. This checks
the linked records on the selected edges, without rebuilding those images
or establishing codegen identity for the new generic wait. No registration
or gate requested. Timer internals, vtables, transitive dependencies, full
caller and ELF identity remain open. Next connect the updated counter and
message lifetime to this await.
