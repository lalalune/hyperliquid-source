# RE-008 #3926 · Caller output width and mismatch replay

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 394887d1a950a398a401044dd214a945d600c0d7. MIT.
From repository root run
`bash research/work-items/RE-008-node115-block-certificate-caller/caller-result-replay/check.sh`.
[Offline log](offline.log) preserves versions, hashes, raw ELF VA
disassembly, relocation rows, all paths and locked Cargo results.
Uses the sibling digest check, no new Cargo dependencies or captured execution.

## Evidence

The earlier logical decision discarded forwarded record bytes and
computed one digest on mismatch. paths.py walks both successors of
each conditional branch, assumes calls return normally and reaches
114/114 instructions in [0x4fae100,0x4fae2e6). Seven paths result.
At 0x4fae1ae the two early exits copy +0x40 then four 16-byte groups
from scratch to the caller's buffer. All five local paths write only
byte zero. The two variant-zero calls at 0x4fae207 and 0x4fae260 use
the same block. After a mismatch the second result is ignored.

At 0x4fae241 nonzero state at 0x64f01d8 selects the call through
0x64df9f0 before recomputation. Its RELATIVE addend is 0x5c87d50.
The once.rs source location and synchronized state transitions support
a Once slow path. When invoking the callback at 0x5c87e44, vtable
0x63fe250 + 32 resolves to 0x155fd80. On its normal initialization
branch the call at 0x155fda2 uses the cell at 0x64f01c0, initially
relocated to 0x1568de0. Only the initializer FDE and hash are pinned.
The stored state 3 describes the file image, not every call.

## Implementation and controls

src/node115-certificate-caller/src/{lib,replay}.rs share the final
gates. The typed caller now recomputes. The byte replay accepts
initialized synthetic snapshots and opaque gate, digest and slow-path
callbacks. It covers the caller's own field reads only. The supplied
prefix cannot represent arbitrary pointed-to data or a full nested
verification input. Unwritten output tails remain opaque.

tests/replay.rs checks 510 early exits, 192 single-byte nested hash
differences with a matching second result, 96 parent corruptions and
12 round/selector cases. Canary tails, callback order and counts,
pointer identity and panic-on-unexpected-call controls passed.
16 tests per profile including sibling digest tests passed.
On the base checkout make verify failed independently at
RE-012-position-integer-115/candidate/MANIFEST.sha256, expecting
6792013e… for src/node115-risk-candidate-scan/lib.rs where HEAD
contains 725bc7b4…. No edits there.

No native concurrency, panic behavior, compiled-byte comparison,
masks, registration or full gate claimed. Next resolve the outer
consumer's handling of forwarded versus single-byte results.
