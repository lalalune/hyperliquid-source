# RE-008 #3926 retained validation through ownership transfer or cleanup

Consensus Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 96dd4a4b73d001e83e6ce6392189e67a93ad86bf. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/validation-replay/check.sh`.
[Offline results](offline.log) include tool versions, source hashes, raw
exception tables and parent and child comparisons. Locked offline debug
and release tests run through attachment-replay. Only new Rust executes.
The earlier attachment-only harness reports unused validate when compiled
standalone. No new dependencies.

## Target and implementation

Previously AttachmentList::adapt required an already returned record.
In src/node115-certificate-caller/src/owners.rs, AttachmentList::validate
now keeps scratch separate until return. A drop guard releases both
owners when validation unwinds. The event expansion is shared with normal
rejection. A harness error returns without consuming snapshots.

[Adapter disassembly](../adapter-unwind/offline.log) and
[placements](../adapter-unwind/records.json) cover the complete ELF VA
[0x5b2b500,0x5b2b5df) and [0x5b0b620,0x5b0b687).
The validation call at 0x5b2b529 can unwind to 0x5b2b5c4 before
destination stores. The pair call at 0x5b2b5cc consumes stack slots
+8 and +16 in that order before resumption. List contents follow
[the earlier matched release](../attachment-replay/README.md).

Compiling the recording callbacks and adapter together shortened the
functions to 193 and 83 bytes, rejected for this comparison. The separate
rlib exposes test fields and preserves both compiler sections, relocation
offsets, roles and addends (ignoring symbol indices and Rust name hashes)
and exception tables. The script first rebuilds and checks both original
objects against the target. No code masks. No new window requested.

## Checks and limits

2,160 comparisons cross 46 synthetic error tags, success and unwind
with five fills and nine owner count pairs. Compare strong counts, slow
call order, initialized result fields and panic payloads. Unspecified
success padding and unwind destination preservation are checked against
the static stores, outside Rust return-value observability. Slow callbacks
only record entry. The 7,936 prior attachment cases pass separately.

24 tests per profile include tests/validation.rs connecting RetainedRow
to transfer, a corrupted second digest, absent final proof, signed callback
unwind and invalid header storage. Both entries share one child. The
empty digest uses the existing Go fixture regenerated on replay.
Callbacks stand in for native validation and storage. Isolated valid
snapshots only, observers must return normally. No concurrent execution,
allocator identity, whole-node or full gate claim. Next expand the block
contents event through the parent and proof cleanup calls.
