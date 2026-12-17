# RE-005 #3912 Delayed governance handoff

Action-wire, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 78be974ef6371900e56eeb88ddc54035aae31788.
Static observations and independent MIT Rust. Change types: non-ui.

## Reproduce

Run from root with Python assertions enabled
`bash research/work-items/RE-005-node115-delayed-action-wire/governance-handoff/test.sh`.
tests.log records the toolchain, source and lock hashes and offline
results with checkout prefix removed. The script also verifies the
governance dispatch and inline writer target logs. before.log records
the missing method with --test delayed_governance on the base.

## Evidence

target.log records ELF VA FDE ranges and hashes and selected raw call
and return bytes. replay.py uses the inline-writer-errors probe on the
32 governance-dispatch wires with each human flag. The two synthetic
proposal pointers are rebased into the static evaluator's heap.
Wire rows give flags (low bits named, human, frontend, expiry present,
address broadcaster), native bytes, pool bytes or dash, and full output
including XYZ. Stop rows give child call VA, retained length, string
hex or unsigned argument and actual error bytes returned by the parent.
Allocation and copies are modeled, output preallocated. No captured
execution. The forced return at each child scalar is synthetic.

At 0x2755d56 the inline delayed serializer passes record+16 and its
own serializer to 0x2bcbbf0. Index 49 calls 0x2407d40 at 0x2bccb4e.
Index 50 calls 0x24119f0 at 0x2bcbfa0. Each standalone child output
occurs exactly once inside its envelope. Failures at 0x25e8bf0 or
0x25e9f10 inside that span reach the 0x2755d5f branch to 0x2755f83.
The three error words survive and no id, frontend, expiry or broadcaster
is appended. See inline-writer-errors for the outer caller and
delayed-native-dispatch for the native envelope offsets.

## Results and limits

Previously a complete child had to be supplied to the delayed writer.
In src/action-wire/src/user/msgpack/governance.rs try_append_governance
now validates the snapshot, resolves strings and uses the same buffer
and container mode through both projections. tests/delayed_governance.rs
matches 64/64 wires (40 proposals, 24 votes), including decode and
re-encode, and 408/408 injected errors with exact prefixes, arguments
and call counts. All 320 short or invalid tag/selector controls plus
40 unresolved title pointers fail before writing. These are adapter
checks. No inference about invalid native inputs, real allocation
failure, compiled identity, masks, relocation closure or progress gate.
Next compare the borrowed serializer's inner scalar error paths.
