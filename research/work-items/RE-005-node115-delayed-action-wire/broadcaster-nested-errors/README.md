# RE-005 #3912 Nested broadcaster first errors

Component action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 539dd5c37d356d1ff351bfac2a482c575d808c28.
Independent MIT Rust in src/action-wire/src/user/msgpack.rs, exported by
user.rs and exercised by tests/broadcaster_errors.rs.

## Reproduce

From root with assertions enabled run
`bash research/work-items/RE-005-node115-delayed-action-wire/broadcaster-nested-errors/test.sh`.
The locked offline builds and static projection use the versions and source
digests in tests.log. No captured executable runs. For before.log overlay
only the new integration test and target.log on the base and run
`cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test broadcaster_errors 2>&1 | grep -E 'error\[|could not compile'`.

## Evidence

Change types: non-ui

Proof of change: before.log records the missing fallible field API. Previously
DelayedWrite::Broadcaster appended a complete field in one infallible step.
It now uses the same operation sequence exposed to fallible callers.
target.log records ELF VA exact FDEs and both intermediate bodies.
At 0x2755c23 the borrowed delayed writer passes a temporary result slot
to 0x282f570. Only named containers visit 0x282f593. Both branches of
0x22ec540 emit map(1) then a case-sensitive string even inside an array.
The address branch forwards Address (7 bytes) and record+294 at 0x22ec5a1.
The Evm branch forwards record+294 and the serializer at 0x22ec5e5.
Both reuse the temporary slot. probe.py checks these edges and records
the outer result after each single injected failure.

Runtime logs: target.log uses the existing static x86 model with synthetic
XYZ prefix and nested tag 0x86. Each failure row references the preceding
wire by prefix length and includes the complete returned error bytes.
String failures use RAX/RDX, map failures use two output words, payload
failures use three. Only the first result word is defined here for success.

Test results: tests.log covers both profiles, including all 32 wires
and 224 error returns (both error tags at each reached boundary).
The test checks order, caller propagation, short circuit and retained bytes.
Existing malformed action and broadcaster controls remain enabled.

## Limitations

Injected errors model failed calls before payload writes. Internal partial
writes, allocation paths and actual failure reachability remain open.
No compiled identity or gate requested. Next compare the complete variant
function including both outgoing payload references.
