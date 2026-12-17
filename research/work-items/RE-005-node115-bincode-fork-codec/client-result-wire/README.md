# RE-005 | Nested ClientBlocks result and server failures

Serialization fork on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 249842554c5cb6020661f3f783bd1fd110729f25.

## Evidence

Change types: non-ui
Proof of change: src/bincode-fork/src/de.rs previously started at the
success count. ClientWire::decode_result_with_calendar now reads the
nested tag, retaining server errors as values distinct from malformed
wire. The generic Result decoder would lose the concrete diagnostic.
Test results: result_wire.rs checks all paired and unit arms, short
second scalar, typed errors, success, budget and suffix in both profiles.
Runtime logs: static.log and check.log (offline Rust only).

## Target observations

Rechecked the RE-005 client-blocks-error-115 mapping at ELF VAs.
The complete parent FDE 0x5aac7c0..0x5aacc22 branches at 0x5aac7ec
on outer zero. The u32 call at 0x5aac941 precedes the 1 and 0 tests.
Zero reaches 0x5824f20 with 0x5ab7f10. One reads another u32 at
0x5aac9f2 and indexes seven signed offsets relative to 0x939f28.
Destinations in order are 0x5aaca29, 0x5aacadc, 0x5aaca2b,
0x5aacb28, 0x5aacad2, 0x5aacb53 and 0x5aacb91. Only 1,5,6 call
0x5821250 twice. Their normal path shares 0x5aac99e with success,
using a distinct r15 value. Invalid nested indices reference
0x93c428 with length 0x9c from 0x450668 and range 0..1 at 0x451270.
Invalid server indices use 0x93c560, length 17 and 0..6 at 0x451c60.

## Replay from root

    p=research/work-items/RE-005-node115-bincode-fork-codec
    bash "$p/client-result-wire/static.sh"
    bash "$p/client-result-wire/check.sh"
    bash "$p/client-vector-wire/compare.sh"

Locked offline builds and compiler versions are in scripts and static.log.
The composed reader starts one tag earlier. Comparison covers charge,
suffix, outcome class, row count and server fields across 1,130,239
prefix/limit combinations including every possible first error byte.
Decreasing only the fork limit by one changes charge from 16 to 8.
Prior client vector comparison still passes 1,003,800 cases. Shared
dependencies, diagnostic parity outside focused tests, calendar semantics,
allocator behavior, ABI, linked bytes and runtime remain unverified.
No masks, placement or gate requested. Next join the outer three routes.
