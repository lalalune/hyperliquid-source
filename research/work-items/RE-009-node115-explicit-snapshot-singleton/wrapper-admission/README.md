# RE-009 #3910 storage | Wrapper input through snapshot admission

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 2fcb864476e80ecb7f852dac17d94609db11cab0. Independent MIT Rust in
src/node115-snapshot-selectors/lib.rs, existing Cargo.lock, no new dependencies.

## Reproduce

From root on Linux x86-64 with rustc 1.95.0 and Python Capstone 5.0.7 run

    cargo test --offline --locked --manifest-path src/node115-snapshot-selectors/Cargo.toml
    python3 research/work-items/RE-009-node115-explicit-snapshot-singleton/wrapper-admission/replay.py
    sha256sum src/node115-snapshot-selectors/lib.rs

Only new Rust executes. offline-log.txt records the original build source hash,
repeat rlib hashes and unmasked stdout. Subsequent extensions can change the
archive hashes. The synthetic input and expected output hashes bind the corpus.

## Evidence

instructions.txt gives raw VA bytes and decoded operands. Static analysis
rechecks all seven FDEs and body hashes via RE-001-node115-snapshot-selection,
including helper 0x2308120. For wrappers 0x273bb10 and 0x273bd20, +0x14 tests
R8d. Only the nonzero arm loads context+40. With the special selector the
first builder receives a descriptor containing 16 bytes from context+0x970
or +0x14e0. Otherwise +0x35..+0x52 copies three words and splits three flags.
Calls at +0x7f and +0x140 carry flags 24/25 in EDX/ECX and the callback
address as the last pushed argument in ABI order. Byte 26 selects that pair
of call sites. The callback role is inferred from use as a code pointer.

Workers 0x22b6490, 0x22b6cd0, 0x22b7510 and 0x22b7d50 branch on NEG
overflow before testing count unsigned at +0x478. The all arm reads the
context buffer. Explicit calls at +0x4b2 use the original three words.
At +0x5da a nonzero first word gates slot 0x64df4a0 before constructing
the first 16 bytes of the exit record. Tag 344 takes the measured helper
return. No meaning is assigned to the remaining record or zero-mode R9.

## Implementation and comparison

Previously four separate guard functions stopped before calls. dispatch now
joins them with raw input, worker and next-stage arguments. The static oracle
uses decoded branch parameters, relative calls and RIP operands plus reviewed
copies in the pinned blocks. It compares 2100 synthetic rows at opt 0 and 3
including high-only mode, non-boolean flags, both sentinels and 100/101.
Four private byte flips test callback, parser, builder and exit-tag sensitivity.
The Cargo smoke test passed. No target execution, ABI or compiled byte match,
helper internals, collection traversal or acceptance gate claimed. Next trace
the parser return through singleton construction and alternative cleanup.
