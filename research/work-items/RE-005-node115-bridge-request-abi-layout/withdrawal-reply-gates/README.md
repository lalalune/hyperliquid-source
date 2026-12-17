# RE-005 #3917 bridge withdrawal reply gates before lookup

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 1c264f1c5bee8b06985a35a90f2cf17b16b51451. Independent MIT Rust.

## Reproduce

From repository root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-reply-gates/run.sh`.
Uses the existing crate lockfile. The log includes versions, flags via the
replay scripts, source hashes, raw ELF VA bytes and FDE extents with file
offsets and SHA-256. Full bodies decode, only selected paths are interpreted.

## Evidence

Change types: non-ui
Test results: Ten locked offline crate tests passed. The caller and key probes also passed. Each new Rust build at opt-level 0 and 3 matched 9,628,992 bytes over 65,952 synthetic cases without masks.
Proof of change: The previous ABI and key projections skipped the intervening two helper replies. src/node115-bridge-request-abi/src/reply.rs now reconstructs their short circuits, output writes and saved payload. tests/reply.rs checks partial writes and callback gating.
Runtime logs: [offline.log](offline.log) records static analysis and reconstructed Rust only. No captured execution.

In 0x44d7210..0x44d7860, R15 preserves the separate RCX input.
The call at 0x44d73c1 resolves through 0x64e0ad8 to 0x1536a90.
A first result byte of one stores 0x7e and the qword at +8, leaving
the intervening bytes alone. The other path gathers bytes 1..21.
PCMPEQB compares sixteen bytes and the final four via zero-extending
MOVD loads. PAND then PMOVMSKB requires all sixteen mask bits set.
Mismatch stores only 0x12e. Equality reaches the call at 0x44d749a
through 0x64e6478 to 0x36ca5b0. A little-endian word other than 0x1a2
routes to 0x44d75d9, whose overlapping stores forward all 112 bytes.
Success saves bytes [2,34) at RSP+0x1b0 before the paired lookup.

## Results and limitations

The static oracle tracks copy operands and uses decoded branch constants.
It checks every second tag, every first byte and each individual address bit
mismatch. Three displaced loads/stores broke the byte maps. The callback
models conditional invocation with initialized snapshots only. Arbitrary
tags test branch behavior, without asserting helper reachability or defined
native padding. Helper internals, cleanup and compiled identity remain open.
No registration or gate requested. Next trace the saved payload into 0x368acd0.
